//! Shared predicate + shell-snippet builder for reaping *stale* per-job remote
//! `CARGO_TARGET_DIR` directories.
//!
//! rch gives every forwarded-`CARGO_TARGET_DIR` build a target dir named either
//! `.rch-target-<worker>-job-<id>-<ts>-<seq>` (per-job, the legacy/opt-out name;
//! also `…-pid-<pid>-…`) or `.rch-target-<worker>-pool-<key>` (the default
//! REUSED-across-jobs pooled dir keyed by build dimensions). Such a dir can
//! stay in active use far beyond a single command — a long-running build keeps
//! writing into it (one was observed accumulating ~11.5h of artifacts). So a
//! per-job dir must **never** be removed merely because some build finished; that
//! could clip a build still in flight. The idle window excludes recently used
//! directories; durable ownership must also permit deletion because completed
//! builds can retain quiet outputs until their requesting wrapper recovers.
//!
//! This logic is shared by two callers so the predicate cannot drift:
//!
//! 1. The **orchestrator hook** reaper
//!    (`rch::transfer::TransferPipeline::reap_stale_sibling_per_job_target_dirs`),
//!    which runs as a side-effect of an offloaded build and scans only the single
//!    project dir being built on the chosen worker.
//! 2. The **daemon-side worker sweep** (`rchd::stale_target_reap`), a periodic
//!    background task that scans *every* project dir under the worker's
//!    `remote_base` so orphaned dirs in repos nobody is currently building still
//!    get reclaimed.
//!
//! Both share [`is_safe_reap_path`] / [`is_safe_reap_token`] (the security
//! boundary — inputs are embedded into the generated shell) and
//! [`reap_loop_body`] (the per-dir staleness test + removal). The matched glob is
//! always exactly `.rch-target-*-job-*` / `.rch-target-*-pid-*` / `.rch-target-*-pool-*`
//! — never a bare `target`, never a source dir, never `.git`/`.beads`.
//!
//! Even a per-job target can have an open artifact long after the last write.
//! Beyond the idle window, every managed target and durable Cargo cache
//! must clear two liveness gates before worker-wide collection. There must
//! be no open file descriptor (or cwd) anywhere under the directory and
//! no live process whose command line names it. See [`gate_snapshot_fragment`]
//! and [`evaluate_gc_candidate`]. A gate that cannot be evaluated counts as
//! "in use": an error must never make a directory eligible for deletion.
//!
//! Worker-wide deletion also shares the durable source registry transaction
//! with admission. A completed build may retain its outputs for recovery long
//! after its processes and mtimes go quiet; its active claim still forbids GC.

/// Current worker ownership namespace, shared by admission, health and GC.
pub const SOURCE_CLAIM_REGISTRY: &str = "/var/tmp/rch-source-authority-locks/claims-v1";

/// Retirement failure leaves ambiguous durable ownership. Stop the entire
/// supervisor before another candidate or successful metrics can hide it.
const SOURCE_GC_CHECKED_RETIREMENT: &str = "if ! __gc_source_end; then \
    printf 'RCH_GC_RETIREMENT_FAILED %s\\n' \"$d\" >&2; exit 1; fi; ";

/// Shared worker-side record protocol for source admission and GC. Callers
/// hold the registry metadata flock. Only incomplete *pending* records may be
/// quarantined: active or cancelling records may already authorize activity.
/// Private writes stay outside the record globs until their bytes are durable.
pub const SOURCE_CLAIM_RECORD_HELPERS: &str = r#"
rch_realpath_m() {
    # GNU `realpath -m` and `mv -T`. macOS workers put BSD tools first on PATH
    # and GNU coreutils g-prefixed (Homebrew); without coreutils this still
    # fails closed, as it always has.
    if command -v grealpath >/dev/null 2>&1; then grealpath -m -- "$@"; else realpath -m -- "$@"; fi;
};
rch_mv_T() {
    if command -v gmv >/dev/null 2>&1; then gmv -T -- "$@"; else mv -T -- "$@"; fi;
};
rch_claim_name() {
    __rch_name=${1##*/}; __rch_token=${__rch_name%%.*};
    __rch_digest=${__rch_name#*.}; __rch_digest=${__rch_digest%%.*};
    __rch_extension=${__rch_name##*.};
    case "$__rch_token" in ''|*[!a-f0-9-]*) return 1;; esac;
    [ "${#__rch_token}" -le 128 ] || return 1;
    case "$__rch_digest" in *[!a-f0-9]*) return 1;; esac;
    [ "${#__rch_digest}" -eq 64 ] || return 1;
    case "$__rch_extension" in claim|pending|cancelling) ;; *) return 1;; esac;
    [ "$__rch_name" = "$__rch_token.$__rch_digest.$__rch_extension" ];
};
rch_claim_content_valid() {
    [ ! -L "$1" ] && [ -f "$1" ] || return 1;
    __rch_size=$(wc -c < "$1") || return 1;
    [ "$__rch_size" -gt 0 ] && [ "$__rch_size" -le 33554432 ] || return 1;
    __rch_actual=$(sha256sum -- "$1") || return 1;
    [ "${__rch_actual%% *}" = "$2" ] || return 1;
    while IFS= read -r __rch_root || [ -n "$__rch_root" ]; do
        case "$__rch_root" in /*) ;; *) return 1;; esac;
        case "$__rch_root" in *//*|*/./*|*/../*|*/.|*/..) return 1;; esac;
        [ "$__rch_root" = / ] || [ "${__rch_root%/}" = "$__rch_root" ] || return 1;
    done < "$1";
};
rch_claim_record_valid() {
    rch_claim_name "$1" && rch_claim_content_valid "$1" "$__rch_digest";
};
rch_claim_quarantine_fence() {
    # Only our hard-linked fence, with no active grant, is an unowned intent.
    # Byte similarity alone cannot bless an independent corrupt cancellation.
    rch_claim_name "$2" || return 1;
    [ "$__rch_extension" = cancelling ] && [ ! -L "$2" ] && [ -f "$2" ] || return 1;
    __rch_quarantined="$1/quarantine/$__rch_token.$__rch_digest.pending";
    [ ! -L "$1/quarantine" ] && [ ! -L "$__rch_quarantined" ] \
        && [ -f "$__rch_quarantined" ] && [ "$2" -ef "$__rch_quarantined" ] || return 1;
    for __rch_active in "$1/$__rch_token."*.claim; do
        [ ! -e "$__rch_active" ] && [ ! -L "$__rch_active" ] || return 1;
    done;
    cmp -s "$2" "$__rch_quarantined";
};
rch_claim_quarantine_pending() {
    # A .pending file never grants source activity. Its original filename is
    # retained permanently: quarantine is an identity fence, not fresh state.
    rch_claim_name "$2" || return 1;
    [ "$__rch_extension" = pending ] && [ ! -L "$2" ] && [ -f "$2" ] || return 1;
    [ ! -L "$1/quarantine" ] || return 1;
    (umask 077; mkdir -p -- "$1/quarantine") || return 1;
    __rch_quarantined="$1/quarantine/$__rch_name";
    [ ! -e "$__rch_quarantined" ] && [ ! -L "$__rch_quarantined" ] || return 1;
    __rch_fence="$1/$__rch_token.$__rch_digest.cancelling";
    for __rch_previous in "$1/$__rch_token."*.claim "$1/$__rch_token."*.cancelling \
        "$1/released/$__rch_token."*.claim "$1/cancelled/$__rch_token."*.claim; do
        [ -e "$__rch_previous" ] || [ -L "$__rch_previous" ] || continue;
        # Resume only our own interrupted hard-link-before-rename frontier.
        [ "$__rch_previous" = "$__rch_fence" ] && [ ! -L "$__rch_previous" ] \
            && [ "$2" -ef "$__rch_previous" ] || return 1;
    done;
    if [ ! -e "$__rch_fence" ]; then
        ln -- "$2" "$__rch_fence" || return 1;
    fi;
    # Old in-flight dispatcher scripts do not know quarantine/. They DO
    # reject this incomplete cancelling record, so cannot revive the token.
    sync -f "$1" || return 1;
    rch_mv_T "$2" "$__rch_quarantined" || return 1;
    sync -f "$1/quarantine" && sync -f "$1" || return 1;
    printf 'RCH_SOURCE_CLAIM_QUARANTINED %s\n' "$__rch_quarantined" >&2;
};
rch_claim_write_atomic() {
    # Workers need GNU realpath -m and mv -T (see rch_realpath_m); BSD
    # sync ignores -f, and macOS sha256sum prints the GNU format.
    # A failed write/fsync/rename leaves private evidence, never a partially
    # visible .pending or .cancelling record. No failure path deletes bytes.
    [ ! -e "$2" ] && [ ! -L "$2" ] || return 1;
    __rch_temporary=$(mktemp "$1/.record-write.XXXXXXXXXX") || return 1;
    if ! printf '%s\n' "$4" > "$__rch_temporary" \
        || ! rch_claim_content_valid "$__rch_temporary" "$3" \
        || ! sync -f "$__rch_temporary"; then
        printf 'RCH_SOURCE_CLAIM_WRITE_FAILED %s\n' "$__rch_temporary" >&2;
        return 1;
    fi;
    [ ! -e "$2" ] && [ ! -L "$2" ] || return 1;
    rch_mv_T "$__rch_temporary" "$2" && sync -f "$1";
};
"#;

/// The glob patterns matched for reaping. Restricted to per-job / per-pid /
/// pooled dirs so a bare `target` (or any non-rch dir) is never touched.
pub const REAP_GLOBS: &[&str] = &[
    ".rch-target-*-job-*",
    ".rch-target-*-pid-*",
    ".rch-target-*-pool-*",
];

/// Basename of the remote target dir the hook uses when the caller forwards no
/// `CARGO_TARGET_DIR`: `<mirror>/.rch-target`. Every such build of the project
/// shares it, so it is a warm pool in all but name, and the worker-wide sweep
/// and `rch gc` classify and collect it as one ([`GcClass::Pooled`]). Before
/// this nothing ever reaped it; on 2026-10-13 workers held up to 50 GB of them each.
///
/// Deliberately NOT in [`REAP_GLOBS`]: the hook's per-project sibling reaper
/// and the rsync exclude set treat those globs as per-job leftovers, and the
/// shared default target is never another job's leftover.
pub const DEFAULT_TARGET_NAME: &str = ".rch-target";

/// Basename glob of the DURABLE per-worker Cargo cache dirs
/// (`rch-cargo-cache-<worker>`, issue #42) that `rch gc` enumerates and — under
/// the full gate set — may collect.
///
/// Deliberately NOT in [`REAP_GLOBS`]: that list drives the per-job reaper and
/// the rsync exclude set, where a Cargo cache must never appear. Kept in sync
/// with [`crate::gc_roots::RCH_CARGO_CACHE_PREFIX`] by
/// `cargo_cache_glob_tracks_the_creating_prefix`.
pub const CARGO_CACHE_GLOB: &str = "rch-cargo-cache-*";

/// Minimum non-zero cargo-cache idle window in minutes (24h), mirroring
/// [`MIN_POOLED_IDLE_MINUTES`]: a durable Cargo cache is a warm cache too, so a
/// misconfigured short window is floored rather than honored.
pub const MIN_CARGO_CACHE_IDLE_MINUTES: u64 = 24 * 60;

/// Convert `[remediation.pooled_target] reaper_pooled_idle_hours` into the
/// pooled idle window in minutes. `0` means "never collect pooled dirs";
/// anything else is floored at [`MIN_POOLED_IDLE_MINUTES`].
///
/// One helper so `rch gc`, `rch cache status`, the daemon sweep and the
/// transfer-start janitor cannot each round the same knob differently.
#[must_use]
pub fn pooled_idle_minutes_from_hours(idle_hours: u32) -> Option<u64> {
    (idle_hours != 0).then(|| (u64::from(idle_hours) * 60).max(MIN_POOLED_IDLE_MINUTES))
}

/// Convert `[remediation.pooled_target] gc_cargo_cache_idle_days` into the
/// cargo-cache idle window in minutes. `0` means "never collect cache dirs";
/// anything else is floored at [`MIN_CARGO_CACHE_IDLE_MINUTES`].
#[must_use]
pub fn cargo_cache_idle_minutes_from_days(idle_days: u32) -> Option<u64> {
    (idle_days != 0).then(|| (u64::from(idle_days) * 24 * 60).max(MIN_CARGO_CACHE_IDLE_MINUTES))
}

pub use crate::path_topology::{
    is_safe_gc_base, is_safe_gc_path, is_safe_reap_base, is_safe_reap_char, is_safe_reap_path,
    is_safe_reap_token,
};

/// Shared application state has no project/hash ownership contract. Check
/// both the requested path and the physical path on the collecting host.
/// The shell gate also recognizes configured stores and durable store locks.
#[must_use]
pub fn is_shared_state_path(path: &std::path::Path) -> bool {
    path.ancestors().any(|ancestor| {
        ancestor.ends_with("rabs-state")
            || ancestor.ends_with(".cache/rch")
            || ancestor.ends_with("Library/Caches/rch")
    })
}

/// Floor (in hours) below which the idle threshold is never allowed to drop,
/// regardless of configuration — so a misconfiguration can never reap a live
/// incremental cache. Mirrors the hook's `stale_target_reap_idle_hours` floor.
pub const MIN_IDLE_HOURS: u32 = 1;

/// Convert an `idle_hours` setting to the `find -mmin` window used by the reap
/// predicate, applying the 1h floor.
pub fn idle_minutes_from_hours(idle_hours: u32) -> u64 {
    u64::from(idle_hours.max(MIN_IDLE_HOURS)) * 60
}

/// The shared per-dir reap predicate + removal, as a `sh` loop body operating on a
/// loop variable `$d` (a candidate dir path or basename, already confirmed to be a
/// directory by the caller's loop).
///
/// For each candidate it keeps the dir if the dir **or any descendant** (file or
/// subdir) was modified within the idle window — an active or just-`mkdir`'d build
/// — and otherwise `rm -rf`s it. `-mmin -N -print -quit` stops at the first recent
/// entry, so live dirs are detected cheaply. Deliberately **no** `-type f`: an
/// empty, just-created dir (a concurrent build's target before its first write)
/// has zero files but a recent dir mtime and must be kept.
///
/// `idle_minutes` is the window; `exclude_token`, when `Some`, is a basename to
/// skip (the orchestrator's own current job dir). `removed_counter` / `freed_kb`
/// are shell variable names the body increments so callers can emit metrics
/// (pass empty strings to skip accounting). The body assumes `$d` holds the
/// candidate path and does **not** itself iterate.
pub fn reap_loop_body(
    idle_minutes: u64,
    exclude_token: Option<&str>,
    removed_counter: &str,
    freed_kb: &str,
) -> String {
    reap_loop_body_with_event(idle_minutes, exclude_token, removed_counter, freed_kb, None)
}

/// [`reap_loop_body`] with an optional per-removal EVENT line: when `trigger`
/// is `Some` (and counters are enabled), every successful removal prints
/// `RCH_REAP_RM <kb> <trigger> <path>` so a reviewer can reconstruct any
/// deletion — which dir, how big, which policy removed it — from the sweep
/// output alone (bead 6dj11's observability requirement; also the
/// diagnosability gap named in bd-kwvy8).
pub fn reap_loop_body_with_event(
    idle_minutes: u64,
    exclude_token: Option<&str>,
    removed_counter: &str,
    freed_kb: &str,
    trigger: Option<&str>,
) -> String {
    reap_loop_body_with_source_gate(
        idle_minutes,
        exclude_token,
        removed_counter,
        freed_kb,
        trigger,
        false,
    )
}

fn reap_loop_body_with_source_gate(
    idle_minutes: u64,
    exclude_token: Option<&str>,
    removed_counter: &str,
    freed_kb: &str,
    trigger: Option<&str>,
    source_gate: bool,
) -> String {
    let exclude = match exclude_token {
        Some(tok) => format!("[ \"$d\" = \"{tok}\" ] && continue; "),
        None => String::new(),
    };
    // Only the pooled pass owns shared target stores. A worker id containing
    // "-job-" or "-pid-" makes a pool match the per-job discovery glob too.
    let exclude_pool = if trigger == Some("pooled-ttl") {
        ""
    } else {
        "case \"${d##*/}\" in .rch-target-*-pool-*) continue;; esac; "
    };
    let (claim, unlock, recent) = if source_gate {
        (
            checked_source_admission(&shell_escape::escape(trigger.unwrap_or("ttl").into())),
            SOURCE_GC_CHECKED_RETIREMENT,
            checked_source_recent_activity(
                &idle_minutes.to_string(),
                &shell_escape::escape(trigger.unwrap_or("ttl").into()),
                true,
            ),
        )
    } else {
        (
            String::new(),
            "",
            format!(
                "__recent=$(find \"$d\" -mmin -{idle_minutes} -print -quit) || continue; \
                 [ -z \"$__recent\" ] || continue; "
            ),
        )
    };
    // Account for size only when both counter var names are provided.
    let (size_capture, removal) = if removed_counter.is_empty() || freed_kb.is_empty() {
        (String::new(), "rm -rf -- \"$d\" 2>/dev/null;".to_string())
    } else {
        // Tagged (sweep) contexts capture rm's stderr instead of silencing it
        // (bd-kwvy8: a half-removed dir with removed=0 was undiagnosable
        // because the failing rm was 2>/dev/null'd) — a failed removal emits
        // The byte-framed error record preserves literal path delimiters.
        let removal_body = match trigger {
            Some(tag) => format!(
                "if __rmerr=$(rm -rf -- \"$d\" 2>&1); then \
                   {removed_counter}=$(({removed_counter} + 1)); {freed_kb}=$(({freed_kb} + sz)); \
                   printf 'RCH_REAP_RM %s {tag} %s\\n' \"$sz\" \"$d\"; \
                 else \
                   {error_event}\
                 fi;",
                error_event = reap_error_event(&shell_escape::escape(tag.into())),
            ),
            None => format!(
                "if rm -rf -- \"$d\" 2>/dev/null; then {removed_counter}=$(({removed_counter} + 1)); {freed_kb}=$(({freed_kb} + sz)); fi;"
            ),
        };
        (
            "sz=$(du -sk \"$d\" 2>/dev/null | awk '{print $1}'); [ -z \"$sz\" ] && sz=0; "
                .to_string(),
            removal_body,
        )
    };
    format!(
        "[ -d \"$d\" ] || continue; \
         {exclude}{exclude_pool}\
         {claim}\
         {recent}\
         {size_capture}{removal}{unlock}"
    )
}

/// Length-frame a failed path: both it and `rm`'s message can contain the old
/// ` :: ` separator. Count bytes in the C locale so Unicode paths round-trip.
fn reap_error_event(trigger_argument: &str) -> String {
    format!(
        "__path_bytes=$(LC_ALL=C; export LC_ALL; printf '%s' \"${{#d}}\"); \
         printf 'RCH_REAP_ERR_V2 %s %s %s %s\\n' {trigger_argument} \"$__path_bytes\" \"$d\" \
           \"$(printf '%s' \"$__rmerr\" | head -1)\"; "
    )
}

/// Known ownership/retention holds skip one candidate, and so does a candidate
/// that vanished while the sweep waited for the registry lock (several
/// dispatchers sweep the same worker; one removing a dir used to abort the
/// other's whole sweep, pressure pass included). Unknown retention must stop
/// the supervisor before it can emit successful sweep metrics.
fn checked_source_admission(trigger_argument: &str) -> String {
    checked_source_admission_with_hold(trigger_argument, "")
}

fn checked_source_admission_with_hold(trigger_argument: &str, on_hold: &str) -> String {
    let on_hold = if on_hold.is_empty() {
        format!(
            "3) printf 'RCH_GC_SKIP %s %s %s\\n' {trigger_argument} \
                \"${{rch_hold_mount:+mounted:}}${{rch_hold_mount:-source-ownership}}\" \"$d\"; continue;; "
        )
    } else {
        on_hold.to_owned()
    };
    format!(
        "if __gc_source_begin \"$d\"; then d=$__gc_candidate; __gc_source_yield; else \
           __gc_admission_status=$?; \
           case \"$__gc_admission_status\" in \
             {on_hold}\
             1) printf 'RCH_GC_SKIP %s source-ownership %s\\n' {trigger_argument} \"$d\"; continue;; \
             4) continue;; \
             *) printf 'RCH_GC_ADMISSION_UNKNOWN %s\\n' \"$d\" >&2; exit 1;; \
           esac; \
         fi; "
    )
}

/// Inspect the real find result, without letting a pipeline's matcher hide a
/// traversal failure. A held claim must retire before either skip or refusal.
fn checked_source_recent_activity(
    minutes_argument: &str,
    trigger_argument: &str,
    source_held: bool,
) -> String {
    let end = if source_held {
        SOURCE_GC_CHECKED_RETIREMENT
    } else {
        ""
    };
    format!(
        "if __gc_source_recent_activity \"$d\" {minutes_argument}; then \
           {end}printf 'RCH_GC_SKIP %s active %s\\n' {trigger_argument} \"$d\"; continue; \
         else __gc_recent_status=$?; fi; \
         if [ \"$__gc_recent_status\" -ne 1 ]; then {end}exit 1; fi; "
    )
}

/// Keep the metadata lock in the supervising shell from the ownership check
/// through the final filesystem mutation. No source hierarchy/activity lock is
/// acquired here, so admission's hierarchy -> metadata order cannot invert.
/// The HUP-resistant parent retains fd 8 even if a removal tool closes its own
/// inherited descriptors after the SSH connection disappears. Its durable GC
/// claim remains after SIGKILL/OOM too; only completed child activity permits
/// retirement, and an interrupted removal stays unavailable for inspection.
/// Defines `__gc_source_begin` and `__gc_source_end` for the production registry.
/// `__gc_source_inspect` is an advisory read-only check: it neither creates a
/// registry nor repairs records or publishes a GC claim. Deletion still needs
/// a successful begin and checked end around the entire mutation.
/// A caller must check end after every successful begin, before leaving the
/// candidate interval. Returning this fragment alone acquires no ownership.
/// Begin returns 0 with ownership held, 1 for a verified ownership hold, 2 for
/// unknown setup/publication/inspection, 3 for a known retention hold, and 4
/// when the candidate no longer exists.
pub fn source_claim_gc_guard_fragment() -> String {
    source_claim_gate_fragment(SOURCE_CLAIM_REGISTRY)
}

macro_rules! mount_guard_shell {
    () => {
        r#"
rch_mounted_in() {
    rch_mount= rch_mount_around=
    if [ ! -e /proc/self/mountinfo ]; then
        # Only macOS has no such list.
        if [ "$(uname -s)" = Darwin ]; then return 1; else return 2; fi
    fi
    rch_mount_root=$1
    while [ "$rch_mount_root" != "${rch_mount_root%/}" ]; do rch_mount_root=${rch_mount_root%/}; done
    # Nobody may take the whole host for the folder of a build.
    case "${rch_mount_root##*/}" in ''|.|..) return 2;; esac
    # The folder itself can be a link, which a removal does not follow.
    rch_mount_parent=$(CDPATH= cd -P -- "${rch_mount_root%/*}/" && pwd -P) || return 2
    # The list writes these four characters as octal numbers. No gsub: busybox
    # awk gets the backslashes wrong and would find nothing.
    rch_mount=$(LC_ALL=C RCH_MOUNT_ROOT=${rch_mount_parent%/}/${rch_mount_root##*/} awk '
        BEGIN {
            path = ENVIRON["RCH_MOUNT_ROOT"]
            for (i = 1; i <= length(path); i++) {
                c = substr(path, i, 1)
                if (c == " ") c = "\\040"; else if (c == "\\") c = "\\134"
                else if (c == "\t") c = "\\011"; else if (c == "\n") c = "\\012"
                root = root c
            }
        }
        { on[$1] = $2; at[$1] = $5 }
        $5 == root || index($5, root "/") == 1 {
            last = $5; newest = $1; inside[$1] = 1
            for (i = 7; i <= NF && $i != "-"; i++) if ($i ~ /^shared:/) shared[$1] = 1
        }
        END {
            if (NR == 0) exit 1
            # A path leads to what is on top there. That is not the newest
            # mount if another one covers the way to it, on any mount below.
            for (id = next_up = newest; (id in at) && !(id in way); id = on[id]) {
                way[id] = at[next_up] "/"; next_up = id
                if (id in inside) outermost = at[id]
            }
            if (on[newest] in shared) around = outermost
            for (id in at) if (!(id in way) && (on[id] in way) && index(way[on[id]], at[id] "/") == 1) around = last
            print last, around
        }' /proc/self/mountinfo) || return 2
    rch_mount_around=${rch_mount#* }
    rch_mount=${rch_mount%% *}
    [ -n "$rch_mount" ]
}
"#
    };
}

/// Defines `rch_mounted_in <folder>`, for everything that removes a folder a
/// build wrote to. A test can mount something there and leave it behind, and
/// `rm -rf` then empties what is mounted (bd-igg12). A bind mount can have the
/// device number of the folder around it, so only the kernel's list shows it.
///
/// Returns 0 when something is mounted at or in the folder, 1 when nothing is
/// and 2 when that is unknown. On 0, `rch_mount` is the mount point that was
/// mounted last, written as in the list (`\040` for a blank). `rch_mount_around`
/// says what is in the way of its unmount, see `UNMOUNT_TREE` in `rch`. If that
/// one lies on a mount in the folder which shares its mounts, it is the
/// outermost mount in the folder below that one. If another mount hides that
/// one, it is `rch_mount` itself. It is empty otherwise.
///
/// macOS has no such list: there the answer is always 1.
pub const MOUNT_GUARD_SHELL: &str = mount_guard_shell!();

/// Retired source trees keep this marker after their active claim is released.
/// Hold a candidate containing a marker or nested beneath a marked ancestor.
/// Inspect only each ancestor's immediate marker, never its sibling trees.
/// Marker presence alone is a hold; symlink targets are not followed.
/// Return 0 for retained, 1 for known unmarked, and 2 for unknown inspection.
/// On 0, `rch_retained_marker` names the marker that holds the candidate.
///
/// The first thing that holds is a mount in or at the folder ([`MOUNT_GUARD_SHELL`]):
/// a removal would go on inside it (bd-igg12). `rch_hold_mount` then names it.
///
/// The staging-mirror sweep sets `rch_ignore_synced_markers=1`. A mirror is a
/// copy of a dispatcher's source, and a project may commit a `.sbh-protect`
/// for one of its own directories; that copy must not pin the whole mirror
/// (bd-zi8zr). Uploads restamp files, so mtimes cannot tell a copy from a
/// marker placed here. The first job can: it creates `.rch-tmp` or
/// `.rch-target*` beside the source after the upload, so a marker whose inode
/// is older than both came with that upload. Everything else still holds: a
/// newer marker, one at the mirror root or above it, a symlink, every
/// `.rch-retention-v1`, a mirror where no job ran, and a worker whose `stat`
/// cannot report birth times.
///
/// The retained-source pass (bd-psywj) sets `rch_retiring_identity` to the
/// identity in the candidate's own name. The seal `rch-wkr source-retain` wrote
/// for that identity stops holding, but only at the candidate's root. So does a
/// `.sbh-protect` that came with the source, at the root too: a project can have
/// one there, and one that is placed in a finished copy to keep it is newer than
/// the job. A Git repository inside starts to hold: it can carry unpushed
/// commits. Only what the build itself made does not: a repository in a folder
/// that rch creates for its jobs, or one under `target` that is younger than the
/// first job (bd-zi8zr). No upload brings either of them.
pub const RETAINED_SOURCE_GC_GUARD: &str = concat!(
    mount_guard_shell!(),
    "rch_job_results_pattern='",
    crate::job_results::retention_exclude_pattern!(),
    r#"'
rch_find_first_job() {
    # When the first job began beside the entry $2 or, if none ran there, in the
    # nearest folder above it, up to the candidate $1.
    rch_job_dir=${2%/*}
    while :; do
        rch_first_job=$(stat -c %W "$rch_job_dir"/.rch-tmp "$rch_job_dir"/.rch-target* \
            2>/dev/null | sort -n | head -n 1)
        [ -z "$rch_first_job" ] || break
        [ "$rch_job_dir" != "$1" ] || return 1
        rch_job_dir=${rch_job_dir%/*}
    done
    [ "$rch_first_job" -gt 0 ] 2>/dev/null
}
rch_marker_came_with_source() {
    case "$2" in
        "$1"/.sbh-protect) [ -n "${rch_retiring_identity:-}" ] || return 1;;
        "$1"/*/.sbh-protect) ;;
        *) return 1;;
    esac
    [ -f "$2" ] && [ ! -L "$2" ] || return 1
    rch_marker_arrived=$(stat -c %Z "$2" 2>/dev/null) || return 1
    rch_find_first_job "$1" "$2" && [ "$rch_marker_arrived" -lt "$rch_first_job" ]
}
rch_repository_of_a_build() {
    case "$2" in "$1"/target/*/.git|"$1"/*/target/*/.git) ;; *) return 1;; esac
    rch_repository_born=$(stat -c %W "$2" 2>/dev/null) || return 1
    rch_find_first_job "$1" "$2" && [ "$rch_repository_born" -gt "$rch_first_job" ] 2>/dev/null
}
rch_find_hold_markers() {
    rch_marker_root=$1
    shift
    find "$rch_marker_root" \( -name '.rch-retention-v1' -o -name '.sbh-protect' -o -name "$rch_job_results_pattern" \
        -o -name 'rabs-state' -o -name '.mount.lock' -o -name '.operations.lock' \) "$@"
}
rch_inner_hold_marker() {
    if [ -n "${rch_retiring_identity:-}" ]; then
        rch_own_seal=$(readlink "$1/.rch-retention-v1") || rch_own_seal=
        rch_seal_hash=${rch_own_seal#"rch-retention-v1:$rch_retiring_identity:"}
        case "$rch_seal_hash" in
            "$rch_own_seal"|''|*[!0-9a-f]*) printf '%s\n' "$1/.rch-retention-v1"; return;;
        esac
        rch_inner_markers=$(rch_find_hold_markers "$1" ! -path "$1/.rch-retention-v1" -print &&
            find "$1" \( -name .rch-tmp -o -name .rch-target -o -name '.rch-target-*' -o -name .rch-go \) -prune \
                -o -name .git -print) || return 1
    elif [ "${rch_ignore_synced_markers:-0}" = 1 ]; then
        rch_inner_markers=$(rch_find_hold_markers "$1" -print) || return 1
    else
        rch_find_hold_markers "$1" -print -quit
        return
    fi
    [ -n "$rch_inner_markers" ] || return 0
    while IFS= read -r rch_inner_marker; do
        rch_marker_came_with_source "$1" "$rch_inner_marker" && continue
        rch_repository_of_a_build "$1" "$rch_inner_marker" && continue
        printf '%s\n' "$rch_inner_marker"
        break
    done <<RCH_INNER_MARKERS
$rch_inner_markers
RCH_INNER_MARKERS
}
rch_retained_source_gc_hold() {
    rch_hold_mount=
    case "$1" in /*) ;; *) return 2;; esac
    # Before the search for markers, which would walk through the mount.
    if rch_mounted_in "$1"; then
        rch_hold_mount=$rch_mount; rch_retained_marker="$rch_mount (mounted)"
        return 0
    elif [ "$?" -ne 1 ]; then
        printf 'RCH_CLEANUP_RETENTION_UNKNOWN dir=%s reason=mounts\n' "$1" >&2
        return 2
    fi
    # A configured staging base can overlap the shared cache. Guard the
    # physical candidate even if the caller used an alias to reach it.
    case "$1/" in
        */.cache/rch/*|*/Library/Caches/rch/*|*/rabs-state/*) rch_retained_marker=$1; return 0;;
    esac
    for rch_state_root in "${RABS_STATE_DIR:-}" "${XDG_CACHE_HOME:+$XDG_CACHE_HOME/rch}" \
        "${HOME:+$HOME/.cache/rch}" "${HOME:+$HOME/Library/Caches/rch}"; do
        case "$rch_state_root" in /*) ;; *) continue;; esac
        if [ -d "$rch_state_root" ]; then
            rch_state_root=$(CDPATH= cd -P -- "$rch_state_root" && pwd -P) || return 2
        fi
        rch_retained_marker=$rch_state_root
        case "$1/" in "${rch_state_root%/}/"*) return 0;; esac
        case "$rch_state_root/" in "$1/"*) return 0;; esac
    done
    if rch_retained_marker=$(rch_inner_hold_marker "$1"); then
        if [ -n "$rch_retained_marker" ]; then return 0; fi
    else
        printf 'RCH_CLEANUP_RETENTION_UNKNOWN dir=%s\n' "$1" >&2
        return 2
    fi
    rch_retained_parent=${1%/*}
    [ -n "$rch_retained_parent" ] || rch_retained_parent=/
    while :; do
        case "${rch_retained_parent##*/}" in
            $rch_job_results_pattern) rch_retained_marker=$rch_retained_parent; return 0;;
        esac
        # Look the one name up directly instead of listing the ancestor: in a
        # busy /data/tmp a sibling deleted between readdir and lstat made find
        # fail, and every candidate failed closed. An unsearchable ancestor
        # still cannot rule a marker out.
        rch_retained_marker=${rch_retained_parent%/}/.rch-retention-v1
        if [ -e "$rch_retained_marker" ] || [ -L "$rch_retained_marker" ]; then return 0; fi
        rch_retained_marker=${rch_retained_parent%/}/.sbh-protect
        if [ -e "$rch_retained_marker" ] || [ -L "$rch_retained_marker" ]; then return 0; fi
        # A daemon with a custom store need not share our environment.
        for rch_state_lock in .mount.lock .operations.lock cas/.mount.lock prepared-operations/.operations.lock; do
            rch_retained_marker=${rch_retained_parent%/}/$rch_state_lock
            if [ -e "$rch_retained_marker" ] || [ -L "$rch_retained_marker" ]; then return 0; fi
        done
        if [ ! -d "$rch_retained_parent" ] || [ ! -x "$rch_retained_parent" ]; then
            printf 'RCH_CLEANUP_RETENTION_UNKNOWN dir=%s ancestor=%s\n' \
                "$1" "$rch_retained_parent" >&2
            return 2
        fi
        [ "$rch_retained_parent" != / ] || break
        rch_retained_parent=${rch_retained_parent%/*}
        [ -n "$rch_retained_parent" ] || rch_retained_parent=/
    done
    return 1
}
"#
);

/// Generate the identical transaction for an isolated caller-owned registry.
/// This permits local fixtures to exercise the real protocol without touching
/// the worker's production registry. It does not acquire or waive ownership.
pub fn source_claim_gc_guard_fragment_with_registry(registry: &str) -> String {
    source_claim_gate_fragment(registry)
}

/// `sync` for every script that writes the claim registry under its lock.
const REGISTRY_SYNC: &str = r#"
sync() {
    # GNU `sync -f` waits for everything unwritten on the file system, which is
    # mostly other builds' output, while every admission on the worker waits
    # for the registry lock (bd-g5rxk). Flush only the named record or folder.
    # The recovery reserve's wrapper names the rch-wkr that runs this sweep,
    # and all that have the reserve have file-sync too.
    if [ -n "${RCH_RECOVERY_RESERVE_WKR-}" ] && [ "$#" -eq 2 ] && [ "$1" = -f ]; then
        "$RCH_RECOVERY_RESERVE_WKR" file-sync sync "$2"; return $?;
    fi;
    command sync "$@";
};
"#;

fn source_claim_gate_fragment(registry: &str) -> String {
    const GATE: &str = r#"
trap '' HUP;
__gc_source_recent_activity() {
    if __gc_recent_path=$(find "$1" -mmin -"$2" -print -quit); then
        if [ -n "$__gc_recent_path" ]; then return 0; fi;
        return 1;
    fi;
    printf 'RCH_GC_ACTIVITY_UNKNOWN %s\n' "$1" >&2;
    return 2;
};
__gc_source_realpath() {
    __gc_resolved=$(rch_realpath_m "$1" && printf '.') || return 1;
    __gc_resolved=${__gc_resolved%.}; __gc_resolved=${__gc_resolved%?};
    __gc_lines=$(printf '%s\n' "$__gc_resolved" | wc -l);
    __gc_cr=$(printf '\r');
    [ "$__gc_lines" -eq 1 ] || return 1;
    case "$__gc_resolved" in /*) ;; *) return 1;; esac;
    case "$__gc_resolved" in *"$__gc_cr"*) return 1;; esac;
};
__gc_source_roots_free() {
    # Compare every root one valid record names with the candidate. A record
    # can name dozens, and every admission on the worker waits while this lock
    # is held, so resolve them together instead of starting processes for each.
    set --;
    while IFS= read -r __gc_root || [ -n "$__gc_root" ]; do
        case "$__gc_root" in /*) ;; *) return 2;; esac;
        case "$__gc_root" in *//*|*/./*|*/../*|*/.|*/..) return 2;; esac;
        [ "$__gc_root" = / ] || [ "${__gc_root%/}" = "$__gc_root" ] || return 2;
        set -- "$@" "$__gc_root";
        if [ "$#" -ge 128 ]; then __gc_source_resolved_free "$@" || return $?; set --; fi;
    done < "$__gc_record";
    [ "$#" -eq 0 ] || __gc_source_resolved_free "$@";
};
__gc_source_resolved_free() {
    __gc_resolved=$(rch_realpath_m "$@" && printf '.') || return 2;
    __gc_resolved=${__gc_resolved%.}; __gc_cr=$(printf '\r');
    __gc_lf='
';
    case "$__gc_resolved" in *"$__gc_cr"*) return 2;; *"$__gc_lf") ;; *) return 2;; esac;
    # One line per root. A resolved path containing a line feed adds a line.
    __gc_unread=$#;
    while [ -n "$__gc_resolved" ]; do
        __gc_root=${__gc_resolved%%"$__gc_lf"*};
        __gc_resolved=${__gc_resolved#*"$__gc_lf"};
        __gc_unread=$((__gc_unread - 1));
        case "$__gc_root" in /*) ;; *) return 2;; esac;
        [ "$__gc_root" != / ] && [ "$__gc_candidate" != / ] || return 2;
        case "$__gc_candidate" in "$__gc_root"|"$__gc_root"/*) return 3;; esac;
        case "$__gc_root" in "$__gc_candidate"/*) return 3;; esac;
    done;
    [ "$__gc_unread" -eq 0 ] || return 2;
};
__gc_source_records_free() {
    __gc_source_realpath "$1" || return 2; __gc_candidate=$__gc_resolved;
    for __gc_record in "$__gc_source_registry"/*.claim "$__gc_source_registry"/*.pending; do
        [ -e "$__gc_record" ] || [ -L "$__gc_record" ] || continue;
        if ! rch_claim_record_valid "$__gc_record"; then
            [ "${2-}" != read-only ] || return 2;
            rch_claim_quarantine_pending "$__gc_source_registry" "$__gc_record" || return 2;
            continue;
        fi;
        __gc_source_roots_free || return $?;
    done;
    __gc_legacy_registry=${RCH_LEGACY_SOURCE_CLAIM_REGISTRY-};
    if [ -z "$__gc_legacy_registry" ] && [ "$__gc_source_registry" = "/var/tmp/rch-source-authority-locks/claims-v1" ]; then
        __gc_legacy_registry="/tmp/rch-source-authority-locks/claims-v1";
    fi;
    if [ -n "$__gc_legacy_registry" ] && [ "$__gc_legacy_registry" != "$__gc_source_registry" ] \
        && [ ! -L "$__gc_legacy_registry" ] && [ -d "$__gc_legacy_registry" ]; then
        for __gc_record in "$__gc_legacy_registry"/*.claim "$__gc_legacy_registry"/*.pending; do
            [ -e "$__gc_record" ] || [ -L "$__gc_record" ] || continue;
            if ! rch_claim_record_valid "$__gc_record"; then
                # Legacy active records can still authorize source activity.
                # Unknown ownership must stop GC, never disappear from its
                # inventory. Pending publication grants no activity and is
                # left untouched because this reader holds no legacy mutex.
                case "$__gc_record" in
                    *.claim)
                        printf 'RCH_GC_LEGACY_SOURCE_OWNERSHIP_UNKNOWN %s\n' "$__gc_record" >&2;
                        return 2;;
                    *) continue;;
                esac;
            fi;
            __gc_source_roots_free || return $?;
        done;
    fi;
};
__gc_source_inspect() {
    __gc_reservation="";
    [ ! -L "$1" ] && [ -d "$1" ] || return 2;
    [ ! -L "$__gc_source_registry" ] || return 2;
    [ ! -L "$__gc_source_registry/metadata.lock" ] || return 2;
    __gc_inspection_lock=0;
    if [ -d "$__gc_source_registry" ]; then
        [ -r "$__gc_source_registry" ] && [ -x "$__gc_source_registry" ] || return 2;
        [ -f "$__gc_source_registry/metadata.lock" ] || return 2;
        exec 8<"$__gc_source_registry/metadata.lock" || return 2;
        if ! flock -s 8; then exec 8>&-; return 2; fi;
        __gc_inspection_lock=1;
    elif [ -e "$__gc_source_registry" ]; then
        return 2;
    else
        # Distinguish an absent registry from an unsearchable parent. Preview
        # may observe absence; apply must still acquire the real transaction.
        __gc_parent=${__gc_source_registry%/*};
        while [ ! -e "$__gc_parent" ] && [ ! -L "$__gc_parent" ]; do
            [ "$__gc_parent" != / ] && [ -n "$__gc_parent" ] || return 2;
            __gc_parent=${__gc_parent%/*};
            [ -n "$__gc_parent" ] || __gc_parent=/;
        done;
        [ -d "$__gc_parent" ] && [ -x "$__gc_parent" ] || return 2;
    fi;
    __gc_inspection_status=0;
    if __gc_source_records_free "$1" read-only; then
        if rch_retained_source_gc_hold "$__gc_candidate"; then
            __gc_inspection_status=3;
        else
            __gc_retention_status=$?;
            [ "$__gc_retention_status" -eq 1 ] || __gc_inspection_status=2;
        fi;
    else
        __gc_records_status=$?;
        if [ "$__gc_records_status" -eq 3 ]; then __gc_inspection_status=1;
        else __gc_inspection_status=2; fi;
    fi;
    if [ "$__gc_inspection_lock" -eq 1 ]; then exec 8>&-; fi;
    return "$__gc_inspection_status";
};
__gc_source_yield() {
    # Sweeps call this once their claim is published. The claim alone fences
    # the candidate: a build's durable grant includes its target root, so an
    # overlapping admission meets the claim with or without this lock, while
    # the walk and removal that follow can outlast the nine seconds every
    # other admission on the worker waits for it (bd-mi576). Concurrent
    # sweeps stop waiting for each other's removal too, so a pressure sweep
    # may measure before another's removal lands. force-resync keeps FD8, and
    # so does a sweep that has spent the reserve (mode exclusive): its native
    # callbacks verify it. Every other production sweep has a shared lease on
    # the reserve, whose callbacks never look at FD8 (bd-g5rxk).
    [ -n "${__gc_reservation-}" ] || return 0;
    [ -z "${RCH_RECOVERY_RESERVE_FD-}" ] || [ "${RCH_RECOVERY_RESERVE_MODE-}" = shared ] || return 0;
    exec 8>&-; __gc_unlocked=1;
};
__gc_source_end() {
    if [ -n "${__gc_reservation-}" ]; then
        if [ "${__gc_unlocked-0}" = 1 ]; then
            __gc_unlocked=0;
            [ ! -L "$__gc_source_registry/metadata.lock" ] || return 1;
            exec 8>"$__gc_source_registry/metadata.lock" || return 1;
            if ! flock -x 8; then exec 8>&-; return 1; fi;
        fi;
        if [ -L "$__gc_reservation" ] || [ ! -f "$__gc_reservation" ]; then
            exec 8>&-; return 1;
        fi;
        __gc_actual=$(sha256sum -- "$__gc_reservation") || { exec 8>&-; return 1; };
        [ "${__gc_actual%% *}" = "$__gc_reservation_digest" ] || { exec 8>&-; return 1; };
        [ ! -L "$__gc_source_registry/released" ] || { exec 8>&-; return 1; };
        # Private like the registry: rch-wkr refuses a released folder that
        # others may write, and the umask of an ubuntu login is 002.
        (umask 077; mkdir -p -- "$__gc_source_registry/released") || { exec 8>&-; return 1; };
        __gc_receipt="$__gc_source_registry/released/${__gc_reservation##*/}";
        [ ! -e "$__gc_receipt" ] && [ ! -L "$__gc_receipt" ] || { exec 8>&-; return 1; };
        if ! mv -- "$__gc_reservation" "$__gc_receipt" || ! sync -f "$__gc_receipt" \
            || ! sync -f "$__gc_source_registry/released" || ! sync -f "$__gc_source_registry"; then
            exec 8>&-; return 1;
        fi;
        if ! rch_gc_reserve_claim settle "${__gc_reservation##*/}"; then
            exec 8>&-; return 1;
        fi;
        __gc_retention_minutes=${RCH_SOURCE_CLAIM_RETENTION_MINUTES:-1440};
        case "$__gc_retention_minutes" in ''|*[!0-9]*) __gc_retention_minutes=1440;; esac;
        # GC owns only its fc- retirement receipts. Source releases remain
        # recovery evidence, and cancellation receipts require their own
        # permanent-fence checks; their age cannot transfer authority to GC.
        __gc_tdir="$__gc_source_registry/released";
        find "$__gc_tdir" -maxdepth 1 -type f -name 'fc-*.claim' \
            ! -name "${__gc_reservation##*/}" -mmin +"$__gc_retention_minutes" -delete 2>/dev/null || true;
        __gc_reservation="";
    fi;
    exec 8>&-;
};
__gc_source_begin() {
    __gc_reservation=""; __gc_unlocked=0;
    [ ! -L "$__gc_source_registry" ] || return 2;
    [ ! -L "$__gc_source_registry/quarantine" ] || return 2;
    (umask 077; mkdir -p -- "$__gc_source_registry") || return 2;
    [ ! -L "$__gc_source_registry/metadata.lock" ] || return 2;
    exec 8>"$__gc_source_registry/metadata.lock" || return 2;
    if ! flock -x 8; then __gc_source_end; return 2; fi;
    if [ -L "$1" ]; then __gc_source_end; return 2; fi;
    if [ ! -e "$1" ]; then
        # Gone while this sweep waited for the registry lock: another
        # dispatcher's sweep, or the owning build's own teardown, removed it.
        # Nothing is left to collect, and nothing about it is unknown.
        printf 'RCH_GC_VANISHED %s\n' "$1" >&2;
        if ! __gc_source_end; then return 2; fi;
        return 4;
    fi;
    if [ ! -d "$1" ]; then __gc_source_end; return 2; fi;
    if __gc_source_records_free "$1"; then :; else
        __gc_records_status=$?;
        if ! __gc_source_end; then return 2; fi;
        if [ "$__gc_records_status" -eq 3 ]; then return 1; fi;
        return 2;
    fi;
    if rch_retained_source_gc_hold "$__gc_candidate"; then
        printf 'RCH_GC_RETENTION_HOLD %s marker=%s\n' "$__gc_candidate" "$rch_retained_marker" >&2;
        if ! __gc_source_end; then return 2; fi;
        return 3;
    else
        __gc_retention_status=$?;
    fi;
    if [ "$__gc_retention_status" -ne 1 ]; then
        __gc_source_end; return 2;
    fi;
    __gc_token=fc-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen | tr 'A-F' 'a-f') || { __gc_source_end; return 2; };
    case "$__gc_token" in *[!a-f0-9-]*) __gc_source_end; return 2;; esac;
    [ "${#__gc_token}" -eq 39 ] || { __gc_source_end; return 2; };
    for __gc_previous in "$__gc_source_registry/$__gc_token."* \
        "$__gc_source_registry/released/$__gc_token."* "$__gc_source_registry/cancelled/$__gc_token."* \
        "$__gc_source_registry/quarantine/$__gc_token."*; do
        if [ -e "$__gc_previous" ] || [ -L "$__gc_previous" ]; then __gc_source_end; return 2; fi;
    done;
    __gc_actual=$(printf '%s\n' "$__gc_candidate" | sha256sum) || { __gc_source_end; return 2; };
    __gc_reservation_digest=${__gc_actual%% *};
    __gc_pending="$__gc_source_registry/$__gc_token.$__gc_reservation_digest.pending";
    if ! rch_claim_write_atomic "$__gc_source_registry" "$__gc_pending" \
        "$__gc_reservation_digest" "$__gc_candidate"; then __gc_source_end; return 2; fi;
    __gc_active="$__gc_source_registry/$__gc_token.$__gc_reservation_digest.claim";
    if ! mv -- "$__gc_pending" "$__gc_active" || ! sync -f "$__gc_source_registry"; then
        __gc_source_end; return 2;
    fi;
    __gc_reservation=$__gc_active;
    # Publication precedes reserve binding; deletion can start only after the
    # spent generation durably names this exact claim. A failed bind grants no
    # removal and leaves the already published ownership record conservative.
    if ! rch_gc_reserve_claim bind "${__gc_reservation##*/}"; then
        exec 8>&-; return 2;
    fi;
};
"#;
    format!(
        "__gc_source_registry={}; {}\n{SOURCE_CLAIM_RECORD_HELPERS}\n{RETAINED_SOURCE_GC_GUARD}\n{REGISTRY_SYNC}{GATE}",
        shell_escape::escape(registry.into()),
        crate::recovery_reserve::GC_SHELL_HELPERS,
    )
}

/// The shared candidate-discovery preamble for worker-wide sweeps: canonicalize
/// `$base` (already validated by [`is_safe_reap_base`]), refuse shallow roots,
/// and write every candidate dir path into `$__tmpf` — the per-job/per-pid
/// `.rch-target-*` dirs at any depth under `$base`, plus the LEGACY
/// `rch_target_*` trees directly under the worker's tmp base (bead 6dj11: the
/// 2026-07-10 css incident class, which nothing else reaps). The tmp base is
/// `$TMPDIR` when set, else `/data/tmp`, else `/tmp`, and the legacy pass is
/// gated on it being at least two segments deep so a bare `/tmp` fallback is
/// deliberately never scanned (mirrors the `$base` depth guard).
///
/// The tmp base is resolved into `$__tmpscan` — canonicalized with `pwd -P`
/// exactly like `$__rt`, and empty when it must not be scanned. Canonicalizing
/// BOTH roots is what makes the string dedup sound: if one root were canonical
/// and the other not, the same physical directory could appear under two
/// spellings and be counted (and byte-capped) twice. The depth guard is applied
/// before AND after resolution, so a `/tmp` fallback that canonicalizes to a
/// deeper path (macOS `/private/tmp`) still does not become sweepable.
/// `$__tmpbase` itself remains the `mktemp` location.
///
/// `on_guard_exit` is the `sh` fragment run before `exit 0` on every guard
/// bail-out (e.g. printing an empty metrics line so callers always parse a
/// result). An incomplete discovery instead exits nonzero before any pass or
/// successful metrics. Complete argv paths are validated before entering the
/// line-oriented candidate list. The `find … > file` + `while read … < file`
/// shape keeps the caller's loop in the parent shell so counters survive.
/// Depth to scan under the worker's tmp base for dot-prefixed reap-class dirs.
///
/// rch stages pooled/per-job targets at
/// `<tmpbase>/rch/<project>/<hash>/.rch-target-<worker>-{pool,job,pid}-<key>`,
/// i.e. THREE levels below the tmp base — outside the sync-root (`$__rt`)
/// walk that every other pass uses. Before this, only the depth-1
/// `rch_target_*` legacy pass looked at the tmp base at all, so those trees
/// were never reaped and grew to 110-129 GB per worker while `rch gc`
/// truthfully reported "removed 0 dir(s), freed 0 MB". Six leaves headroom
/// for a deeper stage layout without turning the walk into a full-tree scan.
const TMPBASE_MAXDEPTH: u32 = 6;

/// Emit an in-place dedup of the candidate list held in `$<var>` that can never
/// truncate it.
///
/// The tmp-base pass can rediscover a dir the `$base` pass already listed (when
/// the sync root sits under the tmp base), and a duplicate would be counted
/// twice in the byte-cap pass's `total_kb`, over-evicting warm caches. The
/// obvious `sort -u F -o F` is safe with GNU sort on a healthy filesystem — but
/// this sweep runs precisely when a disk is FULL, and a sort that fails after
/// opening its output would leave the candidate list empty, so gc would reap
/// nothing exactly when it is needed most. Sorting into a fresh temp and moving
/// it over only on success keeps the original list intact on any failure; the
/// cost of a failed dedup is a duplicate entry, which the reap loop already
/// tolerates via its leading `[ -d "$d" ] || continue`.
fn dedup_candidate_file(var: &str) -> String {
    format!(
        "if __ded=$(rch_gc_mktemp); then \
           if TMPDIR=\"${{RCH_GC_SCRATCH:-$__tmpbase}}\" sort -u \"${var}\" -o \"$__ded\" 2>/dev/null; then mv -f \"$__ded\" \"${var}\"; \
           else rm -f \"$__ded\"; fi; \
         fi; "
    )
}

/// Capture both producer completion and the snapshot writer's status. Some
/// lsof versions return success after stdout hit ENOSPC, so redirecting the
/// producer straight to disk is insufficient. The native worker streams its
/// pipe into the existing snapshot and keeps it unreaped until group cleanup.
/// Shell job PIDs cannot provide that custody: a shell can reap before wait.
/// There is no in-band marker for process arguments or readlink paths to forge.
/// An absent or older worker leaves the inventory unavailable, never free.
const GC_SNAPSHOT_CAPTURE: &str = concat!(
    include_str!("wkr_locate.sh"),
    r#"
__gc_capture() {
  if [ "${__gc_snapshot_ready:-0}" != 1 ]; then
    if rch_wkr_locate &&
      __gc_snapshot_version=$("$RCH_WKR" control-capture snapshot-probe 8>&-) &&
      [ "$__gc_snapshot_version" = 'rch-wkr control-capture snapshot v1' ]; then
      __gc_snapshot_worker=$RCH_WKR
      __gc_snapshot_ready=1
    else
      printf '%s\n' 'RCH_GC_SNAPSHOT_UNAVAILABLE: deploy rch-wkr with native snapshot capture' >&2
      return 1
    fi
  fi
  # The supervising shell retains its metadata flock. Inventory producers
  # must not inherit that witness and keep the registry locked after it exits.
  "$__gc_snapshot_worker" control-capture snapshot 30000 "$@" 8>&-
};
__gc_linux_references() {
  [ -d /proc/self/fd ] || return 1
  # Never downgrade a failed or dangling system reader. An ordinary login
  # can get a successful lsof listing that omits every other user's files.
  if [ -e /usr/local/libexec/rch/gc-proc-references-v1 ] || [ -L /usr/local/libexec/rch/gc-proc-references-v1 ]; then
    __gc_capture "$1" /usr/local/libexec/rch/gc-proc-references-v1 && [ -s "$1" ] || return 1
    __hsrc=reader
  elif rch_wkr_locate && __proc_version=$("$RCH_WKR" control-capture proc-references-probe 8>&- 2>/dev/null) &&
    [ "$__proc_version" = 'rch-wkr proc-references v1' ]; then
    __gc_capture "$1" "$RCH_WKR" control-capture proc-references && [ -s "$1" ] || return 1
    __hsrc=proc
  elif [ "$2" = claims ]; then
    # Preserve the older claim-recovery protocol during a rolling upgrade.
    __gc_capture "$1" find /proc/[0-9]*/cwd /proc/[0-9]*/root /proc/[0-9]*/fd -maxdepth 1 -printf '%l\n' && [ -s "$1" ] || return 1
  else
    printf '%s\n' 'RCH_GC_CENSUS_UNAVAILABLE: deploy rch-wkr with proc-references v1' >&2
    return 1
  fi
}; "#
);

const GC_HANDLE_SNAPSHOT: &str = r#"
__held=""; __held_ok=0; __hsrc=none;
if __held=$(rch_gc_mktemp); then
  if [ -d /proc/self/fd ]; then
    if __gc_linux_references "$__held" targets; then __held_ok=1; fi
  elif __gc_os=$(uname -s 2>/dev/null) && [ "$__gc_os" = Darwin ] &&
    __gc_capture "$__held" lsof -w -n -P -F n && [ -s "$__held" ]; then
    __hsrc=lsof; __held_ok=1
  fi
fi; "#;

/// Shell fragment that builds the two GATE SNAPSHOTS every collection of a
/// pooled/cache dir is required to clear, plus the `__gc_gates_ok` helper that
/// tests one dir against them.
///
/// Two snapshots, taken ONCE per script run (not per candidate — a per-dir
/// `lsof +D` walks the whole tree, and a warm pool holds millions of inodes):
///
/// * `$__held` — every path currently open anywhere on the worker: each
///   process's cwd, root and open file descriptors. An installed census
///   reader (`/usr/local/libexec/rch/gc-proc-references-v1`, file
///   capabilities on non-root workers) is the only source when present, since
///   it can see other users' processes. Without it Linux requires the native
///   worker census, which refuses hidden or unreadable processes (bd-2cdie).
///   Only macOS uses `lsof -F n`. `$__held_ok` is 1 only when a snapshot was actually
///   produced by a successful command and checked writer. Raw lsof records
///   are filtered during matching, after capture has proved completion.
/// * `$__proc` — every process's full command line (`ps -ww -eo args=`), so a
///   build rooted at a dir is caught even when it holds no descriptor open at
///   the instant of the sweep (a `rustc` between writes, a `cargo` driver
///   whose child does the I/O). `$__proc_ok` is 1 only when the producer
///   succeeded and its snapshot is non-empty.
///
/// `__gc_gates_ok <dir>` returns 0 (safe to collect) ONLY when BOTH snapshots
/// exist AND neither matches the dir. Every failure mode — no `/proc`, no
/// `lsof`, no `ps`, an unwritable temp dir — leaves the corresponding `_ok`
/// flag at 0 and the helper returns non-zero, i.e. an unavailable gate makes a
/// dir INELIGIBLE. A false "busy" only wastes disk; a false "free" deletes a
/// live build.
///
/// Matching is exact-prefix via `awk index()`, never a regex: candidate paths
/// come from `find` output and must never be reinterpreted as a pattern. Both
/// production and consumption must succeed: a partial ENOSPC write or a failed
/// later read is unknown, never evidence that a directory is free.
fn gate_snapshot_fragment() -> String {
    let snapshots = concat!(
        "__proc=\"\"; __proc_ok=0; ",
        // The sweep's OWN process chain is excluded from the command-line
        // snapshot. `collect_paths_command` embeds the paths it is about to
        // remove into the script, so the shell running it has every one of
        // them in its argv — without this, the gate matches the sweep itself
        // and nothing is ever collected (the `pgrep -f` self-match trap, one
        // level up). Only ancestors are excluded: the snapshot is taken once,
        // before any candidate is examined, so transient children (`awk`,
        // `find`, `du`) that carry a candidate path are not in it.
        "__self_pids=\" $$ \"; __pp=$$; __i=0; ",
        "while [ \"$__i\" -lt 12 ]; do ",
        "  __pp=$(ps -o ppid= -p \"$__pp\" 2>/dev/null) || break; ",
        "  __pp=$(printf '%s' \"$__pp\" | tr -d ' '); ",
        "  case \"$__pp\" in ''|0|1) break;; *[!0-9]*) break;; esac; ",
        "  __self_pids=\"$__self_pids$__pp \"; __i=$((__i + 1)); ",
        "done; ",
        "if __proc=$(rch_gc_mktemp); then ",
        // A successful nonwide ps can silently truncate argv at COLUMNS and
        // omit the target path. Unsupported unlimited width is unknown.
        "  if __gc_capture \"$__proc\" ps -ww -eo pid=,args= && [ -s \"$__proc\" ]; then __proc_ok=1; fi; ",
        "fi; ",
        "__gc_handles() { ",
        "  if [ \"$__held_ok\" -ne 1 ]; then printf unknown; return 0; fi; ",
        "  if __evidence=$(RCH_GC_MATCH_PATH=\"$1\" awk -v source=\"$__hsrc\" ",
        "    'BEGIN {p=ENVIRON[\"RCH_GC_MATCH_PATH\"]} ",
        "     source==\"lsof\" {if (substr($0,1,1)!=\"n\") next; $0=substr($0,2)} ",
        "     $0==p || index($0, p \"/\")==1 {f=1; exit} END{print(f?\"held\":\"free\")}' \"$__held\"); ",
        "  then printf '%s' \"$__evidence\"; else printf unknown; fi; ",
        "}; ",
        "__gc_procs() { ",
        "  if [ \"$__proc_ok\" -ne 1 ]; then printf unknown; return 0; fi; ",
        "  if __evidence=$(RCH_GC_MATCH_PATH=\"$1\" awk -v skip=\"$__self_pids\" ",
        "    'BEGIN {p=ENVIRON[\"RCH_GC_MATCH_PATH\"]} ",
        "     { if (index(skip, \" \" $1 \" \") > 0) next; if (index($0, p) > 0) { f=1; exit } } ",
        "     END{print(f?\"held\":\"free\")}' \"$__proc\"); ",
        "  then printf '%s' \"$__evidence\"; else printf unknown; fi; ",
        "}; ",
        "__gc_gates_ok() { ",
        "  [ \"$(__gc_handles \"$1\")\" = free ] || return 1; ",
        "  [ \"$(__gc_procs \"$1\")\" = free ] || return 1; ",
        "  return 0; ",
        "}; ",
        "printf 'RCH_GC_GATES handles=%s handles_source=%s procs=%s\\n' \"$__held_ok\" \"$__hsrc\" \"$__proc_ok\"; ",
    );
    format!(
        "{}{GC_SNAPSHOT_CAPTURE}{GC_HANDLE_SNAPSHOT}{snapshots}",
        crate::recovery_reserve::GC_SHELL_HELPERS,
    )
}

/// Shell fragment removing the gate-snapshot temp files. Safe when a snapshot
/// was never created (`rm -f ""` is not attempted).
///
/// Written as `if`, NOT as `[ -n "$x" ] && rm -f "$x"`: the `&&` form yields
/// exit status 1 when the variable is empty, and this fragment is the LAST
/// statement of the enumeration script — a worker whose `mktemp` failed would
/// have made the whole read-only enumeration look like a failed command.
fn gate_snapshot_cleanup() -> &'static str {
    "if [ -n \"$__held\" ]; then rm -f \"$__held\"; fi; \
     if [ -n \"$__proc\" ]; then rm -f \"$__proc\"; fi; "
}

/// The same fail-closed descriptor/cwd and process-argument observations used
/// by worker GC. Local staging cleanup takes these snapshots after acquiring
/// its source claim, and must run the returned cleanup after the observation.
/// The fragment defines `__gc_handles`, `__gc_procs`, and `__gc_gates_ok`.
pub fn gc_liveness_guard_fragments() -> (String, &'static str) {
    (gate_snapshot_fragment(), gate_snapshot_cleanup())
}

/// Check each scheduled TTL candidate before publishing a source claim.
///
/// Order matters: the cheap whole-tree `-mmin` idle test runs FIRST and simply
/// `continue`s, so active builds avoid two `awk` scans per directory. The
/// checked traversal under the claim still has final authority over age.
fn ttl_collect_gate(idle_minutes: u64, trigger: &str) -> String {
    format!(
        "[ -d \"$d\" ] || continue; \
         if find \"$d\" -mmin -{idle_minutes} -print -quit 2>/dev/null | grep -q .; then continue; fi; \
         if ! __gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP {trigger} gate %s\\n' \"$d\"; continue; fi; "
    )
}

/// Shell helper `__gc_select <file> <glob>...`: append to `<file>` every path
/// in the sweep's one discovery list (`$__all`) whose basename matches one of
/// the globs. The globs are the same `find -name` patterns the passes used to
/// walk the tree with, matched by `case`, so selection cannot drift from
/// discovery. `__gc_in_scope <path>` is the scope of one root's cap and
/// pressure passes: the root's own tree plus the worker's temp base, which
/// every root shares. Without a selected root everything is in scope.
const SELECT_CANDIDATES: &str = "__gc_in_scope() { \
    [ -n \"${__gc_select_root:-}\" ] || return 0; \
    case \"$1\" in \"$__gc_select_root\"|\"$__gc_select_root\"/*) return 0;; esac; \
    [ -n \"$__tmpscan\" ] || return 1; \
    case \"$1\" in \"$__tmpscan\"|\"$__tmpscan\"/*) return 0;; esac; \
    return 1; \
  }; \
  __gc_select() { \
    __sel_out=$1; shift; \
    while IFS= read -r __sel_d; do \
      __gc_in_scope \"$__sel_d\" || continue; \
      __sel_b=${__sel_d##*/}; \
      for __sel_p in \"$@\"; do \
        case \"$__sel_b\" in $__sel_p) \
          printf '%s\\n' \"$__sel_d\" >> \"$__sel_out\" || __gc_discovery_failed; break;; esac; \
      done; \
    done < \"$__all\" || __gc_discovery_failed; \
  }; ";

/// The roots whose cap and pressure passes have anything to look at, written
/// to `$__gc_scopes`: `own <root>` when a candidate outside the temp base
/// lies in its tree, `temp <root>` when it only shares the temp base. One
/// process reads both lists, because a worker's sweep can name 1,400 roots.
const SELECT_SCOPES: &str = r#"RCH_GC_TMPSCAN=$__tmpscan LC_ALL=C awk '
  function within(path, root) { return path == root || substr(path, 1, length(root) + 1) == root "/" }
  BEGIN { temp = ENVIRON["RCH_GC_TMPSCAN"] }
  NR == FNR { if (temp != "" && within($0, temp)) shared = 1; else own[++owned] = $0; next }
  {
    for (i = 1; i <= owned; i++) if (within(own[i], $0)) { print "own " $0; next }
    if (shared) print "temp " $0
  }' "$__all" "$__gc_roots" > "$__gc_scopes" || __gc_discovery_failed; "#;

/// Every root without candidates of its own sees the same ones, those in the
/// temp base, so visiting each of them repeats one pass. Visit one that is on
/// the temp base's filesystem, where the pressure pass can act on them, and
/// at most one other before it for the byte cap, which is the same for all.
const VISIT_SHARED_SCOPE_ONCE: &str = "__gc_scope=${__rt%% *}; __rt=${__rt#* }; \
    if [ \"$__gc_scope\" = temp ]; then \
      [ \"$__gc_temp_visited\" != all ] || continue; \
      __rt_mnt=$(__gc_df_field \"$__rt\" mount) || __rt_mnt=\"\"; \
      if [ -n \"$__rt_mnt\" ] && [ \"$__rt_mnt\" = \"$__gc_temp_mnt\" ]; then __gc_temp_visited=all; \
      elif [ \"$__gc_temp_visited\" = none ]; then __gc_temp_visited=cap; \
      else continue; fi; \
    fi; ";

/// `-name` alternatives for one `find`, in the order given.
fn find_name_alternatives(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| format!("-name \"{name}\""))
        .collect::<Vec<_>>()
        .join(" -o ")
}

/// Validate complete `find -exec` argv paths before writing line records.
/// Checking after `find -print` cannot distinguish an embedded newline from
/// another candidate, including an absolute path outside every scan root.
/// `$0` is the caller's diagnostic marker, never a discovered path.
///
/// A path that holds a line break is left out, so its folder is kept. It used
/// to fail the whole discovery: one such folder, left by a test, stopped all
/// cleanup on its worker until somebody removed it.
const DISCOVERY_PATH_RECORDS: &str = r#"__discover='__cr=$(printf "\r")
__odd=
for candidate do
    case "$candidate" in *"
"*|*"$__cr"*) __odd=1; continue;; esac
    printf "%s\n" "$candidate" || { printf "RCH_GC_DISCOVERY_RECORD_FAILED\n" >&2; exit 1; }
done
[ -z "$__odd" ] || printf "%s\n" "$0" >&2'; "#;

/// `__gc_drop_mounted <list> <root> <file with more roots>` takes the folders
/// out of a list of candidates that must stay because of a mount (bd-igg12):
///
/// - those with something mounted at or in them,
/// - all that the walk found inside a mount below its root. When a test binds
///   `/` into its temp folder, the caches of all projects show up there under
///   other paths, which no claim and no running process names. The report has
///   one line for each such mount, `behind:<mount point>`. Without more roots
///   it has none: such a caller has no use for any other disk.
///
/// Mounts at or above the root are the worker's own disks. Later passes thus
/// never measure or search such a folder. That would fail in a FUSE mount
/// without its process and end the sweep, and the size limit would count what
/// is mounted. [`MOUNT_GUARD_SHELL`] still looks right before each removal.
const DROP_MOUNTED: &str = r#"__gc_drop_mounted() {
  if [ ! -e /proc/self/mountinfo ] && [ "$(uname -s)" = Darwin ]; then return 0; fi
  __gc_kept=$(rch_gc_mktemp) || return 1
  if RCH_GC_ROOT=$2 LC_ALL=C awk '
    function listed(path,  i, c, out) {
      if (path !~ /[ \t\\]/) return path
      for (i = 1; i <= length(path); i++) {
        c = substr(path, i, 1)
        if (c == " ") c = "\\040"; else if (c == "\t") c = "\\011"; else if (c == "\\") c = "\\134"
        out = out c
      }
      return out
    }
    # As a string: busybox awk takes the backslash of /[^\/]/ for a character.
    BEGIN { name = "/[^/]*$"; root[listed(ENVIRON["RCH_GC_ROOT"])] = 1 }
    part == 1 {
      mounts = 1; mount[$5] = 1
      for (up = $5; up != ""; sub(name, "", up)) holds[up] = $5
      next
    }
    part == 2 { root[listed($0)] = 1; more = 1; next }
    {
      path = listed($0)
      if (path in holds) why = "mounted:" holds[path]
      else {
        for (up = path; up != "" && !(up in root) && !(up in mount); ) sub(name, "", up)
        if (up == "" || (up in root)) { print; next }
        why = "behind:" up
        if (!more || told[up]++) next
      }
      print "RCH_GC_SKIP discovery " why " " $0 | "cat >&3"
    }
    END { if (!mounts) exit 1 }
  ' part=1 /proc/self/mountinfo part=2 "$3" part=3 "$1" 3>&1 > "$__gc_kept" &&
    mv -f "$__gc_kept" "$1"; then return 0; fi
  rm -f -- "$__gc_kept"; return 1
}; "#;

/// `__gc_walk <root> <maxdepth> <find name expression>...` writes the
/// validated record of every matching directory under one scan root.
///
/// A non-root GC login meets directories it can neither list nor enter: a
/// root-owned `lost+found` or quarantine, another user's 0700 tree, a test
/// fixture left at mode 000. Nothing below one can be enumerated, measured or
/// removed by this login, yet a single one made find exit 1, and that aborted
/// every collection on the worker (RCH_GC_DISCOVERY_INCOMPLETE on hz2-4,
/// ovh-a, ts1 and trj since 40d410c8, bd-8wgjb). GNU find therefore prunes
/// a directory this login cannot both list and search instead of reporting
/// it. A candidate-named directory is still matched before that test, as
/// before. The root itself must be listable, every other walk failure still
/// aborts, and a find without `-readable`/`-executable` (BSD) keeps the
/// strict walk.
///
/// The worker temp base is shared with every other job on the host, so a
/// short-lived entry can vanish between find's readdir and its stat. Each
/// such entry made find exit 1, and the whole sweep failed (a
/// `/data/tmp/recovery-*.done.started` marker or a Chrome profile under
/// `/var/folders`; 17 aborted sweeps on 8 workers in 36 hours, bd-putwo). A
/// vanished entry can be neither measured nor removed, so a find that
/// supports `-ignore_readdir_race` (GNU and BSD) skips only that error. It
/// still reports a vanished starting point and every other walk failure.
///
/// The option does not cover a directory removed between its stat and its
/// opening. A walk is used all the same when its only complaints are such
/// directories below the starting point and all of them are gone (bd-lvebw):
/// what no longer exists cannot be removed. Repeating the walk did not help
/// on a busy worker, where every walk met another one (18 lost sweeps in 88
/// cycles). It is still repeated, twice at most, when a directory reported
/// missing is there again or its name cannot be read back from the message,
/// because find escapes quotes, backslashes and, in the C locale, everything
/// that is not ASCII. Every other complaint aborts, and a failed walk leaves
/// no records behind.
///
/// A FUSE mount whose process is gone cannot even be examined, by nobody and
/// until it is unmounted. Such mounts are the one other complaint after which
/// the rest of the walk is used (bd-igg12), alone or beside vanished ones.
///
/// On macOS the temp base also holds a `TemporaryItems` folder for the login
/// and for many system services. Opening a protected one blocks for about ten
/// seconds and then fails with "Interrupted system call", every time, which
/// failed each sweep of such a Mac. rch keeps its own trees under `rch/`, so
/// these folders are skipped in the rest of the temp base and nowhere else.
const DISCOVERY_WALK: &str = r#"__gc_prune_denied=0
if find / -maxdepth 0 -readable -executable -prune >/dev/null 2>&1; then __gc_prune_denied=1; fi
__gc_race=
if find / -maxdepth 0 -ignore_readdir_race -prune >/dev/null 2>&1; then __gc_race=-ignore_readdir_race; fi
__gc_apple=
if [ "$(uname -s)" = Darwin ]; then __gc_apple=$__tmpscan; fi
__gc_walk_once() {
  if [ "$__gc_prune_denied" -eq 1 ]; then
    LC_ALL=C find "$__gc_walk_root" -maxdepth "$__gc_walk_depth" ${__gc_race:+"$__gc_race"} \
      -type d \( -name TemporaryItems -path "${__gc_apple:-//}/*" ! -path "$__gc_apple/rch/*" -prune \
      -o \( "$@" \) -prune \
      -exec sh -c "$__discover" RCH_GC_DISCOVERY_SKIPPED_PATH {} + \
      -o \( ! -readable -o ! -executable \) -prune \)
  else
    LC_ALL=C find "$__gc_walk_root" -maxdepth "$__gc_walk_depth" ${__gc_race:+"$__gc_race"} \
      -type d \( -name TemporaryItems -path "${__gc_apple:-//}/*" ! -path "$__gc_apple/rch/*" -prune \
      -o \( "$@" \) -prune \
      -exec sh -c "$__discover" RCH_GC_DISCOVERY_SKIPPED_PATH {} + \)
  fi
}
__gc_walk_lost_only_gone() {
  [ "$(cd "$__gc_walk_root" 2>/dev/null && pwd -P)" = "$__gc_walk_root" ] || return 1
  printf '%s\n' "$__gc_walk_err" | (
    __gc_gone=0
    while IFS= read -r __gc_line; do
      case "$__gc_line" in
        RCH_GC_DISCOVERY_SKIPPED_PATH) continue ;;
        'find: '*': Transport endpoint is not connected') continue ;;
        'find: '*': No such file or directory') ;;
        *) exit 1 ;;
      esac
      __gc_line=${__gc_line#find: }
      __gc_line=${__gc_line%: No such file or directory}
      case "$__gc_line" in "'"*"'") __gc_line=${__gc_line#?}; __gc_line=${__gc_line%?} ;; esac
      case "$__gc_line" in
        *[\'\\]*) exit 1 ;;
        "$__gc_walk_root"/?*) ;;
        *) exit 1 ;;
      esac
      if [ -e "$__gc_line" ] || [ -L "$__gc_line" ]; then exit 1; fi
      __gc_gone=1
    done
    [ "$__gc_gone" -eq 1 ]
  )
}
__gc_walk() {
  __gc_walk_root=$1; __gc_walk_depth=$2; shift 2
  if [ ! -r "$__gc_walk_root" ] || [ ! -x "$__gc_walk_root" ]; then
    printf 'RCH_GC_DISCOVERY_UNREADABLE_ROOT\n' >&2; return 1
  fi
  __gc_walk_out=$(rch_gc_mktemp) || return 1
  __gc_walk_left=3
  until __gc_walk_err=$(__gc_walk_once "$@" 2>&1 > "$__gc_walk_out"); do
    __gc_walk_dead=': Transport endpoint is not connected$'
    if printf '%s\n' "$__gc_walk_err" | grep -q "$__gc_walk_dead" &&
       ! printf '%s\n' "$__gc_walk_err" |
         grep -qvE "$__gc_walk_dead|^RCH_GC_DISCOVERY_SKIPPED_PATH\$"; then break; fi
    if __gc_walk_lost_only_gone; then
      __gc_walk_err=$(printf '%s\n' "$__gc_walk_err" |
        grep -E "$__gc_walk_dead|^RCH_GC_DISCOVERY_SKIPPED_PATH\$")
      break
    fi
    __gc_walk_left=$((__gc_walk_left - 1))
    if [ "$__gc_walk_left" -eq 0 ] || [ -z "$__gc_walk_err" ] ||
       printf '%s\n' "$__gc_walk_err" |
         grep -qvE "$__gc_walk_dead|: No such file or directory\$|^RCH_GC_DISCOVERY_SKIPPED_PATH\$"; then
      printf '%s\n' "$__gc_walk_err" >&2
      rm -f -- "$__gc_walk_out"; return 1
    fi
  done
  [ -z "$__gc_walk_err" ] || printf '%s\n' "$__gc_walk_err" >&2
  cat -- "$__gc_walk_out" || { rm -f -- "$__gc_walk_out"; return 1; }
  rm -f -- "$__gc_walk_out"
}; "#;

// Negotiate GNU-style discovery even for one root. A single mirror can
// contain hundreds of thousands of directories (bd-yirm8). The original
// v1 reply selects the existing per-root algorithm during rolling upgrades.
// Unknown replies, failed probes and incomplete native walks never select
// another implementation or reach a collection pass.
const DISCOVERY_NEGOTIATE: &str = r#"__gc_native=0
if [ "$__gc_prune_denied" = 1 ] && [ "$__gc_snapshot_ready" = 1 ]; then
  __gc_probe=$(RCH_GC_DISCOVERY_PROBE=1 "$__gc_snapshot_worker" cache-inventory probe 8>&- && printf '.') || {
    printf 'RCH_GC_DISCOVERY_UPGRADE_REQUIRED: install rch-wkr with cache-inventory v1\n' >&2
    __gc_discovery_failed
  }
  case "$__gc_probe" in
    "rch-wkr cache-inventory v1 discover v1$__lf.") __gc_native=1 ;;
    "rch-wkr cache-inventory v1$__lf.") ;;
    *) __gc_discovery_failed ;;
  esac
fi; "#;

/// `names` is every directory basename ANY pass of this script will look at.
/// The tree is walked once for all of them (bd-2bsz0): a depth-8 walk of a
/// worker's mirror root took 350-440 s with a cold dentry cache, and the
/// sweep used to repeat it in every pass.
enum DiscoveryRoots<'a> {
    Inline(&'a [&'a str]),
    Stdin { count: usize },
}

// A root is absolute, so this record cannot be confused with a root. Its
// count is bound into the small reserve payload, outside the input stream.
const DISCOVERY_ROOTS_COMPLETE: &str = "RCH_GC_ROOTS_COMPLETE";

fn candidate_discovery_preamble(
    roots: DiscoveryRoots<'_>,
    on_guard_exit: &str,
    names: &[&str],
) -> String {
    // Resolve the worker temp base exactly as cache creation does. One process
    // census, temp-root walk and dedup serve the whole request; a missing root
    // must not hide the remaining registered aliases.
    //
    // Keep the membership check in the shell. Reading the ordered roots file
    // for each new root cost 14–20 million single-byte reads on busy workers
    // (bd-jxt2y). LF is forbidden in resolved paths. Quote the full delimited
    // key so glob characters are literal and a parent never hides a child
    // with its own depth budget. Unset any inherited export attribute first:
    // the bounded list can exceed the OS limit on a single environment entry.
    let tmp_base_prelude = crate::gc_roots::remote_cargo_home_base_prelude();
    let tmp_base_var = crate::gc_roots::RCH_CARGO_HOME_BASE_VAR;
    let patterns = names
        .iter()
        .map(|name| shell_escape::escape((*name).into()).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let (root_input, root_loop, root_end) = match roots {
        DiscoveryRoots::Inline(bases) => {
            let bases = bases
                .iter()
                .map(|base| shell_escape::escape((*base).into()).into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            (
                String::new(),
                format!("for base in {bases}; do "),
                "done; ".to_owned(),
            )
        }
        DiscoveryRoots::Stdin { count } => (
            format!(
                "__gc_requested=$(rch_gc_mktemp) || __gc_discovery_failed; \
                 cat > \"$__gc_requested\" || __gc_discovery_failed; \
                 awk -v expected={count} '\
                   NR <= expected {{ if (substr($0, 1, 1) != \"/\") exit 1; next; }} \
                   NR == expected + 1 && $0 == \"{DISCOVERY_ROOTS_COMPLETE}\" {{ complete = 1; next; }} \
                   {{ exit 1; }} \
                   END {{ if (NR != expected + 1 || !complete) exit 1; }}' \
                   \"$__gc_requested\" || __gc_discovery_failed; "
            ),
            format!(
                "while IFS= read -r base; do \
                 [ \"$base\" != {DISCOVERY_ROOTS_COMPLETE} ] || break; "
            ),
            "done < \"$__gc_requested\"; rm -f -- \"$__gc_requested\"; ".to_owned(),
        ),
    };
    format!(
        "set -u; \
         __lf='\n'; __cr=$(printf '\\r'); \
         {tmp_base_prelude}; \
         __tmpbase=\"${{{tmp_base_var}}}\"; \
         case \"$__tmpbase\" in *\"$__lf\"*|*\"$__cr\"*) printf 'RCH_GC_DISCOVERY_INCOMPLETE invalid-temp-root\\n' >&2; exit 1;; esac; \
         __tmpscan=\"\"; \
         case \"$__tmpbase\" in /*/*) \
           if __tmpscan=$(cd \"$__tmpbase\" 2>/dev/null && pwd -P && printf '.'); then \
             __tmpscan=${{__tmpscan%.}}; __tmpscan=${{__tmpscan%\"$__lf\"}}; \
           else __tmpscan=\"\"; fi;; esac; \
         case \"$__tmpscan\" in *\"$__lf\"*|*\"$__cr\"*) printf 'RCH_GC_DISCOVERY_INCOMPLETE invalid-temp-root\\n' >&2; exit 1;; esac; \
         case \"$__tmpscan\" in /*/*) ;; *) __tmpscan=\"\";; esac; \
         if [ -n \"$__tmpscan\" ] && [ ! \"$__tmpbase\" -ef \"$__tmpscan\" ]; then \
           printf 'RCH_GC_DISCOVERY_INCOMPLETE changed-temp-root\\n' >&2; exit 1; fi; \
         __gc_snapshot_ready=0; \
         {gates}\
         __all=$(rch_gc_mktemp) || {{ {cleanup}{on_guard_exit}exit 0; }}; \
         __gc_roots=$(rch_gc_mktemp) || {{ rm -f \"$__all\"; {cleanup}{on_guard_exit}exit 0; }}; \
         __gc_requested=\"\"; \
         __gc_discovery_failed() {{ \
           printf 'RCH_GC_DISCOVERY_INCOMPLETE\\n' >&2; \
           [ -z \"$__gc_requested\" ] || rm -f -- \"$__gc_requested\"; \
           rm -f \"$__all\" \"$__gc_roots\"; {cleanup}exit 1; \
         }}; \
         {DISCOVERY_PATH_RECORDS}\
         {DISCOVERY_WALK}\
         {root_input}\
         {DISCOVERY_NEGOTIATE}\
         __gc_count=0; \
         __gc_select_root=\"\"; \
         unset __gc_seen; __gc_seen=$__lf; \
         {root_loop}\
           printf 'RCH_GC_ROOT base %s\\n' \"$base\"; \
           if [ ! -d \"$base\" ]; then printf 'RCH_GC_ROOT_SKIPPED %s missing\\n' \"$base\"; continue; fi; \
           __rt=$(cd \"$base\" 2>/dev/null && pwd -P && printf '.') || {{ printf 'RCH_GC_ROOT_SKIPPED %s unresolvable\\n' \"$base\"; continue; }}; \
           __rt=${{__rt%.}}; __rt=${{__rt%\"$__lf\"}}; \
           case \"$__rt\" in *\"$__lf\"*|*\"$__cr\"*) __gc_discovery_failed;; esac; \
           [ -n \"$__rt\" ] || {{ printf 'RCH_GC_ROOT_SKIPPED %s unresolvable\\n' \"$base\"; continue; }}; \
           case \"$__rt\" in */*/*) ;; *) printf 'RCH_GC_ROOT_SKIPPED %s too-shallow\\n' \"$base\"; continue;; esac; \
           case \"$__rt\" in *[[:cntrl:]]*|*..*) printf 'RCH_GC_ROOT_SKIPPED %s unsafe-resolved\\n' \"$base\"; continue;; esac; \
           [ \"$base\" -ef \"$__rt\" ] || {{ printf 'RCH_GC_ROOT_SKIPPED %s changed-resolution\\n' \"$base\"; continue; }}; \
           printf 'RCH_GC_ROOT resolved %s\\n' \"$__rt\"; \
           case \"$__gc_seen\" in *\"$__lf$__rt$__lf\"*) continue;; esac; \
           __gc_seen=\"$__gc_seen$__rt$__lf\"; \
           printf '%s\\n' \"$__rt\" >> \"$__gc_roots\" || __gc_discovery_failed; \
           __gc_count=$((__gc_count + 1)); \
           if [ \"$__gc_native\" = 0 ]; then \
             if ! __gc_walk \"$__rt\" 8 {name_alternatives} >> \"$__all\"; \
             then __gc_discovery_failed; fi; \
           fi; \
         {root_end}\
         unset __gc_seen; \
         if [ \"$__gc_native\" = 1 ] && [ \"$__gc_count\" -gt 0 ]; then \
           \"$__gc_snapshot_worker\" cache-inventory discover \"$__gc_count\" {patterns} \
             < \"$__gc_roots\" >> \"$__all\" 8>&- || __gc_discovery_failed; \
         fi; \
         printf 'RCH_GC_ROOT tmp %s\\n' \"$__tmpscan\"; \
         if [ -n \"$__tmpscan\" ]; then \
           if ! __gc_walk \"$__tmpscan\" 1 -name \"rch_target_*\" >> \"$__all\"; \
           then __gc_discovery_failed; fi; \
           if ! __gc_walk \"$__tmpscan\" {TMPBASE_MAXDEPTH} {name_alternatives} >> \"$__all\"; \
           then __gc_discovery_failed; fi; \
         fi; \
         {dedup}\
         {DROP_MOUNTED}\
         __gc_drop_mounted \"$__all\" \"$__tmpscan\" \"$__gc_roots\" || __gc_discovery_failed; \
         {SELECT_CANDIDATES}\
         __tmpf=$(rch_gc_mktemp) || {{ rm -f \"$__all\" \"$__gc_roots\"; {cleanup}{on_guard_exit}exit 0; }}; \
         __gc_select \"$__tmpf\" \".rch-target-*-job-*\" \".rch-target-*-pid-*\" \"rch_target_*\"; ",
        gates = gate_snapshot_fragment(),
        cleanup = gate_snapshot_cleanup(),
        dedup = dedup_candidate_file("__all"),
        name_alternatives = find_name_alternatives(names),
    )
}

// Bound the number of roots and validate every complete path before building
// either script. Together with is_safe_gc_base's 4096-byte path limit this
// bounds allocation, including shell quoting. Do not impose an argv budget:
// SshClient streams large programs through remote_shell_command's `sh -s`
// transport, without putting their source back in a `sh -c` argument. The
// former 32 KiB limit discarded valid recorded-root inventories (bd-a7lp5).
// The scan is the union of configured roots and the independently bounded
// worker inventory. Reusing the inventory's limit for that union rejects all
// recorded roots when a full inventory accompanies even one configured root.
pub const MAX_DISCOVERY_ROOTS: usize = 2 * crate::gc_roots::SOURCE_CLAIM_ROOTS_MAX_ROOTS;

fn validate_discovery_roots(bases: &[String]) -> Result<Vec<&str>, String> {
    if bases.is_empty() || bases.len() > MAX_DISCOVERY_ROOTS {
        return Err(format!(
            "GC requires between 1 and {MAX_DISCOVERY_ROOTS} scan roots"
        ));
    }
    for base in bases {
        if !is_safe_gc_base(base) {
            return Err(format!("unsafe GC scan root {base:?}"));
        }
    }
    Ok(bases.iter().map(String::as_str).collect())
}

/// Minimum non-zero pooled idle window in minutes (24h). Pooled dirs are warm
/// caches; the builder floors any smaller non-zero window to this as a last
/// defense behind the config-level validation.
pub const MIN_POOLED_IDLE_MINUTES: u64 = 24 * 60;

/// Build the worker-wide sweep script shared by the daemon's periodic reaper
/// (`rchd::stale_target_reap`) and the on-demand `rch gc` — one builder so the
/// two can never drift (bead 6dj11). Applies [`reap_loop_body`] to every
/// candidate from [`candidate_discovery_preamble`] and prints a final
/// `RCH_WORKER_REAP_METRICS removed=<n> freed_kb=<kb>` line after a complete
/// discovery. Incomplete discovery aborts before any reclamation or metrics.
///
/// `pooled_idle_minutes` adds a SECOND pass over the pooled
/// `.rch-target-*-pool-*` dirs with its own (much longer) idle window —
/// `None` skips pooled dirs entirely. Pooled dirs are reused warm caches, so
/// they only reap after e.g. seven idle days (a pool key nobody has built for
/// a week is a corpse, not a cache); non-zero windows are floored at
/// [`MIN_POOLED_IDLE_MINUTES`]. Same counters, same predicate, one metrics
/// line covering both passes.
///
/// `escaped_base` MUST already be validated with [`is_safe_gc_base`]; the
/// builder quotes it as one literal shell operand.
#[must_use]
pub fn worker_sweep_command(
    escaped_base: &str,
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
) -> String {
    worker_sweep_command_with_registry(
        escaped_base,
        idle_minutes,
        pooled_idle_minutes,
        max_cache_kb,
        SOURCE_CLAIM_REGISTRY,
    )
}

/// [`worker_sweep_command`] against an explicit source-ownership registry,
/// for sweeps (and tests) that must not consult the worker's real one.
#[must_use]
pub fn worker_sweep_command_with_registry(
    escaped_base: &str,
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
    registry: &str,
) -> String {
    worker_sweep_script(
        DiscoveryRoots::Inline(&[escaped_base]),
        idle_minutes,
        pooled_idle_minutes,
        max_cache_kb,
        None,
        None,
        registry,
    )
}

/// [`worker_sweep_command`] plus the disk-pressure pass: while the sweep
/// root's filesystem has less than `low_disk_permille` / 1000 of its size
/// free, evict reap-class dirs oldest first until it is back above. rchd
/// passes its placement line (critical ratio plus headroom), so a worker that
/// placement has zeroed reclaims its own idle caches. The pass is bounded by
/// the same floors as the byte cap: the short idle window, both liveness
/// gates and the source registry.
#[must_use]
pub fn worker_sweep_command_under_pressure(
    escaped_base: &str,
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
    low_disk_permille: u64,
) -> String {
    worker_sweep_command_under_pressure_with_registry(
        escaped_base,
        idle_minutes,
        pooled_idle_minutes,
        max_cache_kb,
        low_disk_permille,
        SOURCE_CLAIM_REGISTRY,
    )
}

/// [`worker_sweep_command_under_pressure`] against an explicit
/// source-ownership registry (tests).
#[must_use]
pub fn worker_sweep_command_under_pressure_with_registry(
    escaped_base: &str,
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
    low_disk_permille: u64,
    registry: &str,
) -> String {
    worker_sweep_script(
        DiscoveryRoots::Inline(&[escaped_base]),
        idle_minutes,
        pooled_idle_minutes,
        max_cache_kb,
        (low_disk_permille != 0).then_some(low_disk_permille),
        None,
        registry,
    )
}

/// Sweep a validated set of worker roots with one discovery walk per physical
/// root and one pair of process/descriptor snapshots for the entire request.
///
/// Missing roots do not hide later ones. Aliases and overlapping trees produce
/// one candidate inventory, while byte caps and pressure eviction retain their
/// existing per-root scope (including the shared worker temp base). Each
/// removal still passes the source-ownership and live-process gates.
///
/// This command already includes the recovery reserve. The root inventory
/// travels on stdin outside its compressed argv payload, so neither the
/// packed worker argument nor the expanded shell argv grows with the roots.
/// The worker stages and checks the complete framed list in reserve-backed
/// scratch before discovering any candidate; a truncated list cannot sweep.
///
/// `room_kb` is the free space at which the worker admits another build. The
/// pressure pass also evicts up to it if idle caches can make that much room.
pub fn worker_sweep_command_for_roots_under_pressure(
    bases: &[String],
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
    low_disk_permille: u64,
    room_kb: Option<u64>,
) -> Result<String, String> {
    worker_sweep_command_for_roots_under_pressure_with_registry(
        bases,
        idle_minutes,
        pooled_idle_minutes,
        max_cache_kb,
        low_disk_permille,
        room_kb,
        SOURCE_CLAIM_REGISTRY,
    )
}

/// The multi-root, reserve-backed sweep against an explicit ownership
/// registry. Native worker integration tests use a private registry so they
/// cannot borrow or mutate the host's production recovery state.
pub fn worker_sweep_command_for_roots_under_pressure_with_registry(
    bases: &[String],
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
    low_disk_permille: u64,
    room_kb: Option<u64>,
    registry: &str,
) -> Result<String, String> {
    let bases = validate_discovery_roots(bases)?;
    let script = worker_sweep_script(
        DiscoveryRoots::Stdin { count: bases.len() },
        idle_minutes,
        pooled_idle_minutes,
        max_cache_kb,
        (low_disk_permille != 0).then_some(low_disk_permille),
        room_kb,
        registry,
    );
    Ok(with_streamed_gc_roots(&bases, registry, &script))
}

/// Raise the pressure pass's line to `room_kb` when idle caches can reach it.
///
/// A worker refuses a build once its free space, less what running builds have
/// reserved, no longer covers the new one. That line moves with the ledger and
/// usually lies far above the placement line: hz3 refused builds 7 to 36 GiB
/// short while it kept 56 GiB of pools idle for two hours or more (bd-7896d).
///
/// It can also lie above everything the idle caches hold. Evicting then would
/// cost each project its warm cache and still not admit the build. So add up,
/// oldest first, what the pressure pass could take under its own conditions,
/// and stop as soon as the sum is enough. The rows a worker reports carry no
/// path, so this covers the filesystem of the first root, the project mirrors.
fn room_line_pass(room_kb: u64) -> String {
    let idle_minutes = u64::from(MIN_IDLE_HOURS) * 60;
    format!(
        "IFS= read -r __rt < \"$__gc_scopes\" || __rt=\"\"; __rt=${{__rt#* }}; \
         if __gc_room_mnt=$(__gc_df_field \"$__rt\" mount) \
           && __pa=$(__gc_df_field \"$__rt\" 4) && [ \"$__pa\" -lt {room_kb} ] \
           && __lst5=$(rch_gc_mktemp) && __tmpf5=$(rch_gc_mktemp); then \
           __gc_select \"$__lst5\" {PRESSURE_CLASSES}; \
           while IFS= read -r d; do \
             __n=$(date -r \"$d\" +%s 2>/dev/null); [ -n \"$__n\" ] || __n=0; \
             printf '%s %s\\n' \"$__n\" \"$d\" >> \"$__tmpf5\"; \
           done < \"$__lst5\"; \
           TMPDIR=\"${{RCH_GC_SCRATCH:-$__tmpbase}}\" sort -n \"$__tmpf5\" > \"$__lst5\"; \
           __gc_reach=$__pa; \
           while IFS= read -r __row; do \
             d=${{__row#* }}; \
             [ \"$(__gc_df_field \"$d\" mount)\" = \"$__gc_room_mnt\" ] || continue; \
             __gc_source_recent_activity \"$d\" {idle_minutes}; [ \"$?\" -eq 1 ] || continue; \
             __gc_gates_ok \"$d\" && __gc_source_inspect \"$d\" || continue; \
             __k=$(du -sk \"$d\" 2>/dev/null | awk '{{print $1}}'); [ -n \"$__k\" ] || __k=0; \
             __gc_reach=$((__gc_reach + __k)); \
             if [ \"$__gc_reach\" -ge {room_kb} ]; then __gc_room_kb={room_kb}; break; fi; \
           done < \"$__lst5\"; \
           printf 'RCH_REAP_ROOM avail_kb=%s want_kb={room_kb} reach_kb=%s\\n' \"$__pa\" \"$__gc_reach\"; \
           rm -f \"$__lst5\" \"$__tmpf5\"; \
         fi; "
    )
}

/// Supply the validated roots separately from the small reserve payload.
/// Its discovery preamble binds the expected count and checks the final frame
/// before walking any root. printf remains a builtin even for large lists.
fn with_streamed_gc_roots(bases: &[&str], registry: &str, script: &str) -> String {
    let roots = bases
        .iter()
        .map(|base| shell_escape::escape((*base).into()).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "printf '%s\\n' {roots} {DISCOVERY_ROOTS_COMPLETE} | {}",
        with_gc_recovery_reserve(registry, script),
    )
}

/// How long one sweep may measure its candidates. The daemon ends a sweep after
/// half its interval, 600 s at the usual 20 minutes, and the discovery walk of
/// a network share needs up to 200 s of that.
const MEASURE_SECS: u32 = 240;

fn worker_sweep_script(
    roots: DiscoveryRoots<'_>,
    idle_minutes: u64,
    pooled_idle_minutes: Option<u64>,
    max_cache_kb: Option<u64>,
    low_disk_permille: Option<u64>,
    room_kb: Option<u64>,
    registry: &str,
) -> String {
    // The room line only ever raises the placement line, so it needs that
    // pass even where placement itself asks for nothing.
    let low_disk_permille = low_disk_permille.or(room_kb.map(|_| 0));
    let loop_body = reap_loop_body_with_source_gate(
        idle_minutes,
        None,
        "removed",
        "freed_kb",
        Some("ttl"),
        true,
    );
    let guard = "printf 'RCH_WORKER_REAP_METRICS removed=0 freed_kb=0\\n'; ";
    // One walk serves every pass, so it looks for every name an enabled pass
    // will select and for nothing a disabled pass alone would want.
    let mut names = vec![".rch-target-*-job-*", ".rch-target-*-pid-*"];
    if pooled_idle_minutes.is_some() || max_cache_kb.is_some() || low_disk_permille.is_some() {
        names.push(".rch-target-*-pool-*");
    }
    if pooled_idle_minutes.is_some() || low_disk_permille.is_some() {
        names.push(DEFAULT_TARGET_NAME);
    }
    let preamble = candidate_discovery_preamble(roots, guard, &names);
    let pooled_pass = match pooled_idle_minutes {
        Some(window) => {
            let window = window.max(MIN_POOLED_IDLE_MINUTES);
            let pooled_body = reap_loop_body_with_source_gate(
                window,
                None,
                "removed",
                "freed_kb",
                Some("pooled-ttl"),
                true,
            );
            format!(
                "if __tmpf2=$(rch_gc_mktemp); then \
                   __gc_select \"$__tmpf2\" \".rch-target-*-pool-*\" \"{DEFAULT_TARGET_NAME}\"; \
                   while IFS= read -r d; do {pooled_gate}{pooled_body} done < \"$__tmpf2\"; \
                   rm -f \"$__tmpf2\"; \
                 fi; ",
                pooled_gate = ttl_collect_gate(window, "pooled-ttl"),
            )
        }
        None => String::new(),
    };
    // Byte-cap eviction (bead 6dj11): after the TTL passes, when the TOTAL of
    // every remaining reap-class dir exceeds the budget, evict oldest first —
    // but NEVER a dir with activity within the short idle window (the same
    // whole-tree `find -mmin` active-build safety floor as the TTL pass), and
    // never one that fails the liveness gates (a disk budget must not be able
    // to delete a dir a build is holding open) — until back under. Oldest-first makes this a warm-LRU by construction:
    // the newest warm pools survive, the coldest go first. Ordering uses the
    // dir's own mtime via `date -r` (portable across GNU/BSD, and cargo
    // touches the target root constantly during builds, so it is a good
    // recency proxy — the `-mmin` tree walk remains the safety authority);
    // sizes come from the worker program, which reads a network share with
    // many readers and stops in time (bd-fh4ww), or from `du -sk` where it is
    // too old for that. A folder it did not finish has no row: the pass does
    // not count it and cannot evict it. Every candidate is measured once, after the
    // TTL passes removed theirs, and each root's pass adds up those in its own
    // scope which still exist: measuring them again for every root ran `du`
    // over the shared temp base's caches up to 1,400 times in one sweep.
    // `sort -n` orders oldest-mtime first; the eviction loop reads from a FILE
    // so the counter mutations survive (no pipe subshell).
    let measure_pass = match max_cache_kb {
        Some(cap_kb) => format!(
            "if [ {cap_kb} -gt 0 ] && __tmpf3=$(rch_gc_mktemp); then \
               __gc_select \"$__tmpf3\" \".rch-target-*-job-*\" \".rch-target-*-pid-*\" \".rch-target-*-pool-*\" \"rch_target_*\"; \
               if [ -n \"${{__gc_snapshot_worker:-}}\" ] && \
                 __m=$(\"$__gc_snapshot_worker\" cache-inventory sizes {MEASURE_SECS} < \"$__tmpf3\" 2>&1 >> \"$__gc_sizes\" 8>&-); then \
                 [ -z \"$__m\" ] || printf '%s\\n' \"$__m\"; \
               else \
                 : > \"$__gc_sizes\"; \
                 while IFS= read -r d; do \
                   [ -d \"$d\" ] || continue; \
                   __n=$(date -r \"$d\" +%s 2>/dev/null); [ -n \"$__n\" ] || __n=0; \
                   __k=$(du -sk \"$d\" 2>/dev/null | awk '{{print $1}}'); [ -n \"$__k\" ] || __k=0; \
                   printf '%s %s %s\\n' \"$__n\" \"$__k\" \"$d\" >> \"$__gc_sizes\"; \
                 done < \"$__tmpf3\"; \
               fi; \
               rm -f \"$__tmpf3\"; \
             fi; "
        ),
        None => String::new(),
    };
    let cap_pass = match max_cache_kb {
        Some(cap_kb) => format!(
            "if [ {cap_kb} -gt 0 ] \
               && __lst=$(rch_gc_mktemp) \
               && __tmpf3=$(rch_gc_mktemp); then \
               : > \"$__lst\"; total_kb=0; \
               while IFS= read -r __row; do \
                 d=${{__row#* }}; __k=${{d%% *}}; d=${{d#* }}; \
                 __gc_in_scope \"$d\" && [ -d \"$d\" ] || continue; \
                 total_kb=$((total_kb + __k)); \
                 printf '%s\\n' \"$__row\" >> \"$__lst\"; \
               done < \"$__gc_sizes\"; \
               if [ \"$total_kb\" -gt {cap_kb} ]; then \
                 printf 'RCH_REAP_CAP initial_kb=%s cap_kb={cap_kb}\\n' \"$total_kb\"; \
                 TMPDIR=\"${{RCH_GC_SCRATCH:-$__tmpbase}}\" sort -n \"$__lst\" > \"$__tmpf3\"; \
                 while IFS= read -r __row; do \
                   __row=${{__row#* }}; __k=${{__row%% *}}; d=${{__row#* }}; \
                   [ \"$total_kb\" -le {cap_kb} ] && break; \
                   [ -d \"$d\" ] || continue; \
                   {early_recent}\
                   if ! __gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP cap gate %s\\n' \"$d\"; continue; fi; \
                   {source_begin}\
                   {held_recent}\
                   if __rmerr=$(rm -rf -- \"$d\" 2>&1); then \
                     removed=$((removed + 1)); freed_kb=$((freed_kb + __k)); total_kb=$((total_kb - __k)); \
                     printf 'RCH_REAP_RM %s cap %s\\n' \"$__k\" \"$d\"; \
                   else \
                     {error_event}\
                   fi; \
                   {source_end}\
                 done < \"$__tmpf3\"; \
                 printf 'RCH_REAP_CAP final_kb=%s\\n' \"$total_kb\"; \
               fi; \
               rm -f \"$__lst\" \"$__tmpf3\"; \
             fi; ",
            source_begin = checked_source_admission("cap"),
            source_end = SOURCE_GC_CHECKED_RETIREMENT,
            early_recent = checked_source_recent_activity(&idle_minutes.to_string(), "cap", false),
            held_recent = checked_source_recent_activity(&idle_minutes.to_string(), "cap", true),
            error_event = reap_error_event("cap"),
        ),
        None => String::new(),
    };
    let pressure_pass = low_disk_permille
        .map(|permille| pressure_eviction_pass(idle_minutes, PressureLine::Placement(permille)))
        .unwrap_or_default();
    let room_pass = room_kb.map(room_line_pass).unwrap_or_default();
    // Preserve the daemon's per-root cap. Combining unrelated roots before a
    // byte-cap pass would silently turn N separate budgets into one shared
    // budget and evict caches which were previously under their limit.
    // Read exact records without a pipeline subshell so spaces and shell glob
    // characters remain literal and the removal counters survive each root.
    // Most registered mirrors have no candidates (bd-yirm8). Check scope
    // before allocating scratch or running df and sort for each root.
    // Never use the absence of a *particular class* to skip another pass.
    let scoped_passes = if cap_pass.is_empty() && pressure_pass.is_empty() {
        String::new()
    } else {
        format!(
            "if __gc_scopes=$(rch_gc_mktemp); then \
               if __gc_sizes=$(rch_gc_mktemp); then \
                 {SELECT_SCOPES}\
                 {GC_FILESYSTEM_SNAPSHOT}\
                 __gc_temp_visited=none; __gc_temp_mnt=\"\"; __gc_room_kb=0; __gc_room_mnt=\"\"; \
                 if [ -s \"$__gc_scopes\" ]; then \
                   [ -z \"$__tmpscan\" ] || __gc_temp_mnt=$(__gc_df_field \"$__tmpscan\" mount) || __gc_temp_mnt=\"\"; \
                   {measure_pass}\
                   {room_pass}\
                 fi; \
                 while IFS= read -r __rt; do \
                   {VISIT_SHARED_SCOPE_ONCE}\
                   __gc_select_root=$__rt; \
                   {cap_pass}{pressure_pass}\
                 done < \"$__gc_scopes\"; __gc_select_root=\"\"; \
                 rm -f \"$__gc_sizes\"; \
               fi; \
               rm -f \"$__gc_scopes\"; \
             fi; "
        )
    };
    format!(
        "{preamble}\
         {source_gate}\
         removed=0; freed_kb=0; \
         while IFS= read -r d; do {ttl_gate}{loop_body} done < \"$__tmpf\"; \
         rm -f \"$__tmpf\"; \
         {pooled_pass}\
         {scoped_passes}\
         rm -f \"$__all\" \"$__gc_roots\"; \
         {gate_cleanup}\
         printf 'RCH_WORKER_REAP_METRICS removed=%s freed_kb=%s\\n' \"$removed\" \"$freed_kb\"",
        ttl_gate = ttl_collect_gate(idle_minutes, "ttl"),
        gate_cleanup = gate_snapshot_cleanup(),
        source_gate = source_claim_gate_fragment(registry),
    )
}

/// Capture one complete POSIX `df` response before parsing it. Checking only
/// awk's status would accept a plausible row emitted before `df` failed. Keep
/// the whole mount path, including spaces, for the same-filesystem gate.
const GC_FILESYSTEM_SNAPSHOT: &str = r#"__gc_df_field() {
  __gc_df_output=$(LC_ALL=C df -Pk "$1" 2>/dev/null) || return 1;
  printf '%s\n' "$__gc_df_output" | awk -v field="$2" '
    NR == 2 && NF >= 6 && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+%$/ {
      if (field == "mount") {
        mount = $0;
        for (i = 0; i < 5; i++) sub(/^[ \t]*[^ \t]+[ \t]+/, "", mount);
        if (substr(mount, 1, 1) != "/") { bad = 1; next; }
        print mount;
      } else if (field == "2" || field == "4") print $field;
      else { bad = 1; next; }
      seen = 1;
    }
    END { if (NR != 2 || !seen || bad) exit 1; }
  ';
}; "#;

enum PressureLine {
    Placement(u64),
    Admission,
}

/// What the sweep evicts under disk pressure, as `__gc_select` arguments. The
/// last but one is [`DEFAULT_TARGET_NAME`].
const PRESSURE_CLASSES: &str = "\".rch-target-*-job-*\" \".rch-target-*-pid-*\" \
    \".rch-target-*-pool-*\" \".rch-target\" \"rch_target_*\"";

/// Shell command that removes the tree at `root`, a word the shell already
/// expands to one path. Its status is that of the last `rm`.
///
/// Go leaves its module cache read-only (0555 directories), so a non-root
/// worker user cannot unlink inside it and `rm -rf` fails. Every retry failed
/// the same way and the lease never settled (hz3, lumera_ai .rch-go,
/// 2026-10-15). Tests leave 0600 and 0000 ones, which the owner cannot even
/// enter (GH #185). On failure, give the owner full permission on the tree's
/// real directories only (find never follows a symlink, and a symlinked root is
/// never traversed), then retry. find enters a directory right after its tests,
/// so one that cannot be entered needs its chmod at once; a batch would run too
/// late. The thousands of a Go cache can be entered and share a chmod. `--`
/// stands before the mode: after it, macOS takes it for a file.
///
/// On an NFS share, macOS asks the server who may remove a file, but decides
/// itself for a pipe or socket, by the folder's mode and its own uid. The server
/// keeps the files under another uid, so `rm` got "Permission denied" for good
/// (bd-p1pes). Such a folder must be open to everyone, without a sticky bit.
/// Where the pipe is our own, nothing more is opened.
///
/// `find -xdev` keeps this repair on the tree's own filesystem (bd-lpmnt).
#[must_use]
pub fn tree_removal_fragment(root: &str) -> String {
    format!(
        "rm -rf -- {root} 2>/dev/null || \
         {{ [ -L {root} ] || {{ find {root} -xdev -type d \
         \\( ! -perm -u=rx -exec chmod -- u+rwx {{}} ';' \
         -o ! -perm -u=w -exec chmod -- u+w {{}} + \\); \
         find {root} -xdev \\( -type p -o -type s \\) ! -user \"$(id -u)\" \
         -exec sh -c 'for f do chmod 777 \"${{f%/*}}\"; done' sh {{}} +; }}; \
         rm -rf -- {root}; }}"
    )
}

/// The daemon runs this after its normal source-cache age pass. Reuse its
/// scratch list and source-claim helpers. Only direct project target stores
/// on the staging filesystem qualify, never source snapshots or Cargo homes.
/// Skip the process census entirely if the age pass already made enough room.
/// `rm_failures` of its errors are folders that `rm` could not remove. They say
/// nothing about the registry or the disk, so they do not stop this pass.
#[must_use]
pub fn admission_pool_eviction_pass() -> String {
    let (snapshot, cleanup) = gc_liveness_guard_fragments();
    let pressure = pressure_eviction_pass(
        idle_minutes_from_hours(MIN_IDLE_HOURS),
        PressureLine::Admission,
    );
    format!(
        r#"
if [ "$remove_errors" -eq "$rm_failures" ] && [ "$pressure_trigger_kb" -gt 0 ] &&
   rch_cleanup_measure_disk && [ "$available_kb" -lt "$pressure_trigger_kb" ]; then
  __rt=$base; __tmpbase=$base
  {DISCOVERY_PATH_RECORDS}
  {DROP_MOUNTED}
  if ! find "$base" -mindepth 2 -maxdepth 2 -type d \
      \( -name ".rch-target-*-pool-*" -o -name "{DEFAULT_TARGET_NAME}" \) \
      -exec sh -c "$__discover" RCH_GC_DISCOVERY_SKIPPED_PATH {{}} + > "$candidates" ||
     ! __gc_drop_mounted "$candidates" "$base" /dev/null; then
    printf 'RCH_GC_DISCOVERY_INCOMPLETE admission_line\n' >&2
    exit 1
  fi
  if [ -s "$candidates" ]; then
    {snapshot}
    {pressure}
    {cleanup}
  fi
fi
"#
    )
}

/// Disk-pressure eviction for [`worker_sweep_command_under_pressure`].
///
/// rchd gives a worker zero slots once its free ratio reaches the placement
/// policy's critical line. No build on it can then replace these caches, and
/// the TTL passes only reach dirs idle for hours or days, so the worker stays
/// starved (css queue-timed-out ~300 builds/h on 2026-10-13 with seven
/// workers in that band). While the root's filesystem is below
/// `low_disk_permille` free, this pass evicts reap-class dirs, including the
/// shared default target ([`DEFAULT_TARGET_NAME`]), oldest first. It never
/// takes a dir with activity inside the last [`MIN_IDLE_HOURS`], one that
/// fails either liveness gate, or one the source registry holds.
///
/// Free space is re-measured before every removal, so concurrent sweeps from
/// several dispatchers stop as soon as the worker leaves the band instead of
/// each evicting its own estimate. Only candidates on the root's own
/// filesystem are eligible: removing a tmp-base dir on another mount frees
/// nothing here, and the loop would keep evicting. An unreadable `df` reads as
/// "not under pressure": a disk signal that cannot be read must never
/// authorize removal.
fn pressure_eviction_pass(idle_minutes: u64, line: PressureLine) -> String {
    // The TTL window (6-12 h in practice) is a warmth heuristic, and a
    // starved worker's reclaimable dirs are mostly younger than it: hz3 held
    // 67 GB idle >= 1 h but 7 GB idle >= 6 h. Under pressure only the floor
    // applies. Eviction is oldest first and stops at the line, so the
    // coldest dirs go and the warmest stay; liveness and ownership, not
    // idleness, are what protect a build.
    let idle_minutes = idle_minutes.min(u64::from(MIN_IDLE_HOURS) * 60);
    let (goal, inventory, reason) = match line {
        PressureLine::Placement(low_disk_permille) => (
            format!(
                "__fs_kb=$(__gc_df_field \"$__rt\" 2) || __fs_kb=0; \
                 case \"$__fs_kb\" in ''|*[!0-9]*) __fs_kb=0;; esac; \
                 __want_kb=$((__fs_kb / 1000 * {low_disk_permille})); \
                 if [ \"$__gc_room_kb\" -gt \"$__want_kb\" ] \
                   && [ \"$(__gc_df_field \"$__rt\" mount)\" = \"$__gc_room_mnt\" ]; then \
                   __want_kb=$__gc_room_kb; fi; "
            ),
            format!(
                "__gc_select \"$__tmpf4\" {PRESSURE_CLASSES}; \
                 : > \"$__lst4\"; \
                 while IFS= read -r d; do \
                   [ -d \"$d\" ] || continue; \
                   __n=$(date -r \"$d\" +%s 2>/dev/null); [ -n \"$__n\" ] || __n=0; \
                   printf '%s %s\\n' \"$__n\" \"$d\" >> \"$__lst4\"; \
                 done < \"$__tmpf4\"; "
            ),
            "",
        ),
        PressureLine::Admission => (
            "__want_kb=$pressure_trigger_kb; ".to_owned(),
            format!(
                "while IFS= read -r d; do \
                   case \"$d\" in \"$base\"/offroot/*|\"$base\"/{}*/*) continue;; esac; \
                   __n=$(stat -c %Y \"$d\" 2>/dev/null || stat -f %m \"$d\" 2>/dev/null) || continue; \
                   case \"$__n\" in ''|*[!0-9]*) continue;; esac; \
                   printf '%s %s\\n' \"$__n\" \"$d\" >> \"$__lst4\" || exit 1; \
                 done < \"$candidates\"; ",
                crate::RCH_CARGO_CACHE_PREFIX
            ),
            " reason=admission_line",
        ),
    };
    // A competing sweep may have restored headroom while we waited for
    // the registry lock or measured the store. Retire our claim even when
    // stopping early. Reject a parent alias that changed since discovery.
    let (scope, recheck, count_error, source_begin, sort_failure) = match line {
        PressureLine::Admission => (
            "__discovered=$d; ",
            format!(
                "if [ \"$d\" != \"$__discovered\" ]; then {SOURCE_GC_CHECKED_RETIREMENT}continue; fi; \
                 if ! __under_pressure; then {SOURCE_GC_CHECKED_RETIREMENT}\
                   if [ \"$__pa\" = unknown ]; then \
                     printf 'RCH_CLEANUP_DISK_UNKNOWN admission_line\\n' >&2; \
                     remove_errors=$((remove_errors + 1)); \
                   fi; \
                   break; \
                 fi; "
            ),
            "remove_errors=$((remove_errors + 1)); ",
            checked_source_admission_with_hold(
                "pressure",
                "3) held=$((held + 1)); \
                    printf 'RCH_CLEANUP_RETENTION_HOLD dir=%s marker=%s\\n' \"$d\" \"$rch_retained_marker\" >&2; \
                    continue;; ",
            ),
            " || exit 1",
        ),
        PressureLine::Placement(_) => (
            "",
            String::new(),
            "",
            checked_source_admission("pressure"),
            "",
        ),
    };
    format!(
        "{filesystem_snapshot}{goal}__pa=unknown; \
         __rt_mnt=$(__gc_df_field \"$__rt\" mount) || __rt_mnt=\"\"; \
         __under_pressure() {{ \
           __pa=$(__gc_df_field \"$__rt\" 4) || {{ __pa=unknown; return 1; }}; \
           case \"$__pa\" in ''|*[!0-9]*) __pa=unknown; return 1;; esac; \
           [ \"$__pa\" -lt \"$__want_kb\" ]; \
         }}; \
         if [ \"$__want_kb\" -gt 0 ] && [ -n \"$__rt_mnt\" ] && __under_pressure \
           && __lst4=$(rch_gc_mktemp) \
           && __tmpf4=$(rch_gc_mktemp); then \
           printf 'RCH_REAP_PRESSURE start avail_kb=%s want_kb=%s{reason}\\n' \"$__pa\" \"$__want_kb\"; \
           {inventory}\
           TMPDIR=\"${{RCH_GC_SCRATCH:-$__tmpbase}}\" sort -n \"$__lst4\" > \"$__tmpf4\"{sort_failure}; \
           while IFS= read -r __row; do \
             d=${{__row#* }}; \
             __under_pressure || break; \
             [ -d \"$d\" ] || continue; \
             {scope}\
             __candidate_mnt=$(__gc_df_field \"$d\" mount) || continue; \
             [ \"$__candidate_mnt\" = \"$__rt_mnt\" ] || continue; \
             {early_recent}\
             if ! __gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP pressure gate %s\\n' \"$d\"; continue; fi; \
             {source_begin}\
             {held_recent}\
             __k=$(du -sk \"$d\" 2>/dev/null | awk '{{print $1}}'); [ -n \"$__k\" ] || __k=0; \
             {recheck}\
             if __rmerr=$(rm -rf -- \"$d\" 2>&1); then \
               removed=$((removed + 1)); freed_kb=$((freed_kb + __k)); \
               printf 'RCH_REAP_RM %s pressure %s\\n' \"$__k\" \"$d\"; \
             else \
               {count_error}{error_event}\
             fi; \
             {source_end}\
           done < \"$__tmpf4\"; \
           __under_pressure; \
           printf 'RCH_REAP_PRESSURE final avail_kb=%s want_kb=%s{reason}\\n' \"$__pa\" \"$__want_kb\"; \
           rm -f \"$__lst4\" \"$__tmpf4\"; \
         fi; ",
        filesystem_snapshot = GC_FILESYSTEM_SNAPSHOT,
        source_end = SOURCE_GC_CHECKED_RETIREMENT,
        early_recent = checked_source_recent_activity(&idle_minutes.to_string(), "pressure", false),
        held_recent = checked_source_recent_activity(&idle_minutes.to_string(), "pressure", true),
        error_event = reap_error_event("pressure"),
    )
}

/// Parse the `RCH_WORKER_REAP_METRICS removed=<n> freed_kb=<kb>` line a
/// [`worker_sweep_command`] run prints. Returns `(removed, freed_kb)`.
#[must_use]
pub fn parse_worker_reap_metrics(stdout: &str) -> Option<(u64, u64)> {
    let line = stdout
        .lines()
        .find(|l| l.contains("RCH_WORKER_REAP_METRICS"))?;
    let mut removed = None;
    let mut freed_kb = None;
    for token in line.split_whitespace().skip(1) {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "removed" => removed = value.parse::<u64>().ok(),
            "freed_kb" => freed_kb = value.parse::<u64>().ok(),
            _ => {}
        }
    }
    Some((removed.unwrap_or(0), freed_kb.unwrap_or(0)))
}

/// One per-removal event from a [`worker_sweep_command`] run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapEvent {
    /// Disk usage of the removed dir in KiB.
    pub kb: u64,
    /// Which policy removed it: `ttl`, `pooled-ttl`, or `cap`.
    pub trigger: String,
    /// Absolute path removed.
    pub path: String,
}

/// Parse the `RCH_REAP_RM <kb> <trigger> <path>` event lines a
/// [`worker_sweep_command`] run prints — one per successful removal, so any
/// deletion can be reconstructed from the output alone. Unparseable lines are
/// skipped.
#[must_use]
pub fn parse_reap_events(stdout: &str) -> Vec<ReapEvent> {
    stdout
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("RCH_REAP_RM ")?;
            let mut parts = rest.splitn(3, ' ');
            let kb = parts.next()?.parse::<u64>().ok()?;
            let trigger = parts.next()?.to_string();
            let path = parts.next()?;
            if path.is_empty() {
                return None;
            }
            Some(ReapEvent {
                kb,
                trigger,
                path: path.to_string(),
            })
        })
        .collect()
}

/// One failed-removal diagnostic from a [`worker_sweep_command`] run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapError {
    /// Which pass hit the failure: `ttl`, `pooled-ttl`, or `cap`.
    pub trigger: String,
    /// Path whose removal failed.
    pub path: String,
    /// First line of `rm`'s stderr.
    pub message: String,
}

/// Parse `RCH_REAP_ERR_V2 <trigger> <path_bytes> <path> <message>` lines a
/// [`worker_sweep_command`] run prints — one per FAILED removal (bd-kwvy8:
/// silenced rm failures made a half-removed dir undiagnosable). Unparseable
/// lines are skipped.
#[must_use]
pub fn parse_reap_errors(stdout: &str) -> Vec<ReapError> {
    stdout
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("RCH_REAP_ERR_V2 ")?;
            let (trigger, rest) = rest.split_once(' ')?;
            let (length, rest) = rest.split_once(' ')?;
            let length = length.parse::<usize>().ok()?;
            let (path, rest) = rest.split_at_checked(length)?;
            let message = rest.strip_prefix(' ')?;
            if path.is_empty() {
                return None;
            }
            Some(ReapError {
                trigger: trigger.to_string(),
                path: path.to_string(),
                message: message.trim().to_string(),
            })
        })
        .collect()
}

/// Build the READ-ONLY enumeration script behind `rch cache status` and
/// `rch gc`: identical candidate discovery to [`worker_sweep_command`] (so
/// what status shows is exactly what gc would consider), plus the POOLED
/// `.rch-target-*-pool-*` stores and the durable `rch-cargo-cache-*` caches —
/// the two classes that hold most of the bytes on a worker and that gc may
/// collect under the full gate set. Nothing is removed. One line per
/// candidate:
///
/// `RCH_TARGET_ENTRY <newest_mtime_unix> <kb> <handles> <procs> <path>`
///
/// `<handles>` and `<procs>` are the two liveness gates (`free`, `held`, or
/// `unknown`); see [`gate_snapshot_fragment`]. `unknown` is the fail-closed
/// answer and makes the directory ineligible.
///
/// `newest_mtime_unix` is the newest mtime of the dir or any descendant (the
/// exact signal the idle predicate tests) and `<kb>` the apparent-size sum,
/// both from ONE `find -printf '%T@ %s'` + awk pass per dir (GNU find —
/// workers are Linux by contract). A du-based variant needed three stat walks
/// and exceeded 15 minutes live on a loaded worker whose pooled dirs held
/// millions of inodes; apparent size instead of block usage is an acceptable
/// trade for an observability surface. `escaped_base` MUST already be
/// validated with [`is_safe_gc_base`].
/// Portable, checked candidate metadata helper for [`enumerate_targets_command`].
///
/// Uses GNU `find -printf '%T@ %s\n'` when available (or `gfind` on macOS with
/// findutils), falling back to BSD `find -exec stat -f '%m %z' {} +` on macOS/BSD.
/// Emits a trailing `RCH_META_STATUS <exit_code>` sentinel into the `awk` stream
/// so partial traversal failures, unsupported `find` flags, empty trees, or
/// malformed rows fail closed instead of defaulting `newest` to `0` (epoch) and
/// misclassifying a young target directory as expired (bd-ql5bu).
const ENUMERATE_METADATA_FRAGMENT: &str = r#"__gc_enumerate_metadata() {
  [ -d "$1" ] || return 1;
  {
    if find "$1" -maxdepth 0 -printf '' >/dev/null 2>&1; then
      find "$1" -printf '%T@ %s\n' 2>/dev/null;
    elif command -v gfind >/dev/null 2>&1 && gfind "$1" -maxdepth 0 -printf '' >/dev/null 2>&1; then
      gfind "$1" -printf '%T@ %s\n' 2>/dev/null;
    elif stat -f '%m %z' "$1" >/dev/null 2>&1; then
      find "$1" -exec stat -f '%m %z' {} + 2>/dev/null;
    else
      (exit 1);
    fi;
    printf 'RCH_META_STATUS %d\n' "$?";
  } | awk '
    /^RCH_META_STATUS / {
      if (NF != 2 || $2 != "0") bad = 1;
      saw_status = 1;
      next;
    }
    NF != 2 || $1 !~ /^[0-9]+(\.[0-9]+)?$/ || $2 !~ /^[0-9]+$/ {
      bad = 1;
      next;
    }
    {
      split($1, parts, ".");
      t = parts[1] + 0;
      sz = $2 + 0;
      if (t <= 0 || sz < 0) { bad = 1; next; }
      rows++;
      if (t > newest) newest = t;
      bytes += sz;
    }
    END {
      if (bad || !saw_status || rows < 1 || newest <= 0) exit 1;
      kb = (bytes - (bytes % 1024)) / 1024;
      printf "%.0f %.0f\n", newest, kb;
    }
  ';
}; "#;

#[must_use]
pub fn enumerate_targets_command(escaped_base: &str) -> String {
    enumerate_targets_script(DiscoveryRoots::Inline(&[escaped_base]))
}

/// Enumerate all validated roots in one command, sharing liveness observations,
/// worker-temp discovery and candidate deduplication. Exact root spellings are
/// retained in the output so callers can attribute canonical paths correctly.
/// A missing root is reported and skipped without hiding the remaining roots.
pub fn enumerate_targets_command_for_roots(bases: &[String]) -> Result<String, String> {
    let bases = validate_discovery_roots(bases)?;
    Ok(enumerate_targets_script(DiscoveryRoots::Inline(&bases)))
}

/// Enumerate with reserve-backed scratch for an explicit collection. The
/// complete root list travels on stdin rather than inside the reserve worker's
/// compressed argument or expanded shell argv. This command already includes
/// the reserve wrapper and must not be wrapped again by its caller.
pub fn enumerate_targets_command_for_roots_with_reserve(
    bases: &[String],
    registry: &str,
) -> Result<String, String> {
    let bases = validate_discovery_roots(bases)?;
    let script = enumerate_targets_script(DiscoveryRoots::Stdin { count: bases.len() });
    Ok(with_streamed_gc_roots(&bases, registry, &script))
}

fn enumerate_targets_script(roots: DiscoveryRoots<'_>) -> String {
    let preamble = candidate_discovery_preamble(
        roots,
        "",
        &[
            ".rch-target-*-job-*",
            ".rch-target-*-pid-*",
            ".rch-target-*-pool-*",
            DEFAULT_TARGET_NAME,
            CARGO_CACHE_GLOB,
        ],
    );
    // The preamble's one walk already found pools, default targets and Cargo
    // caches under both roots; add them to its per-job list. What `rch gc
    // --dry-run` lists is then exactly what `worker_sweep_command` would act
    // on, tmp base included.
    format!(
        "{preamble}\
         {meta_helper}\
         __gc_select \"$__tmpf\" \".rch-target-*-pool-*\" \"{DEFAULT_TARGET_NAME}\" \"{cache_glob}\"; \
         while IFS= read -r d; do \
           [ -d \"$d\" ] || continue; \
           if ! __meta=$(__gc_enumerate_metadata \"$d\"); then \
             printf 'RCH_TARGET_METADATA_ERR %s\\n' \"$d\" >&2; continue; \
           fi; \
           set -- $__meta; \
           if [ \"$#\" -ne 2 ]; then \
             printf 'RCH_TARGET_METADATA_ERR %s\\n' \"$d\" >&2; continue; \
           fi; \
           newest=$1; kb=$2; \
           case \"$newest:$kb\" in \
             ''|*[!0-9:]*) printf 'RCH_TARGET_METADATA_ERR %s\\n' \"$d\" >&2; continue ;; \
           esac; \
           if [ \"$newest\" -le 0 ]; then \
             printf 'RCH_TARGET_METADATA_ERR %s\\n' \"$d\" >&2; continue; \
           fi; \
           printf 'RCH_TARGET_ENTRY %s %s %s %s %s\\n' \"$newest\" \"$kb\" \"$(__gc_handles \"$d\")\" \"$(__gc_procs \"$d\")\" \"$d\"; \
         done < \"$__tmpf\"; \
         rm -f \"$__tmpf\" \"$__all\" \"$__gc_roots\"; \
         {gate_cleanup}exit 0",
        meta_helper = ENUMERATE_METADATA_FRAGMENT,
        cache_glob = CARGO_CACHE_GLOB,
        gate_cleanup = gate_snapshot_cleanup()
    )
}

/// Read Windows target/cache sizes with the deployed native worker. Git-sh
/// only locates the helper and resolves the transfer's shared temp directory;
/// native directory metadata avoids the MSYS stat-per-entry cost. An older
/// worker must be upgraded rather than silently falling back to that scan.
/// The helper never authorizes collection or changes the POSIX source registry.
/// Incomplete traversal fails instead of reporting a completely measured tree.
pub fn enumerate_windows_targets_command(base: &str) -> Result<String, String> {
    enumerate_windows_root(base, true)
}

/// Each command independently inventories one configured root. Only the first
/// includes the worker's shared temp tree, even when that configured root is
/// missing. Keeping root-sized commands preserves earlier results on timeout.
pub fn enumerate_windows_target_scans(bases: &[String]) -> Vec<(String, Result<String, String>)> {
    bases
        .iter()
        .enumerate()
        .map(|(index, base)| (base.clone(), enumerate_windows_root(base, index == 0)))
        .collect()
}

fn enumerate_windows_root(base: &str, include_worker_temp: bool) -> Result<String, String> {
    if !crate::gc_roots::is_safe_windows_gc_base(base) {
        return Err("unsafe Windows inventory root".to_string());
    }
    Ok(format!(
        r#"set -u
{locate}
rch_wkr_locate || {{
    printf 'RCH_WINDOWS_INVENTORY_UPGRADE_REQUIRED: install rch-wkr with cache-inventory v1\n' >&2
    exit 127
}}
__probe=$(MSYS2_ARG_CONV_EXCL='*' "$RCH_WKR" cache-inventory probe && printf '.') || {{
    printf 'RCH_WINDOWS_INVENTORY_UPGRADE_REQUIRED: worker probe failed\n' >&2
    exit 126
}}
if [ "$__probe" != 'rch-wkr cache-inventory v1
.' ]; then
    printf 'RCH_WINDOWS_INVENTORY_UPGRADE_REQUIRED: worker lacks cache-inventory v1\n' >&2
    exit 126
fi
__lf='
'
if [ {scan_temp} -eq 1 ]; then
    {temp_base}
    __native_temp=$(cygpath -am -- "${{{temp_var}}}" && printf '.') || {{
        printf 'RCH_WINDOWS_INVENTORY_TEMP_UNAVAILABLE: cygpath failed\n' >&2
        exit 1
    }}
    __native_temp=${{__native_temp%.}}
    __native_temp=${{__native_temp%"$__lf"}}
    MSYS2_ARG_CONV_EXCL='*' exec "$RCH_WKR" cache-inventory scan "{base}" "$__native_temp"
fi
MSYS2_ARG_CONV_EXCL='*' exec "$RCH_WKR" cache-inventory scan "{base}"
"#,
        locate = crate::wkr_locate::WKR_LOCATE_SHELL,
        scan_temp = u8::from(include_worker_temp),
        temp_base = crate::gc_roots::remote_cargo_home_base_prelude(),
        temp_var = crate::gc_roots::RCH_CARGO_HOME_BASE_VAR,
    ))
}

/// Windows inventory is useful even while native process/handle and durable
/// ownership exclusion are unavailable. Keep *all* classes, including old
/// per-job trees, and do not feed these entries to byte-cap eviction.
#[must_use]
pub fn evaluate_windows_gc_candidate(_entry: &RemoteTargetEntry) -> GcVerdict {
    GcVerdict::Keep(GcKeepReason::GateUnavailable(
        "Windows process/handle ownership",
    ))
}

/// One enumerated remote target dir from [`enumerate_targets_command`] output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTargetEntry {
    /// Newest mtime (Unix seconds) of the dir or any descendant.
    pub newest_mtime_unix: u64,
    /// Apparent/logical size in KiB: the sum of entry metadata lengths,
    /// rounded down. This inventory value is not allocated disk usage.
    pub kb: u64,
    /// Absolute path on the worker.
    pub path: String,
    /// Whether any process holds a descriptor open under this dir, or has it
    /// as its cwd. [`GateEvidence::Unknown`] when the snapshot could not be
    /// taken — which makes the dir ineligible, never eligible.
    pub open_handles: GateEvidence,
    /// Whether a live process's command line names this dir.
    /// [`GateEvidence::Unknown`] when the snapshot could not be taken.
    pub live_process: GateEvidence,
}

impl RemoteTargetEntry {
    /// Whether this is a pooled (`-pool-`) dir — a warm cache reused across
    /// jobs.
    #[must_use]
    pub fn is_pooled(&self) -> bool {
        self.class() == GcClass::Pooled
    }

    /// What kind of rch runtime dir this is, from its basename alone.
    #[must_use]
    pub fn class(&self) -> GcClass {
        GcClass::from_path(&self.path)
    }

    /// Idle age in seconds relative to `now_unix`, saturating at 0 for a dir
    /// whose newest mtime is in the future (clock skew between client and
    /// worker) — a future mtime reads as "just touched", i.e. too young.
    #[must_use]
    pub fn age_secs(&self, now_unix: u64) -> u64 {
        now_unix.saturating_sub(self.newest_mtime_unix)
    }
}

/// What kind of rch runtime directory a path names. Derived in Rust from the
/// basename (never in the shell) so classification cannot drift between the
/// enumeration script and the decision that acts on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GcClass {
    /// `.rch-target-<worker>-job-<id>` / `-pid-<pid>-…`: one build's target dir.
    PerJob,
    /// `.rch-target-<worker>-pool-<key>`, or the project's shared default
    /// `.rch-target` ([`DEFAULT_TARGET_NAME`]): a warm target store shared by
    /// jobs.
    Pooled,
    /// `rch-cargo-cache-<worker>`: the durable per-worker `CARGO_HOME`.
    CargoCache,
    /// `rch_target_*`: the pre-`.rch-target-` layout, still found on old hosts.
    LegacyTarget,
    /// Anything else. Never collectible — if the enumeration ever hands back a
    /// path rch does not recognize, gc leaves it alone.
    Unrecognized,
}

impl GcClass {
    /// Classify by basename outside protected state and job results.
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        if crate::job_results::is_retention_path(path)
            || is_shared_state_path(std::path::Path::new(path))
        {
            return Self::Unrecognized;
        }
        let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if name == DEFAULT_TARGET_NAME {
            return Self::Pooled;
        }
        if let Some(rest) = name.strip_prefix(".rch-target-") {
            if rest.contains("-pool-") {
                return Self::Pooled;
            }
            if rest.contains("-job-") || rest.contains("-pid-") {
                return Self::PerJob;
            }
            return Self::Unrecognized;
        }
        if name.starts_with(crate::gc_roots::RCH_CARGO_CACHE_PREFIX) {
            return Self::CargoCache;
        }
        if name.starts_with("rch_target_") {
            return Self::LegacyTarget;
        }
        Self::Unrecognized
    }

    /// Stable machine-readable tag (JSON output, tests).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerJob => "per_job",
            Self::Pooled => "pooled",
            Self::CargoCache => "cargo_cache",
            Self::LegacyTarget => "legacy_target",
            Self::Unrecognized => "unrecognized",
        }
    }

    /// The `RCH_REAP_RM` trigger tag recorded for a removal of this class.
    #[must_use]
    pub const fn trigger(self) -> &'static str {
        match self {
            Self::PerJob | Self::LegacyTarget => "ttl",
            Self::Pooled => "pooled-ttl",
            Self::CargoCache => "cache-ttl",
            Self::Unrecognized => "none",
        }
    }

    /// All collectible classes require both liveness gates. Unrecognized
    /// paths are excluded before evaluation regardless of the observations.
    #[must_use]
    pub const fn requires_known_gates(self) -> bool {
        !matches!(self, Self::Unrecognized)
    }
}

impl std::fmt::Display for GcClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The answer one liveness gate gave for one directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum GateEvidence {
    /// The gate ran and found nothing holding the dir.
    Free,
    /// The gate ran and found the dir in use.
    Held,
    /// The gate could not run (no `/proc`, no `lsof`, no `ps`, unwritable
    /// temp, permission denied). The DEFAULT, so any parse gap or missing
    /// field reads as "unknown" and therefore ineligible.
    #[default]
    Unknown,
}

impl GateEvidence {
    /// Parse the token the enumeration script prints.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "free" => Some(Self::Free),
            "held" => Some(Self::Held),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// The token form.
    #[must_use]
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Held => "held",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for GateEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_token())
    }
}

/// Per-class idle windows, in seconds, that `rch gc` applies. `None` means the
/// class is never collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcPolicy {
    /// Window for [`GcClass::PerJob`] and [`GcClass::LegacyTarget`].
    pub idle_secs: u64,
    /// Window for [`GcClass::Pooled`]; `None` disables pooled collection.
    pub pooled_idle_secs: Option<u64>,
    /// Window for [`GcClass::CargoCache`]; `None` disables cache collection.
    pub cache_idle_secs: Option<u64>,
}

impl GcPolicy {
    /// The idle window a class must clear, or `None` when the class is not
    /// collected at all.
    #[must_use]
    pub fn window_secs(&self, class: GcClass) -> Option<u64> {
        match class {
            GcClass::PerJob | GcClass::LegacyTarget => Some(self.idle_secs),
            GcClass::Pooled => self.pooled_idle_secs,
            GcClass::CargoCache => self.cache_idle_secs,
            GcClass::Unrecognized => None,
        }
    }
}

/// Why a candidate was NOT collected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcKeepReason {
    /// The basename is not an rch runtime dir rch is willing to remove.
    Unrecognized,
    /// The class is disabled by configuration (a `0` idle window).
    ClassDisabled,
    /// Not idle long enough yet.
    TooYoung {
        /// Observed idle age.
        age_secs: u64,
        /// Window it must clear.
        required_secs: u64,
    },
    /// A process holds a descriptor open under the dir, or is cwd'd into it.
    OpenHandles,
    /// A live process's command line names the dir.
    LiveProcess,
    /// A gate could not be evaluated. Named so the operator can fix the
    /// worker rather than wonder why nothing is collected.
    GateUnavailable(&'static str),
}

impl std::fmt::Display for GcKeepReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unrecognized => f.write_str("not an rch-managed runtime dir"),
            Self::ClassDisabled => f.write_str("collection disabled for this class by config"),
            Self::TooYoung {
                age_secs,
                required_secs,
            } => write!(
                f,
                "idle {}h < required {}h",
                age_secs / 3600,
                required_secs / 3600
            ),
            Self::OpenHandles => f.write_str("open file descriptors under the dir"),
            Self::LiveProcess => f.write_str("a live process is rooted at the dir"),
            Self::GateUnavailable(gate) => write!(f, "{gate} gate unavailable (treated as in use)"),
        }
    }
}

impl GcKeepReason {
    /// Stable machine-readable tag for JSON output.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unrecognized => "unrecognized",
            Self::ClassDisabled => "class_disabled",
            Self::TooYoung { .. } => "too_young",
            Self::OpenHandles => "open_handles",
            Self::LiveProcess => "live_process",
            Self::GateUnavailable(_) => "gate_unavailable",
        }
    }
}

/// The decision for one enumerated dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcVerdict {
    /// Every gate passed; gc may remove it (`--apply`).
    Collect,
    /// Left in place, with the reason.
    Keep(GcKeepReason),
}

impl GcVerdict {
    /// Whether this dir would be removed.
    #[must_use]
    pub fn is_collect(&self) -> bool {
        matches!(self, Self::Collect)
    }
}

/// Decide whether one enumerated dir may be collected.
///
/// The gates, ALL of which must hold, in the order they are cheapest to
/// explain:
///
/// 1. the basename is a class rch created and is willing to remove;
/// 2. the class is enabled (a `0` window disables it);
/// 3. the dir has been idle at least the class's window — `newest_mtime_unix`
///    is the newest mtime of the dir *or any descendant*, so an active build
///    can never clear this;
/// 4. no open file descriptor and no cwd under the dir;
/// 5. no live process rooted at the dir.
///
/// Any gate that could not be evaluated ([`GateEvidence::Unknown`]) blocks
/// collection, matching the worker's final check before applying this plan.
#[must_use]
pub fn evaluate_gc_candidate(
    entry: &RemoteTargetEntry,
    now_unix: u64,
    policy: &GcPolicy,
) -> GcVerdict {
    let class = entry.class();
    if class == GcClass::Unrecognized {
        return GcVerdict::Keep(GcKeepReason::Unrecognized);
    }
    let Some(required_secs) = policy.window_secs(class) else {
        return GcVerdict::Keep(GcKeepReason::ClassDisabled);
    };
    if entry.newest_mtime_unix == 0 {
        return GcVerdict::Keep(GcKeepReason::GateUnavailable("mtime"));
    }
    let age_secs = entry.age_secs(now_unix);
    if age_secs < required_secs {
        return GcVerdict::Keep(GcKeepReason::TooYoung {
            age_secs,
            required_secs,
        });
    }
    let strict = class.requires_known_gates();
    match entry.open_handles {
        GateEvidence::Held => return GcVerdict::Keep(GcKeepReason::OpenHandles),
        GateEvidence::Unknown if strict => {
            return GcVerdict::Keep(GcKeepReason::GateUnavailable("open-descriptor"));
        }
        _ => {}
    }
    match entry.live_process {
        GateEvidence::Held => return GcVerdict::Keep(GcKeepReason::LiveProcess),
        GateEvidence::Unknown if strict => {
            return GcVerdict::Keep(GcKeepReason::GateUnavailable("live-process"));
        }
        _ => {}
    }
    GcVerdict::Collect
}

/// Second-pass byte-cap eviction, in Rust so every eviction carries the same
/// per-dir reasoning as a TTL collection.
///
/// After the TTL verdicts, when the total size of everything still on disk
/// exceeds `cap_kb` (`[remediation.pooled_target] reaper_max_cache_gb`; `0`
/// disables), evict OLDEST-FIRST until back under budget. Returns the indices
/// of `entries` to additionally collect, in eviction order.
///
/// A cap eviction is held to *more* than the TTL pass required of it: the dir
/// must still clear the SHORT idle window (the active-build safety floor — a
/// disk budget must never clip a running build) and must still pass the same
/// liveness gates. An unavailable gate blocks eviction for every class.
#[must_use]
pub fn select_cap_evictions(
    entries: &[RemoteTargetEntry],
    verdicts: &[GcVerdict],
    now_unix: u64,
    policy: &GcPolicy,
    cap_kb: u64,
) -> Vec<usize> {
    if cap_kb == 0 || entries.len() != verdicts.len() {
        return Vec::new();
    }
    let mut remaining_kb: u64 = entries
        .iter()
        .zip(verdicts)
        .filter(|(_, v)| !v.is_collect())
        .map(|(e, _)| e.kb)
        .sum();
    if remaining_kb <= cap_kb {
        return Vec::new();
    }

    let mut candidates: Vec<usize> = entries
        .iter()
        .zip(verdicts)
        .enumerate()
        .filter(|(_, (entry, verdict))| {
            if verdict.is_collect() {
                return false;
            }
            let class = entry.class();
            if class == GcClass::Unrecognized || policy.window_secs(class).is_none() {
                return false;
            }
            if entry.newest_mtime_unix == 0 || entry.age_secs(now_unix) < policy.idle_secs {
                return false;
            }
            let strict = class.requires_known_gates();
            let gate_ok = |g: GateEvidence| match g {
                GateEvidence::Free => true,
                GateEvidence::Held => false,
                GateEvidence::Unknown => !strict,
            };
            gate_ok(entry.open_handles) && gate_ok(entry.live_process)
        })
        .map(|(idx, _)| idx)
        .collect();
    // Oldest first, so the warm pools that survive are the ones still in use.
    // Path is the tie-break so the order is deterministic across runs.
    candidates.sort_by(|a, b| {
        entries[*a]
            .newest_mtime_unix
            .cmp(&entries[*b].newest_mtime_unix)
            .then_with(|| entries[*a].path.cmp(&entries[*b].path))
    });

    let mut evict = Vec::new();
    for idx in candidates {
        if remaining_kb <= cap_kb {
            break;
        }
        remaining_kb = remaining_kb.saturating_sub(entries[idx].kb);
        evict.push(idx);
    }
    evict
}

/// One dir `rch gc --apply` intends to remove, with the window and tag the
/// worker re-checks it against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcCollectTarget {
    /// Absolute path on the worker.
    pub path: String,
    /// Idle window (minutes) the worker re-verifies before removing.
    pub idle_minutes: u64,
    /// Trigger tag recorded on the removal.
    pub trigger: &'static str,
}

/// Build the removal script for an explicit, already-decided list of dirs.
///
/// This is the ONLY code path by which `rch gc --apply` deletes anything, and
/// it re-runs every gate on the worker immediately before each `rm`:
/// still-a-directory, still idle past its window, no open descriptors, no live
/// process. The client's verdict is therefore a *proposal*; the worker's
/// re-check is the authority, which closes the window between enumeration and
/// removal (a build can start in between — enumeration of a loaded worker takes
/// minutes).
///
/// Every path is re-validated with [`is_safe_gc_path`] and must carry a
/// recognized rch basename, so neither a corrupted enumeration nor a hostile
/// path can widen what gets removed. Returns `Err` naming the offending path
/// rather than silently dropping it.
///
/// Emits the same `RCH_REAP_RM` / `RCH_REAP_ERR_V2` / `RCH_WORKER_REAP_METRICS`
/// lines as [`worker_sweep_command`], plus `RCH_GC_SKIP <trigger> <reason>
/// <path>` for a dir the worker's re-check declined.
pub fn collect_paths_command(targets: &[GcCollectTarget]) -> Result<String, String> {
    collect_paths_command_with_registry(targets, SOURCE_CLAIM_REGISTRY)
}

/// Why `target` may not be embedded in a removal command, or `None` if it may.
///
/// [`collect_paths_command`] refuses a batch containing any such target. Callers
/// screen targets with this first and report each rejected one as a skip, so a
/// single unembeddable path (for example, one containing a control character)
/// cannot abort a whole worker's collection (bd-kr4qb).
#[must_use]
pub fn collect_target_rejection(target: &GcCollectTarget) -> Option<String> {
    if !is_safe_gc_path(&target.path) {
        return Some(format!(
            "refusing to collect {:?}: not a normalized absolute, `..`-free, control-free path at \
             least two levels deep",
            target.path
        ));
    }
    if GcClass::from_path(&target.path) == GcClass::Unrecognized {
        return Some(format!(
            "refusing to collect {:?}: basename is not an rch-managed runtime dir",
            target.path
        ));
    }
    if target.idle_minutes == 0 {
        return Some(format!(
            "refusing to collect {:?}: a zero idle window would remove a live dir",
            target.path
        ));
    }
    if !target
        .trigger
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Some(format!("invalid trigger tag {:?}", target.trigger));
    }
    None
}

fn collect_paths_command_with_registry(
    targets: &[GcCollectTarget],
    registry: &str,
) -> Result<String, String> {
    collect_paths_script(targets, registry, false)
}

/// Transfers prefilter by the top directory's age, so many proposed caches
/// still have recent descendants. Take the expensive worker-wide snapshots
/// only when the whole-tree age check finds the first truly idle candidate.
pub fn collect_transfer_paths_command(targets: &[GcCollectTarget]) -> Result<String, String> {
    collect_paths_script(targets, SOURCE_CLAIM_REGISTRY, true)
}

fn collect_paths_script(
    targets: &[GcCollectTarget],
    registry: &str,
    defer_snapshots: bool,
) -> Result<String, String> {
    if targets.is_empty() {
        return Err("no targets to collect".to_string());
    }
    let mut list = String::new();
    for target in targets {
        if let Some(rejection) = collect_target_rejection(target) {
            return Err(rejection);
        }
        let entry = format!("{}:{}:{}", target.idle_minutes, target.trigger, target.path);
        list.push(' ');
        list.push_str(&shell_escape::escape(entry.into()));
    }
    // `$__tmpbase` is the mktemp location for the gate snapshots and is
    // resolved by the very prelude that creates the dirs being collected.
    let tmp_base_prelude = crate::gc_roots::remote_cargo_home_base_prelude();
    let tmp_base_var = crate::gc_roots::RCH_CARGO_HOME_BASE_VAR;
    let first_snapshot = if defer_snapshots {
        ""
    } else {
        "__gc_start_gates; __gc_gates_started=1; "
    };
    Ok(format!(
        "set -u; \
         {tmp_base_prelude}; \
         __tmpbase=\"${{{tmp_base_var}}}\"; \
         __held=\"\"; __proc=\"\"; __gc_gates_started=0; \
         __gc_start_gates() {{ {gates} }}; {first_snapshot}\
         {source_gate}\
         removed=0; freed_kb=0; \
         for __e in{list}; do \
           __mins=${{__e%%:*}}; __r=${{__e#*:}}; __tag=${{__r%%:*}}; d=${{__r#*:}}; \
           if [ ! -d \"$d\" ]; then printf 'RCH_GC_SKIP %s missing %s\\n' \"$__tag\" \"$d\"; continue; fi; \
           {early_recent}\
           if [ \"$__gc_gates_started\" -eq 0 ]; then __gc_start_gates; __gc_gates_started=1; fi; \
           if ! __gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP %s gate %s\\n' \"$__tag\" \"$d\"; continue; fi; \
           {source_begin}\
           {held_recent}\
           sz=$(du -sk \"$d\" 2>/dev/null | awk '{{print $1}}'); [ -z \"$sz\" ] && sz=0; \
           if __rmerr=$(rm -rf -- \"$d\" 2>&1); then \
             removed=$((removed + 1)); freed_kb=$((freed_kb + sz)); \
             printf 'RCH_REAP_RM %s %s %s\\n' \"$sz\" \"$__tag\" \"$d\"; \
           else \
             {error_event}\
           fi; \
           {source_end}\
         done; \
         {gate_cleanup}\
         printf 'RCH_WORKER_REAP_METRICS removed=%s freed_kb=%s\\n' \"$removed\" \"$freed_kb\"",
        gates = gate_snapshot_fragment(),
        gate_cleanup = gate_snapshot_cleanup(),
        source_gate = source_claim_gate_fragment(registry),
        source_begin = checked_source_admission("\"$__tag\""),
        source_end = SOURCE_GC_CHECKED_RETIREMENT,
        early_recent = checked_source_recent_activity("\"$__mins\"", "\"$__tag\"", false),
        held_recent = checked_source_recent_activity("\"$__mins\"", "\"$__tag\"", true),
        error_event = reap_error_event("\"$__tag\""),
    ))
}

/// One dir a `--apply` run declined at removal time, or that an inventory or a
/// sweep left out from the start because of a mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcSkip {
    /// Trigger tag of the pass that declined it, or `discovery`.
    pub trigger: String,
    /// Why: `missing`, `active`, `gate`, `source-ownership`,
    /// `mounted:<mount point>` for what is mounted at or in it, or
    /// `behind:<mount point>` for the first of all dirs found inside a mount
    /// (bd-igg12).
    pub reason: String,
    /// Absolute path.
    pub path: String,
}

/// Parse the `RCH_GC_SKIP <trigger> <reason> <path>` lines.
#[must_use]
pub fn parse_gc_skips(stdout: &str) -> Vec<GcSkip> {
    stdout
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("RCH_GC_SKIP ")?;
            let mut parts = rest.splitn(3, ' ');
            let trigger = parts.next()?.to_string();
            let reason = parts.next()?.to_string();
            let path = parts.next()?;
            if path.is_empty() {
                return None;
            }
            Some(GcSkip {
                trigger,
                reason,
                path: path.to_string(),
            })
        })
        .collect()
}

/// A stale-target GC reservation (`fc-*.claim`) younger than this is never
/// judged abandoned (bd-gyehj).
pub const ABANDONED_GC_CLAIM_MIN_MINUTES: u64 = 6 * 60;

/// Add the worker-owned byte reserve to a known, finite GC transaction. This
/// wrapper must precede every scratch allocation. It does not change candidate
/// policy or waive ownership, liveness, retention, or retirement checks.
#[must_use]
pub fn with_gc_recovery_reserve(registry: &str, command: &str) -> String {
    crate::recovery_reserve::gc_command(
        registry,
        command,
        &abandoned_gc_claims_command_with_registry(true, registry, ABANDONED_GC_CLAIM_MIN_MINUTES),
    )
}

/// Report, and with `apply` release, abandoned GC reservations on a worker.
///
/// A GC supervisor that dies between `__gc_source_begin` and
/// `__gc_source_end` (ssh timeout, kill, OOM, reboot) leaves its `fc-*.claim`
/// behind, and it fences every build of that tree from then on. The claim is
/// kept on purpose after a KILL, because the `rm` child may still be deleting
/// (see [`source_claim_gate_fragment`]), so a free metadata lock does not
/// prove the deletion is over. A claim counts as abandoned only when all of
/// these hold. Processes are listed before the registry's metadata lock is
/// taken; the record and its age are checked under it, right before the move:
/// - it is at least `min_age_minutes` old;
/// - its record is intact (regular file, digest matches);
/// - no process has its cwd, root or an open descriptor at or under the path
///   (from `/proc`, on macOS from the `lsof` listing the sweeps use);
/// - no process's argv names the path.
///
/// Release is the move to `released/` that `__gc_source_end` performs.
/// Emits `RCH_GC_CLAIMS <status>` once, then one
/// `RCH_GC_CLAIM <verdict> <reason> <age_minutes> <name> <path>` per claim.
#[must_use]
pub fn abandoned_gc_claims_command(apply: bool) -> String {
    abandoned_gc_claims_command_with_registry(
        apply,
        SOURCE_CLAIM_REGISTRY,
        ABANDONED_GC_CLAIM_MIN_MINUTES,
    )
}

/// [`abandoned_gc_claims_command`] against an explicit registry and age.
#[must_use]
pub fn abandoned_gc_claims_command_with_registry(
    apply: bool,
    registry: &str,
    min_age_minutes: u64,
) -> String {
    let registry = shell_escape::escape(registry.into());
    let apply = u8::from(apply);
    format!(
        r#"{scratch}{capture}{REGISTRY_SYNC}r={registry}; min={min_age_minutes}; apply={apply}; moved=0;
if [ ! -d "$r" ] || [ -L "$r" ]; then printf 'RCH_GC_CLAIMS none\n'; exit 0; fi;
if [ -L "$r/metadata.lock" ]; then printf 'RCH_GC_CLAIMS unsafe-lock\n'; exit 0; fi;
if ! command -v flock >/dev/null 2>&1; then printf 'RCH_GC_CLAIMS no-flock\n'; exit 0; fi;
census=linux;
if [ ! -d /proc/self/fd ]; then
  if [ "$(uname -s 2>/dev/null)" = Darwin ]; then census=lsof;
  else printf 'RCH_GC_CLAIMS no-proc\n'; exit 0; fi;
fi;
refs=$(rch_gc_mktemp) && args=$(rch_gc_mktemp) || exit 1;
trap 'rm -f -- "$refs" "$args"' EXIT;
# A nonempty prefix is not a complete inventory. Avoid pipelines that mask
# producer errors and refuse retirement if either capture could be partial.
if [ "$census" = lsof ]; then __gc_capture "$refs" lsof -w -n -P -F n && [ -s "$refs" ];
else __gc_linux_references "$refs" claims; fi || {{
  printf 'RCH_GC_CLAIMS incomplete-handles\n'; exit 0;
}};
if __gc_capture "$args" ps -ww -eo pid=,args= && [ -s "$args" ]; then :;
else printf 'RCH_GC_CLAIMS incomplete-processes\n'; exit 0; fi;
# The listings take seconds on a busy worker, and every build waits for this
# lock, so they come first. They cannot miss an owner: the claim itself keeps
# new builds and sweeps out of its folder, so whoever still works in there
# started hours ago.
exec 8>"$r/metadata.lock" || exit 1;
if ! flock -x -w 30 8; then printf 'RCH_GC_CLAIMS busy\n'; exit 0; fi;
printf 'RCH_GC_CLAIMS ok\n';
now=$(date +%s);
for c in "$r"/fc-*.claim; do
  [ -e "$c" ] || [ -L "$c" ] || continue;
  n=${{c##*/}}; p=-; age=0; v=keep;
  # Automatic reserve recovery can retire only the exact generation-bound
  # claim; ordinary operator scans retain their existing all-claim behavior.
  if [ -n "${{RCH_RECOVERY_GC_CLAIM-}}" ] && [ "$n" != "$RCH_RECOVERY_GC_CLAIM" ]; then continue; fi;
  if [ -L "$c" ] || [ ! -f "$c" ]; then why=unsafe-record;
  else
    # GNU first, then BSD. A time neither can read counts as now, so as young.
    m=$(stat -c %Y -- "$c" 2>/dev/null || stat -f %m -- "$c" 2>/dev/null) || m=$now;
    case "$m" in ''|*[!0-9]*) m=$now;; esac;
    age=$(( (now - m) / 60 ));
    p=$(head -n 1 -- "$c"); d=${{n#*.}}; d=${{d%%.*}}; a=$(sha256sum -- "$c");
    if [ "${{a%% *}}" != "$d" ] || [ -z "$p" ]; then why=unsafe-record;
    elif [ "$age" -lt "$min" ]; then why=young;
    elif ! h=$(RCH_GC_MATCH_PATH="$p" awk -v census="$census" 'BEGIN {{q=ENVIRON["RCH_GC_MATCH_PATH"]; p=q "/"}} census=="lsof" {{if (substr($0,1,1)!="n") next; $0=substr($0,2)}} index($0,p)==1 || $0==q {{f=1; exit}} END{{print(f?"held":"free")}}' "$refs"); then why=unreadable-handles;
    elif [ "$h" != free ]; then why=open-handle;
    elif ! h=$(RCH_GC_MATCH_PATH="$p" awk 'BEGIN {{p=ENVIRON["RCH_GC_MATCH_PATH"]}} index($0,p)>0 {{f=1; exit}} END{{print(f?"held":"free")}}' "$args"); then why=unreadable-processes;
    elif [ "$h" != free ]; then why=live-process;
    elif [ "$apply" = 1 ]; then
      dest="$r/released/$n";
      if [ ! -L "$r/released" ] && (umask 077; mkdir -p -- "$r/released") && [ ! -e "$dest" ] && [ ! -L "$dest" ] \
        && mv -- "$c" "$dest" && moved=1 && sync -f "$dest" && sync -f "$r/released"; then v=released; why=abandoned;
      else why=release-failed; fi;
    else v=would-release; why=abandoned; fi;
  fi;
  printf 'RCH_GC_CLAIM %s %s %s %s %s\n' "$v" "$why" "$age" "$n" "$p";
done;
if [ "$moved" = 1 ]; then sync -f "$r" 2>/dev/null || :; fi;
"#,
        capture = GC_SNAPSHOT_CAPTURE,
        scratch = crate::recovery_reserve::GC_SHELL_HELPERS,
    )
}

/// Release abandoned GC reservations as part of the daemon's periodic sweep
/// (bd-mxp3v). Most workers have no claim old enough to judge, and builds wait
/// for the registry lock, so this looks for one before it takes any lock.
#[must_use]
pub fn abandoned_gc_claims_sweep_command() -> String {
    abandoned_gc_claims_sweep_command_with_registry(
        SOURCE_CLAIM_REGISTRY,
        ABANDONED_GC_CLAIM_MIN_MINUTES,
    )
}

/// [`abandoned_gc_claims_sweep_command`] against an explicit registry and age.
#[must_use]
pub fn abandoned_gc_claims_sweep_command_with_registry(
    registry: &str,
    min_age_minutes: u64,
) -> String {
    let release = with_gc_recovery_reserve(
        registry,
        &abandoned_gc_claims_command_with_registry(true, registry, min_age_minutes),
    );
    let registry = shell_escape::escape(registry.into());
    format!(
        "if [ -n \"$(find {registry} -maxdepth 1 -type f -name 'fc-*.claim' \
         -mmin +{min_age_minutes} 2>/dev/null | head -n 1)\" ]; then {release}; \
         else printf 'RCH_GC_CLAIMS none\\n'; fi"
    )
}

/// One `RCH_GC_CLAIM` line from [`abandoned_gc_claims_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcClaimReport {
    /// `keep`, `would-release` or `released`.
    pub verdict: String,
    pub reason: String,
    pub age_minutes: u64,
    pub name: String,
    /// The claimed tree, `-` when the record could not be read.
    pub path: String,
}

/// Parse the claims scan: its `RCH_GC_CLAIMS` status (absent when the script
/// never reached it) and every claim line.
#[must_use]
pub fn parse_gc_claim_reports(stdout: &str) -> (Option<String>, Vec<GcClaimReport>) {
    let mut status = None;
    let mut claims = Vec::new();
    for line in stdout.lines() {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("RCH_GC_CLAIMS ") {
            status = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("RCH_GC_CLAIM ") {
            let mut parts = rest.splitn(5, ' ');
            let (Some(verdict), Some(reason), Some(age), Some(name), Some(path)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            let Ok(age_minutes) = age.parse() else {
                continue;
            };
            claims.push(GcClaimReport {
                verdict: verdict.to_string(),
                reason: reason.to_string(),
                age_minutes,
                name: name.to_string(),
                path: path.to_string(),
            });
        }
    }
    (status, claims)
}

/// Least age, by both root mtime and ctime, before a retained source copy may be
/// removed automatically. The owner approved "over 3 days" (bd-psywj,
/// 2026-12-21) and left a shorter limit to us on 2026-12-25 (bd-rk4tn). It is
/// the owner's decision, so this is a constant and not a setting.
pub const RETAINED_SOURCE_MIN_AGE_MINUTES: u64 = 12 * 60;

/// No copy is started once a pass has run this long. The daemon visits workers
/// one at a time, so a backlog on a slow disk must not hold up the others; the
/// next pass continues it.
const RETAINED_SOURCE_PASS_SECONDS: u32 = 300;

/// End a pass while the worker's IO is stalled at least this much (percent,
/// `full avg10`). The copies can wait an hour; the builds cannot.
const RETAINED_SOURCE_MAX_IO_STALL: u32 = 50;

/// Only copies that were sealed less than this long ago share files with the copy
/// before them. Sharing renews the times that the age limit is read from, but
/// not the time of the seal, so this bounds how much longer such a copy stays.
const RETAINED_SOURCE_SHARE_WITHIN_SECONDS: u32 = 6 * 60 * 60;

/// How long one pass compares copies, in steps of a fixed length. Before each
/// step it looks at the worker's IO again.
const RETAINED_SOURCE_SHARE_SECONDS: u32 = 120;
const RETAINED_SOURCE_SHARE_STEP_SECONDS: u32 = 30;

/// Where finished source copies lie below a staging base, as shell patterns on
/// `$base`. The removal and the report of `rch gc --retained` both use it: with
/// a list of its own the report showed 24 of 311 copies (bd-dn484).
const RETAINED_SOURCE_PLACES: &str = r#""$base"/source-content-pair-*.retained-* "$base"/*/*.retained-* "$base"/offroot/*/*.retained-*"#;

/// `rch_finished_copy <folder>`: whether `source-retain` gives a copy this kind
/// of name. A project can have folders of its own called `*.retained-*`.
const RETAINED_SOURCE_NAME: &str = r#"rch_finished_copy() {
  rch_copy_id=${1##*.retained-}; rch_copy_key=${1##*/}; rch_copy_key=${rch_copy_key%.retained-*};
  rch_copy_key=${rch_copy_key#source-content-pair-}; rch_copy_key=${rch_copy_key#paired-};
  case "$rch_copy_id$rch_copy_key" in *[!0-9a-f]*) return 1;; esac;
  case "${#rch_copy_id}:${#rch_copy_key}" in 32:16|32:32) ;; *) return 1;; esac;
};"#;

/// Remove retained source copies past [`RETAINED_SOURCE_MIN_AGE_MINUTES`] from
/// a Linux worker's staging base (bd-psywj).
///
/// `rch-wkr source-retain` renames each finished job's private source to
/// `<name>.retained-<identity>` and seals it with a `.rch-retention-v1` link
/// naming that identity. Nothing used to remove them: on 2026-12-21 they held
/// 727 GB across 14 workers.
///
/// A copy is removed only when all of these hold. Every one is checked while
/// this pass publishes its own claim on the copy, or after that:
/// - its name and its own seal agree on the identity;
/// - no `.claim` or `.pending` covers it, a parent or a child, in either
///   registry. A claimed copy stays at any age: `source-retain` still needs it
///   until the dispatcher has recorded the retirement;
/// - no keep marker is in or above it, and no Git repository is in it, other
///   than those that came with its source or that its build made
///   ([`RETAINED_SOURCE_GC_GUARD`]);
/// - its root's mtime and ctime are both past the age limit;
/// - nothing is mounted at or under it;
/// - no process has it open, as its cwd or root, or in its arguments;
/// - no process whose maps this login can read has a file in it mapped.
///
/// A check that cannot be completed keeps the copy. The seal is removed last,
/// so a later pass still recognizes a copy whose removal was interrupted.
///
/// The copies that stay repeat most of their files: about two thirds of their
/// space on four workers on 2026-12-25 (bd-ojagc). So `rch-wkr source-retain
/// share` then gives the files of a new copy one inode with the same files of
/// the copy before it. That needs the same claim on the new copy. Neither copy
/// may have a keep marker, a source claim, a mount or a process that uses it. An
/// `rch-wkr` without this operation skips the step. A copy that cannot be read
/// or claimed does not end the pass here.
///
/// # Errors
/// Refuses a base that is not a safe GC scan root.
pub fn retained_source_retirement_command(staging_base: &str) -> Result<String, String> {
    retained_source_retirement_command_with_registry(
        staging_base,
        SOURCE_CLAIM_REGISTRY,
        RETAINED_SOURCE_MIN_AGE_MINUTES,
    )
}

/// [`retained_source_retirement_command`] against an explicit claim registry
/// and age, for tests: nothing can backdate a real ctime. Production always
/// uses the approved age.
///
/// # Errors
/// Refuses a base that is not a safe GC scan root.
pub fn retained_source_retirement_command_with_registry(
    staging_base: &str,
    registry: &str,
    min_age_minutes: u64,
) -> Result<String, String> {
    if !is_safe_gc_path(staging_base) {
        return Err(format!("unsafe retained source root {staging_base:?}"));
    }
    let script = format!(
        r#"set -u; {source_gate}
{RETAINED_SOURCE_NAME}
__rs_snapshot() {{ {gate_cleanup}{gates} }};
__rs_old() {{
  # 0: both root times are past the limit; 1: too young; 2: unknown.
  __rs_times=$(stat -c '%Y %Z' -- "$1" 2>/dev/null) && __rs_now=$(date +%s) || return 2;
  for __rs_time in $__rs_times; do
    [ "$((__rs_now - __rs_time))" -gt {min_age_seconds} ] || return 1;
  done;
}};
__rs_unmounted() {{ rch_mounted_in "$1"; [ "$?" -eq 1 ]; }};
__rs_unmapped() {{
  # Processes come and go, and another login's maps are unreadable, so only a
  # match proves anything here. The snapshot is the check that fails closed.
  ! cat /proc/[0-9]*/maps 2>/dev/null | grep -qF -- " $1/";
}};
__rs_stalled() {{
  __rs_stall=$(awk '$1=="full" {{sub(/^avg10=/, "", $2); print int($2)}}' "${{RCH_GC_IO_PRESSURE:-/proc/pressure/io}}" 2>/dev/null);
  [ "${{__rs_stall:-0}}" -ge {max_io_stall} ];
}};
__rs_own_kb() {{
  # What a removal frees: a file that another copy shares stays there.
  find "$1" -xdev -printf '%i %n %y %k\n' 2>/dev/null \
    | awk '$3=="d" || $2<2 {{s+=$4; next}} ++names[$1]==$2 {{s+=$4}} END {{print s+0}}';
}};
__rs_may_share() {{
  # A step passes over a file that takes longer than all of it, so none is short.
  __rs_now=$(date +%s) || return 1;
  if [ "$((__rs_until - __rs_now))" -lt {share_step_seconds} ]; then sharing=time; return 1; fi;
  if __rs_stalled; then sharing=io-pressure; return 1; fi;
}};
__rs_unmarked() {{
  # No keep marker is in or above this copy, and its seal is its own.
  rch_retiring_identity=${{1##*.retained-}};
  rch_retained_source_gc_hold "$1"; [ "$?" -eq 1 ];
}};
__rs_skip() {{ printf 'RCH_GC_SKIP retained-source %s %s\n' "$1" "$d"; }};
__rs_held() {{
  if [ -n "$rch_hold_mount" ]; then busy=$((busy + 1)); __rs_skip "mounted:$rch_hold_mount";
  else held=$((held + 1)); __rs_skip marker; fi;
}};
__held=""; __proc=""; __rs_start=$(date +%s) || exit 1;
seen=0; removed=0; freed_kb=0; young=0; held=0; claimed=0; busy=0; unknown=0; failed=0; stopped=no;
shared=0; shared_kb=0; sharing=no; __rs_plan="";
base=$(cd {base} 2>/dev/null && pwd -P) || base="";
case "$base" in /*/*) ;; *) base=""; stopped=no-base;; esac;
if [ -n "$base" ]; then
for d in {RETAINED_SOURCE_PLACES}; do
  [ -d "$d" ] && [ ! -L "$d" ] && rch_finished_copy "$d" || continue;
  __rs_id=$rch_copy_id;
  seen=$((seen + 1));
  if __rs_old "$d"; then :; else
    if [ "$?" -eq 1 ]; then young=$((young + 1)); else unknown=$((unknown + 1)); __rs_skip age-unknown; fi;
    continue;
  fi;
  if [ "$((__rs_now - __rs_start))" -ge {pass_seconds} ]; then stopped=time; break; fi;
  if __rs_stalled; then stopped=io-pressure; break; fi;
  # Exact text matching below needs a plain path that is also the physical one.
  case "$d" in *[!A-Za-z0-9._/+@=,:-]*) unknown=$((unknown + 1)); __rs_skip unusual-path; continue;; esac;
  if [ "$(cd "$d" 2>/dev/null && pwd -P)" != "$d" ]; then unknown=$((unknown + 1)); __rs_skip aliased; continue; fi;
  rch_retiring_identity=$__rs_id;
  if rch_retained_source_gc_hold "$d"; then __rs_held; continue;
  elif [ "$?" -ne 1 ]; then unknown=$((unknown + 1)); __rs_skip marker-unknown; continue; fi;
  if __gc_source_begin "$d"; then __gc_source_yield; else
    case "$?" in
      1) claimed=$((claimed + 1)); __rs_skip source-ownership; continue;;
      3) __rs_held; continue;;
      4) continue;;
      *) printf 'RCH_GC_ADMISSION_UNKNOWN %s\n' "$d" >&2; exit 1;;
    esac;
  fi;
  __rs_why="";
  __rs_old "$d" || __rs_why=active;
  if [ -z "$__rs_why" ]; then __rs_snapshot; __gc_gates_ok "$d" || __rs_why=gate; fi;
  if [ -z "$__rs_why" ]; then __rs_unmapped "$d" || __rs_why=mapped; fi;
  if [ -n "$__rs_why" ]; then
    {source_end}busy=$((busy + 1)); __rs_skip "$__rs_why";
    if [ "$__rs_why" = gate ] && [ "$((__held_ok + __proc_ok))" -ne 2 ]; then stopped=no-snapshot; break; fi;
    continue;
  fi;
  sz=$(__rs_own_kb "$d"); [ -n "$sz" ] || sz=0;
  if __rmerr=$(find "$d" -mindepth 1 -maxdepth 1 ! -name .rch-retention-v1 -exec rm -rf --one-file-system -- {{}} + 2>&1 \
      && rm -rf --one-file-system -- "$d" 2>&1); then
    removed=$((removed + 1)); freed_kb=$((freed_kb + sz));
    printf 'RCH_REAP_RM %s retained-source %s\n' "$sz" "$d";
  else
    failed=$((failed + 1)); {error_event}
  fi;
  {source_end}
done;
if [ "$stopped" = no ] && [ "$seen" -gt 0 ]; then
  __rs_share_failed=no; sharing=yes;
  if ! __rs_plan=$("${{RCH_RECOVERY_RESERVE_WKR-}}" source-retain share-plan "$base" {share_within_seconds} 2>&1 8>&-); then
    case "$__rs_plan" in
      *': invalid retention arguments'*) sharing=unsupported;;
      *) __rs_share_failed=yes; printf 'RCH_GC_SHARE_FAILED %s\n' "$__rs_plan" >&2;;
    esac;
    __rs_plan="";
  fi;
  __rs_until=$(($(date +%s) + {share_seconds}));
  # Pairs of a copy and the one before it. Every planned path is plain text, and
  # a line that something else wrote is no pair.
  set -- $(printf '%s\n' "$__rs_plan" | awk '$1=="RCH_SOURCE_PAIR" && NF==3 {{print $2, $3}}');
  while [ "$#" -ge 2 ]; do
    d=$1; __rs_earlier=$2; shift 2;
    __rs_may_share || break;
    # Read both trees before the claim. The check under the registry lock is
    # quick then, and a tree that cannot be read costs no more than its pair.
    if ! __rs_unmarked "$__rs_earlier"; then __rs_skip "earlier-${{rch_hold_mount:+mounted:}}${{rch_hold_mount:-marker}}"; continue; fi;
    if ! __gc_source_records_free "$__rs_earlier" read-only; then __rs_skip earlier-ownership; continue; fi;
    if ! __rs_unmarked "$d"; then __rs_skip "${{rch_hold_mount:+mounted:}}${{rch_hold_mount:-marker}}"; continue; fi;
    if __gc_source_begin "$d"; then __gc_source_yield; else
      case "$?" in
        1) __rs_skip source-ownership; continue;;
        3|4) continue;;
        *) printf 'RCH_GC_ADMISSION_UNKNOWN %s\n' "$d" >&2; __rs_share_failed=yes; break;;
      esac;
    fi;
    __rs_why="";
    # Comparing takes long. Never let other builds wait for the registry then.
    # From here on a write to one copy could change both, so neither is in use.
    if [ "$__gc_unlocked" -ne 1 ]; then __rs_why=registry-locked; sharing=registry-locked;
    elif ! __rs_unmounted "$d" || ! __rs_unmounted "$__rs_earlier"; then __rs_why=mounted;
    else
      __rs_snapshot;
      if ! __gc_gates_ok "$d" || ! __gc_gates_ok "$__rs_earlier"; then __rs_why=gate;
      elif ! __rs_unmapped "$d" || ! __rs_unmapped "$__rs_earlier"; then __rs_why=mapped; fi;
      if [ "$((__held_ok + __proc_ok))" -ne 2 ]; then sharing=no-snapshot; fi;
    fi;
    while [ -z "$__rs_why" ] && __rs_may_share; do
      if __rs_out=$("$RCH_RECOVERY_RESERVE_WKR" source-retain share "$d" "$__rs_earlier" {share_step_seconds} 8>&-); then
        __rs_kb=${{__rs_out##* kib=}}; shared_kb=$((shared_kb + ${{__rs_kb%% *}}));
        case "$__rs_out" in *' complete=yes') shared=$((shared + 1)); break;; esac;
      elif [ -d "$__rs_earlier" ]; then
        __rs_why=share-failed; __rs_share_failed=yes;
        printf 'RCH_GC_SHARE_FAILED %s\n' "$d" >&2;
      else __rs_why=earlier-copy-gone; fi;
    done;
    {source_end}
    if [ -n "$__rs_why" ]; then __rs_skip "$__rs_why"; fi;
    [ "$sharing" = yes ] || break;
  done;
  if [ "$__rs_share_failed" = yes ]; then sharing=failed; fi;
fi;
fi;
{gate_cleanup}
printf 'RCH_RETAINED_SOURCES seen=%s removed=%s freed_kb=%s young=%s held=%s claimed=%s busy=%s unknown=%s failed=%s stopped=%s shared=%s shared_kb=%s sharing=%s\n' \
  "$seen" "$removed" "$freed_kb" "$young" "$held" "$claimed" "$busy" "$unknown" "$failed" "$stopped" "$shared" "$shared_kb" "$sharing"
"#,
        source_gate = source_claim_gate_fragment(registry),
        gates = gate_snapshot_fragment(),
        gate_cleanup = gate_snapshot_cleanup(),
        min_age_seconds = min_age_minutes.saturating_mul(60),
        pass_seconds = RETAINED_SOURCE_PASS_SECONDS,
        max_io_stall = RETAINED_SOURCE_MAX_IO_STALL,
        share_within_seconds = RETAINED_SOURCE_SHARE_WITHIN_SECONDS,
        share_seconds = RETAINED_SOURCE_SHARE_SECONDS,
        share_step_seconds = RETAINED_SOURCE_SHARE_STEP_SECONDS,
        base = shell_escape::unix::escape(staging_base.into()),
        source_end = SOURCE_GC_CHECKED_RETIREMENT,
        error_event = reap_error_event("retained-source"),
    );
    Ok(with_gc_recovery_reserve(registry, &script))
}

/// Totals of one [`retained_source_retirement_command`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetainedSourceSweep {
    /// Copies looked at, whatever their age.
    pub seen: u64,
    pub removed: u64,
    pub freed_kb: u64,
    /// Kept: not yet past the age limit.
    pub young: u64,
    /// Kept: a keep marker, a Git repository, or a seal that is not its own.
    pub held: u64,
    /// Kept: a live source claim covers it.
    pub claimed: u64,
    /// Kept: in use, mounted or changed when checked under the claim.
    pub busy: u64,
    /// Kept: a check could not be completed.
    pub unknown: u64,
    /// Removals that reported an error.
    pub failed: u64,
    /// `no`, or why the pass ended early: `time`, `io-pressure`,
    /// `no-snapshot` or `no-base`.
    pub stopped: String,
    /// New copies whose files are now compared with the copy before them.
    pub shared: u64,
    /// Space of the files that became one file with that copy's.
    pub shared_kb: u64,
    /// `yes`; `no` without a copy or after an early end of the pass;
    /// `unsupported` by an older `rch-wkr`; `failed`, with the reason on stderr;
    /// or why it ended early: `time`, `io-pressure`, `no-snapshot` or
    /// `registry-locked`.
    pub sharing: String,
}

/// Parse the closing `RCH_RETAINED_SOURCES` line. `None` means the pass never
/// finished, whatever individual removals it reported before that.
#[must_use]
pub fn parse_retained_source_sweep(stdout: &str) -> Option<RetainedSourceSweep> {
    let line = stdout
        .lines()
        .rev()
        .find_map(|line| line.trim_start().strip_prefix("RCH_RETAINED_SOURCES "))?;
    let field = |name: &str| {
        line.split(' ')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
    };
    let count = |name: &str| field(name)?.parse().ok();
    Some(RetainedSourceSweep {
        seen: count("seen")?,
        removed: count("removed")?,
        freed_kb: count("freed_kb")?,
        young: count("young")?,
        held: count("held")?,
        claimed: count("claimed")?,
        busy: count("busy")?,
        unknown: count("unknown")?,
        failed: count("failed")?,
        stopped: field("stopped")?.to_string(),
        shared: count("shared")?,
        shared_kb: count("shared_kb")?,
        sharing: field("sharing")?.to_string(),
    })
}

/// One `RCH_GC_RETAINED` line from [`retained_source_trees_census_command`].
///
/// This census only reports; [`retained_source_retirement_command`] is what
/// removes unclaimed copies past the age limit. It shows size, age, marker
/// status, and whether any active/pending source claim still references a
/// `<name>.retained-<identity>` tree, so operators can inspect them in
/// `rch gc --retained`. A file that several copies share counts in the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedSourceReport {
    /// `keep` (when an active/pending claim references the tree) or
    /// `unclaimed-preview` (read-only operator preview; `--apply` keeps it).
    pub verdict: String,
    /// `active-claim`, `retention-v1`, or `missing-marker`.
    pub reason: String,
    pub age_minutes: u64,
    pub kb: u64,
    pub path: String,
}

/// Build a read-only shell command that enumerates retained source copies and
/// checks whether any active or pending source claim references each one. In
/// `staging` it looks wherever the removal looks ([`RETAINED_SOURCE_PLACES`]),
/// in the other bases only for `source-content-pair-*` directly below them.
///
/// It inspects a bounded batch in a single SSH session. A busy registry can add
/// hundreds of roots, most of which have no retained children.
///
/// This command is strictly read-only and never deletes directories or claim
/// files.
#[must_use]
pub fn retained_source_trees_census_command(staging: &str, bases: &[String]) -> String {
    retained_census_script(staging, bases, SOURCE_CLAIM_REGISTRY)
}

fn retained_census_script(staging: &str, bases: &[String], registry: &str) -> String {
    let Ok(roots) = validate_discovery_roots(bases) else {
        return "printf 'RCH_GC_RETAINED_SOURCES skipped-invalid\\n'".to_string();
    };
    // The worker runs POSIX sh even when the dispatcher is on Windows.
    let operands = roots
        .into_iter()
        .map(|base| shell_escape::unix::escape(base.into()))
        .collect::<Vec<_>>()
        .join(" ");
    let registry = shell_escape::unix::escape(registry.into());
    let staging = shell_escape::unix::escape(staging.into());
    format!(
        r#"r={registry}; status=none; claims=; claims_read=
staging=$(cd {staging} 2>/dev/null && pwd -P)
{RETAINED_SOURCE_NAME}
legacy_r="";
if [ "$r" = "/var/tmp/rch-source-authority-locks/claims-v1" ]; then
  legacy_r="/tmp/rch-source-authority-locks/claims-v1";
fi;
for root in {operands}; do
if [ ! -d "$root" ] || [ -L "$root" ]; then continue; fi;
base=$(cd "$root" 2>/dev/null && pwd -P);
if [ -z "$base" ]; then printf 'RCH_GC_RETAINED_SOURCES unresolvable\n'; exit 0; fi;
case "$base" in /*/*) ;; *) printf 'RCH_GC_RETAINED_SOURCES skipped-shallow\n'; exit 0;; esac;
status=ok
now=$(date +%s);
if [ "$base" = "$staging" ]; then set -- {RETAINED_SOURCE_PLACES};
else set -- "$base"/source-content-pair-*.retained-*; fi;
for d do
  shift; [ -d "$d" ] && [ ! -L "$d" ] || continue;
  case "$d" in "$base"/source-content-pair-*) ;; *) rch_finished_copy "$d" || continue;; esac;
  set -- "$@" "$d";
done;
[ "$#" -gt 0 ] || continue;
# One du for all of them: it counts a file that several copies share once.
sizes=$(du -sk -- "$@" 2>/dev/null);
if [ -z "$claims_read" ]; then
  claims_read=1;
  claims=$(for reg in "$r" "$legacy_r"; do
    [ -n "$reg" ] && [ -d "$reg" ] && [ ! -L "$reg" ] || continue;
    for c in "$reg"/*.claim "$reg"/*.pending; do
      [ -f "$c" ] && [ ! -L "$c" ] && cat -- "$c" 2>/dev/null && echo;
    done;
  done);
fi;
for d do
  m=$(stat -c %Y -- "$d" 2>/dev/null) || m=$now;
  age=$(( (now - m) / 60 ));
  [ "$age" -lt 0 ] && age=0;
  kb=$(printf '%s\n' "$sizes" | copy="$d" awk '{{ tab = index($0, "\t") }}
    substr($0, tab + 1) == ENVIRON["copy"] {{ print substr($0, 1, tab - 1); exit }}');
  [ -z "$kb" ] && kb=0;
  if [ -e "$d/.rch-retention-v1" ] || [ -L "$d/.rch-retention-v1" ]; then
    marker=retention-v1;
  else
    marker=missing-marker;
  fi;
  id=${{d##*.retained-}};
  claimed=0;
  for reg in "$r" "$legacy_r"; do
    [ -n "$reg" ] && [ -d "$reg" ] && [ ! -L "$reg" ] || continue;
    for c in "$reg/$id".*.claim "$reg/$id".*.pending; do
      if [ -f "$c" ] && [ ! -L "$c" ]; then claimed=1; fi;
    done;
  done;
  if [ "$claimed" -eq 1 ] || printf '%s\n' "$claims" | grep -qFx -- "$d"; then
    v=keep; why=active-claim;
  else
    v=unclaimed-preview; why=$marker;
  fi;
  printf 'RCH_GC_RETAINED %s %s %s %s %s\n' "$v" "$why" "$age" "$kb" "$d";
done;
done
printf 'RCH_GC_RETAINED_SOURCES %s\n' "$status"
"#
    )
}

/// Parse the retained-source census output (`RCH_GC_RETAINED_SOURCES <status>`
/// and `RCH_GC_RETAINED <verdict> <reason> <age_minutes> <kb> <path>`).
#[must_use]
pub fn parse_retained_source_reports(stdout: &str) -> (Option<String>, Vec<RetainedSourceReport>) {
    let mut status = None;
    let mut entries = Vec::new();
    for line in stdout.lines() {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("RCH_GC_RETAINED_SOURCES ") {
            status = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("RCH_GC_RETAINED ") {
            let mut parts = rest.splitn(5, ' ');
            let (Some(verdict), Some(reason), Some(age), Some(kb), Some(path)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            let (Ok(age_minutes), Ok(kb)) = (age.parse(), kb.parse()) else {
                continue;
            };
            entries.push(RetainedSourceReport {
                verdict: verdict.to_string(),
                reason: reason.to_string(),
                age_minutes,
                kb,
                path: path.to_string(),
            });
        }
    }
    (status, entries)
}

/// What `rch-wkr scratch-gc` found in one mirror's `.rch-tmp` folder.
///
/// An entry is idle when it passes every rule of `prune-scratch`: nothing
/// inside it changed for 24 hours, it holds no marker and no `.git`, and no
/// process uses it. All other entries stay.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScratchFolder {
    pub path: String,
    /// `ok`, `protected` (a `.sbh-protect` on the folder or above it) or
    /// `refused` (a check failed; entries not counted yet were left alone).
    /// A periodic sweep adds `recent` (another pass was here within the hour)
    /// and `later` (its time ran out; the counts cover what it still reached).
    pub status: String,
    pub entries: u64,
    pub idle: u64,
    pub idle_kb: u64,
    pub removed: u64,
    pub removed_kb: u64,
    /// What is mounted in old entries, which stay because of it: one mount
    /// point for each, written as in the kernel's list (`\040` for a blank).
    /// The folder itself, when it is a mount and nothing in it was looked at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounted: Vec<String>,
}

/// Last line of a complete `scratch-gc` report. Without it the list was cut
/// off and must not be read as "nothing else there".
pub const SCRATCH_REPORT_END: &str = "RCH_SCRATCH_REPORT_END";

/// Ask the worker for the idle temp folders of every mirror under `bases`, and
/// with `apply` to remove them: the operator's `rch gc --scratch`.
///
/// # Errors
/// Returns a message when a base is not a safe scan root.
pub fn scratch_report_command(bases: &[String], apply: bool) -> Result<String, String> {
    scratch_gc_command(bases, if apply { "--apply " } else { "" })
}

/// Remove idle temp folders in a periodic sweep, under the same rules and for
/// at most about `limit`. The owner approved this on 2026-12-23 (bd-8p44a).
/// The worker skips a folder that any pass checked within the last hour, so
/// several dispatchers do not repeat each other's work. It starts with the
/// folder checked longest ago, so that none waits forever.
///
/// # Errors
/// Returns a message when a base is not a safe scan root.
pub fn scratch_sweep_command(
    bases: &[String],
    limit: std::time::Duration,
) -> Result<String, String> {
    scratch_gc_command(bases, &format!("--sweep-secs {} ", limit.as_secs()))
}

/// Whether a failed [`scratch_sweep_command`] only means that the worker's
/// `rch-wkr` is too old: it has no `scratch-gc`, or none with a time limit.
#[must_use]
pub fn scratch_sweep_unsupported(exit_code: i32, stderr: &str) -> bool {
    exit_code == 2 && (stderr.contains("'scratch-gc'") || stderr.contains("'--sweep-secs'"))
}

fn scratch_gc_command(bases: &[String], mode: &str) -> Result<String, String> {
    let operands = validate_discovery_roots(bases)?
        .into_iter()
        .map(|base| shell_escape::unix::escape(base.into()))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!(
        "{}\nrch_wkr_locate || {{ echo RCH_SCRATCH_REPORT_UNAVAILABLE >&2; exit 127; }}\n\"$RCH_WKR\" scratch-gc {mode}-- {operands}",
        crate::wkr_locate::WKR_LOCATE_SHELL,
    ))
}

/// Read a `scratch-gc` report.
///
/// # Errors
/// Returns a message when the report is cut off or a line is not a report.
pub fn parse_scratch_report(stdout: &str) -> Result<Vec<ScratchFolder>, String> {
    let mut lines = stdout.lines().collect::<Vec<_>>();
    if lines.pop() != Some(SCRATCH_REPORT_END) {
        return Err("the worker's list of temp folders is cut off".to_string());
    }
    lines
        .into_iter()
        .map(|line| {
            serde_json::from_str(line)
                .map_err(|error| format!("invalid temp folder report {line:?}: {error}"))
        })
        .collect()
}

/// The roots one enumeration/sweep run actually looked at, as reported by the
/// script itself (`RCH_GC_ROOT <kind> <path>`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanRootReport {
    /// The `$base` handed to the script, verbatim.
    pub requested: Option<String>,
    /// The canonicalized base actually walked, absent when the guard bailed.
    pub resolved: Option<String>,
    /// The canonicalized worker temp base walked, empty/absent when it was
    /// skipped by the shallow-root guard.
    pub temp_base: Option<String>,
    /// `<path> <reason>` for a root the guard refused to walk.
    pub skipped: Option<String>,
}

/// Parse the `RCH_GC_ROOT` / `RCH_GC_ROOT_SKIPPED` lines. Lets `rch gc` report
/// which roots were really scanned instead of the ones it hoped to scan — a
/// root that silently bails is exactly how this bug hid.
#[must_use]
pub fn parse_scan_roots(stdout: &str) -> ScanRootReport {
    if let Some(report) = parse_scan_root_reports(stdout).pop() {
        return report;
    }
    let mut report = ScanRootReport::default();
    for line in stdout.lines() {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("RCH_GC_ROOT_SKIPPED ") {
            if !rest.is_empty() {
                report.skipped = Some(rest.to_string());
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("RCH_GC_ROOT ") else {
            continue;
        };
        let Some((kind, value)) = rest.split_once(' ') else {
            continue;
        };
        let slot = match kind {
            "base" => &mut report.requested,
            "resolved" => &mut report.resolved,
            "tmp" => &mut report.temp_base,
            _ => continue,
        };
        *slot = (!value.is_empty()).then(|| value.to_string());
    }
    report
}

/// Parse every requested root from a combined enumeration/sweep. Each base
/// marker starts one record; a skip belongs only to that request. The worker
/// temp root is shared by the whole command and is copied into each report.
#[must_use]
pub fn parse_scan_root_reports(stdout: &str) -> Vec<ScanRootReport> {
    let mut reports = Vec::new();
    let mut current = None;
    let mut temp_base = None;
    for line in stdout.lines().map(str::trim_start) {
        if let Some(value) = line.strip_prefix("RCH_GC_ROOT base ") {
            if let Some(report) = current.take() {
                reports.push(report);
            }
            current = Some(ScanRootReport {
                requested: (!value.is_empty()).then(|| value.to_string()),
                ..ScanRootReport::default()
            });
        } else if let Some(value) = line.strip_prefix("RCH_GC_ROOT resolved ") {
            if let Some(report) = &mut current {
                report.resolved = (!value.is_empty()).then(|| value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("RCH_GC_ROOT_SKIPPED ") {
            if let Some(report) = &mut current {
                report.skipped = (!value.is_empty()).then(|| value.to_string());
            }
        } else if line == "RCH_GC_ROOT tmp" {
            temp_base = None;
        } else if let Some(value) = line.strip_prefix("RCH_GC_ROOT tmp ") {
            temp_base = (!value.is_empty()).then(|| value.to_string());
        }
    }
    if let Some(report) = current {
        reports.push(report);
    }
    for report in &mut reports {
        report.temp_base.clone_from(&temp_base);
    }
    reports
}

/// Diagnostic only. Neither a PID nor a process name can establish that a
/// target is unused. Keep this on stderr, separate from the pathname census.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct GcCensusBlocker {
    pub pid: u32,
    /// Best effort at refusal time. The process may already have exited.
    pub comm: Option<String>,
    pub error: String,
}

impl GcCensusBlocker {
    pub const PREFIX: &'static str = "RCH_GC_CENSUS_BLOCKER ";

    /// Ignore unrelated SSH diagnostics and incomplete records from old readers.
    pub fn from_stderr(stderr: &str) -> impl Iterator<Item = Self> + '_ {
        stderr.lines().filter_map(|line| {
            let record: Self = serde_json::from_str(line.strip_prefix(Self::PREFIX)?).ok()?;
            (record.pid > 0
                && record.comm.as_ref().is_none_or(|name| name.len() <= 256)
                && !record.error.is_empty()
                && record.error.len() <= 64
                && record.error.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then_some(record)
        })
    }
}

/// Whether both liveness-gate snapshots were available on this run, from the
/// `RCH_GC_GATES handles=<0|1> handles_source=<...> procs=<0|1>` line.
///
/// A missing line reads as "unavailable" — the fail-closed direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GateAvailability {
    /// Whether the open-descriptor snapshot was taken.
    pub handles: bool,
    /// Whether the process-command-line snapshot was taken.
    pub processes: bool,
}

impl GateAvailability {
    /// Whether both gates could be evaluated.
    #[must_use]
    pub fn both(self) -> bool {
        self.handles && self.processes
    }
}

/// A sweep emits exactly one gate report. A path containing the marker,
/// a repeated report, or ambiguous fields cannot certify a complete check.
#[must_use]
pub fn parse_gate_availability(stdout: &str) -> GateAvailability {
    let mut reports = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("RCH_GC_GATES "));
    let Some(line) = reports.next() else {
        return GateAvailability::default();
    };
    if reports.next().is_some() {
        return GateAvailability::default();
    }
    let available = |prefix: &str| {
        let mut values = line
            .split_whitespace()
            .filter_map(|token| token.strip_prefix(prefix));
        values.next() == Some("1") && values.next().is_none()
    };
    GateAvailability {
        handles: available("handles="),
        processes: available("procs="),
    }
}

/// Parse the `RCH_TARGET_ENTRY` lines an [`enumerate_targets_command`] run
/// prints. Unparseable lines are skipped (fail-open observability).
///
/// Two shapes are accepted: the current
/// `<newest> <kb> <handles> <procs> <path>` and the pre-gate
/// `<newest> <kb> <path>`, which parses with both gates
/// [`GateEvidence::Unknown`]. A report without liveness observations cannot
/// make a directory eligible.
#[must_use]
pub fn parse_target_entries(stdout: &str) -> Vec<RemoteTargetEntry> {
    stdout
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("RCH_TARGET_ENTRY ")?;
            let mut parts = rest.splitn(5, ' ');
            let newest_mtime_unix = parts.next()?.parse::<u64>().ok()?;
            if newest_mtime_unix == 0 {
                return None;
            }
            let kb = parts.next()?.parse::<u64>().ok()?;
            let third = parts.next()?;
            let (open_handles, live_process, path) = match GateEvidence::from_token(third) {
                Some(handles) => {
                    let live = GateEvidence::from_token(parts.next()?)?;
                    (handles, live, parts.next()?.to_string())
                }
                // Legacy 3-field line: everything after `<kb> ` is the path.
                None => (
                    GateEvidence::Unknown,
                    GateEvidence::Unknown,
                    rest.splitn(3, ' ').nth(2)?.to_string(),
                ),
            };
            if path.is_empty() {
                return None;
            }
            Some(RemoteTargetEntry {
                newest_mtime_unix,
                kb,
                path,
                open_handles,
                live_process,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── gc eligibility model (issue: `rch gc` reported 0 MB fleet-wide) ─────

    fn entry(path: &str, age_secs: u64, gates: (GateEvidence, GateEvidence)) -> RemoteTargetEntry {
        RemoteTargetEntry {
            newest_mtime_unix: NOW - age_secs,
            kb: 4_096,
            path: path.to_string(),
            open_handles: gates.0,
            live_process: gates.1,
        }
    }

    const NOW: u64 = 1_800_000_000;
    const FREE: (GateEvidence, GateEvidence) = (GateEvidence::Free, GateEvidence::Free);
    const DAY: u64 = 24 * 3600;

    fn policy() -> GcPolicy {
        GcPolicy {
            idle_secs: 12 * 3600,
            pooled_idle_secs: Some(7 * DAY),
            cache_idle_secs: Some(14 * DAY),
        }
    }

    const POOL: &str = "/data/projects/repo/.rch-target-hz2-pool-deadbeef";
    const CACHE: &str = "/data/tmp/rch-cargo-cache-hz2";

    #[test]
    fn a_cut_off_scratch_report_is_an_error_not_a_shorter_list() {
        let line = r#"{"path":"/data/projects/repo/.rch-tmp","status":"ok","entries":3,"idle":2,"idle_kb":8,"removed":0,"removed_kb":0}"#;
        let complete = format!("{line}\n{SCRATCH_REPORT_END}\n");
        let folders = parse_scratch_report(&complete).expect("complete report");
        assert_eq!(folders.len(), 1);
        assert_eq!((folders[0].idle, folders[0].idle_kb), (2, 8));
        assert_eq!(
            parse_scratch_report(&format!("{SCRATCH_REPORT_END}\n")),
            Ok(Vec::new()),
            "a worker without temp folders"
        );

        for cut_off in ["", line, &complete[..complete.len() - 5]] {
            assert!(parse_scratch_report(cut_off).is_err(), "{cut_off:?}");
        }
        assert!(parse_scratch_report(&format!("login banner\n{complete}")).is_err());
    }

    #[test]
    fn scratch_report_command_removes_only_when_asked_and_refuses_unsafe_roots() {
        let base = ["/data/projects".to_string()];
        let preview = scratch_report_command(&base, false).unwrap();
        assert!(
            preview.contains("scratch-gc -- /data/projects"),
            "{preview}"
        );
        assert!(!preview.contains("--apply"), "{preview}");
        let apply = scratch_report_command(&base, true).unwrap();
        assert!(
            apply.contains("scratch-gc --apply -- /data/projects"),
            "{apply}"
        );
        assert!(scratch_report_command(&["/".to_string()], true).is_err());
    }

    #[test]
    fn windows_inventory_keeps_every_class_without_native_exclusion_evidence() {
        for name in [
            ".rch-target-worker-job-1",
            ".rch-target-worker-pid-2",
            ".rch-target-worker-pool-key",
            DEFAULT_TARGET_NAME,
            "rch-cargo-cache-worker",
            "rch_target_legacy",
            "unrecognized",
        ] {
            // Even apparently free evidence from the MSYS process view cannot
            // authorize deleting a directory used by a native Windows process.
            let candidate = entry(&format!("C:/rch/project/{name}"), 100 * DAY, FREE);
            assert!(matches!(
                evaluate_windows_gc_candidate(&candidate),
                GcVerdict::Keep(GcKeepReason::GateUnavailable(_))
            ));
        }
        for root in ["C:/", "C:/../outside", "C:/rch;exit 0", "C:/rch\nforged"] {
            assert!(enumerate_windows_targets_command(root).is_err(), "{root:?}");
        }
    }

    // These stubs check only the generated launcher and its exact argument,
    // capability and exit-status contract. Native filesystem traversal is
    // covered by the worker's cache inventory tests.
    #[cfg(unix)]
    fn windows_inventory_launcher(
        directory: &std::path::Path,
        script: &str,
    ) -> std::process::Command {
        use std::os::unix::fs::PermissionsExt;

        let worker = directory.join("rch-wkr.exe");
        std::fs::write(
            &worker,
            r#"#!/bin/sh
[ "$1" = cache-inventory ] || exit 90
if [ "$2" = probe ]; then
    [ "$#" -eq 2 ] || exit 91
    printf '%s' "$TEST_PROBE"
    exit "$TEST_PROBE_STATUS"
fi
[ "$2" = scan ] || exit 92
[ "$MSYS2_ARG_CONV_EXCL" = '*' ] || exit 93
printf '%s\000' "$@"
exit "$TEST_SCAN_STATUS"
"#,
        )
        .unwrap();
        let cygpath = directory.join("cygpath");
        std::fs::write(
            &cygpath,
            r#"#!/bin/sh
[ "$#" -eq 3 ] && [ "$1" = -am ] && [ "$2" = -- ] || exit 94
[ "$3" = "$TMPDIR" ] || exit 95
printf '%s\n' "$TEST_NATIVE_TEMP"
exit "$TEST_CYGPATH_STATUS"
"#,
        )
        .unwrap();
        for executable in [&worker, &cygpath] {
            std::fs::set_permissions(executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", script])
            .current_dir(directory)
            .env("RCH_WKR_BIN", worker)
            .env("TMPDIR", directory)
            .env("PATH", directory)
            .env("LC_ALL", "C")
            .env("TEST_PROBE", "rch-wkr cache-inventory v1\n")
            .env("TEST_PROBE_STATUS", "0")
            .env("TEST_SCAN_STATUS", "0")
            .env("TEST_NATIVE_TEMP", "D:/worker temp")
            .env("TEST_CYGPATH_STATUS", "0");
        command
    }

    #[cfg(unix)]
    #[test]
    fn windows_inventory_launcher_dispatches_exact_native_paths_without_msys_walks() {
        let fixture = tempfile::tempdir().unwrap();
        let script = enumerate_windows_targets_command("C:/build cache").unwrap();
        // PATH contains only the two explicit stubs, so no find/stat/awk/du
        // implementation (or arbitrary host worker) can satisfy this test.
        let output = windows_inventory_launcher(fixture.path(), &script)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            output.stdout,
            b"cache-inventory\0scan\0C:/build cache\0D:/worker temp\0"
        );
        assert!(output.stderr.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn windows_inventory_launcher_requests_shared_temp_only_for_first_root() {
        let bases = vec!["C:/missing".into(), "D:/rch".into(), "E:/cache".into()];
        for (index, (base, command)) in enumerate_windows_target_scans(&bases)
            .into_iter()
            .enumerate()
        {
            let fixture = tempfile::tempdir().unwrap();
            let mut process = windows_inventory_launcher(fixture.path(), &command.unwrap());
            if index > 0 {
                // Later roots must not consult or need the converter at all.
                process.env("TEST_CYGPATH_STATUS", "97");
            }
            let output = process.output().unwrap();
            assert!(output.status.success(), "{base}: {output:?}");
            let expected = if index == 0 {
                format!("cache-inventory\0scan\0{base}\0D:/worker temp\0")
            } else {
                format!("cache-inventory\0scan\0{base}\0")
            };
            assert_eq!(output.stdout, expected.as_bytes());
        }
    }

    #[cfg(unix)]
    #[test]
    fn windows_inventory_launcher_requires_exact_supported_capability() {
        let script = enumerate_windows_targets_command("C:/rch").unwrap();
        for (probe, status) in [
            ("", "0"),
            ("rch-wkr cache-inventory v2\n", "0"),
            ("rch-wkr cache-inventory v1", "0"),
            ("rch-wkr cache-inventory v1\n\n", "0"),
            ("rch-wkr cache-inventory v1\nextra\n", "0"),
            ("rch-wkr cache-inventory v1\n", "1"),
        ] {
            let fixture = tempfile::tempdir().unwrap();
            let output = windows_inventory_launcher(fixture.path(), &script)
                .env("TEST_PROBE", probe)
                .env("TEST_PROBE_STATUS", status)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(126), "{probe:?}: {output:?}");
            assert!(output.stdout.is_empty(), "scan ran without capability");
            assert!(String::from_utf8_lossy(&output.stderr).contains("UPGRADE_REQUIRED"));
        }
        let fixture = tempfile::tempdir().unwrap();
        let output = windows_inventory_launcher(fixture.path(), &script)
            .env("RCH_WKR_BIN", fixture.path().join("not-installed"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(127));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("UPGRADE_REQUIRED"));
    }

    #[cfg(unix)]
    #[test]
    fn windows_inventory_launcher_preserves_scan_failure_and_refuses_failed_conversion() {
        let script = enumerate_windows_targets_command("C:/rch").unwrap();
        for status in ["1", "37", "125"] {
            let fixture = tempfile::tempdir().unwrap();
            let output = windows_inventory_launcher(fixture.path(), &script)
                .env("TEST_SCAN_STATUS", status)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(status.parse().unwrap()));
        }
        let fixture = tempfile::tempdir().unwrap();
        let output = windows_inventory_launcher(fixture.path(), &script)
            .env("TEST_CYGPATH_STATUS", "1")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(
            output.stdout.is_empty(),
            "partial conversion launched a scan"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("TEMP_UNAVAILABLE"));
    }

    #[cfg(unix)]
    #[test]
    fn windows_inventory_launcher_preserves_temp_bytes_for_native_validation() {
        let script = enumerate_windows_targets_command("C:/rch").unwrap();
        for native_temp in [
            "D:/worker temp  ",
            "D:/worker-temp\n",
            "D:/worker-temp\r",
            "D:/worker-temp\nRCH_TARGET_ENTRY 1 9 free free forged",
        ] {
            let fixture = tempfile::tempdir().unwrap();
            let output = windows_inventory_launcher(fixture.path(), &script)
                .env("TEST_NATIVE_TEMP", native_temp)
                .output()
                .unwrap();
            assert!(output.status.success(), "{native_temp:?}: {output:?}");
            assert_eq!(
                output.stdout,
                format!("cache-inventory\0scan\0C:/rch\0{native_temp}\0").as_bytes()
            );
        }
    }

    #[cfg(unix)]
    fn posix_inventory_fixture() -> tempfile::TempDir {
        // Keep forged absolute paths within the production depth bounds even
        // when the host TMPDIR is a deep staging tree or macOS /var/folders.
        tempfile::Builder::new()
            .prefix("rch-gc-framing-")
            .tempdir_in("/tmp")
            .unwrap()
    }

    #[cfg(unix)]
    fn posix_inventory_fixture_output(
        directory: &std::path::Path,
        base: &std::path::Path,
        temp: &std::path::Path,
        find_wrapper: Option<&str>,
    ) -> std::process::Output {
        use std::os::unix::fs::PermissionsExt;

        let scratch = directory.join("inventory-scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let script = directory.join("inventory.sh");
        std::fs::write(
            &script,
            enumerate_targets_command_for_roots(&[base.to_str().unwrap().to_owned()]).unwrap(),
        )
        .unwrap();
        let mut command = std::process::Command::new("sh");
        command
            .arg(&script)
            .current_dir(directory)
            .env("TMPDIR", temp)
            .env("RCH_GC_SCRATCH", scratch)
            .env("RCH_WKR_BIN", "/absent/rch-wkr")
            .env("LC_ALL", "C");
        if let Some(wrapper) = find_wrapper {
            let tools = directory.join("tools");
            std::fs::create_dir_all(&tools).unwrap();
            let find = tools.join("find");
            std::fs::write(&find, wrapper).unwrap();
            std::fs::set_permissions(&find, std::fs::Permissions::from_mode(0o755)).unwrap();
            command.env("PATH", format!("{}:/usr/bin:/bin", tools.display()));
        }
        command.output().expect("run POSIX inventory script")
    }

    #[cfg(unix)]
    #[test]
    fn posix_inventory_preserves_ordinary_candidates_and_root_aliases() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let fixture = posix_inventory_fixture();
        let root = fixture.path();
        let base = root.join("projects");
        let temp = root.join("worker-temp");
        let candidates = [
            base.join("repo/.rch-target-worker-job-1"),
            temp.join("rch_target_legacy"),
            temp.join("rch/project/hash/.rch-target-worker-pool-key"),
        ];
        for candidate in &candidates {
            fs::create_dir_all(candidate).unwrap();
            fs::write(candidate.join("artifact"), b"preserved").unwrap();
        }
        let base_alias = root.join("projects-alias");
        let temp_alias = root.join("temp-alias");
        symlink(&base, &base_alias).unwrap();
        symlink(&temp, &temp_alias).unwrap();
        for (base, temp) in [(&base, &temp), (&base_alias, &temp_alias)] {
            let output = posix_inventory_fixture_output(root, base, temp, None);
            assert!(output.status.success(), "{output:?}");
            let entries = parse_target_entries(&String::from_utf8_lossy(&output.stdout));
            assert_eq!(entries.len(), candidates.len(), "{entries:?}");
            for candidate in &candidates {
                let physical = fs::canonicalize(candidate).unwrap();
                assert!(
                    entries
                        .iter()
                        .any(|entry| entry.path == physical.to_str().unwrap())
                );
                assert_eq!(fs::read(candidate.join("artifact")).unwrap(), b"preserved");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn posix_inventory_preserves_literal_roots_candidates_and_aliases() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let fixture = posix_inventory_fixture();
        let root = fixture.path();
        let base = root.join(r#"Build Disk's "quote" $HOME $(touch injected) back\n *?[root] "#);
        let temp = root.join("worker temp ");
        let candidate = base.join("repo/.rch-target-worker-pool-key ");
        let cache = temp.join("rch-cargo-cache-worker ");
        let outside = root.join("outside/.rch-target-worker-pool-outside");
        for path in [&candidate, &cache, &outside] {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("artifact"), b"preserved").unwrap();
        }
        let alias = root.join("literal 'alias' ");
        symlink(&base, &alias).unwrap();
        for base in [&base, &alias] {
            let output = posix_inventory_fixture_output(root, base, &temp, None);
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            let entries = parse_target_entries(&stdout);
            assert_eq!(entries.len(), 2, "{stdout}");
            for path in [&candidate, &cache] {
                let physical = fs::canonicalize(path).unwrap();
                let entry = entries
                    .iter()
                    .find(|entry| entry.path == physical.to_str().unwrap())
                    .unwrap();
                assert_eq!(entry.open_handles, GateEvidence::Unknown);
                assert!(
                    collect_target_rejection(&GcCollectTarget {
                        path: entry.path.clone(),
                        idle_minutes: 60,
                        trigger: "cap",
                    })
                    .is_none()
                );
            }
            let report = parse_scan_roots(&stdout);
            assert_eq!(report.requested.as_deref(), base.to_str());
            assert_eq!(
                report.resolved.as_deref(),
                fs::canonicalize(base).unwrap().to_str()
            );
            assert_eq!(
                report.temp_base.as_deref(),
                fs::canonicalize(&temp).unwrap().to_str()
            );
        }
        assert!(
            !root.join("injected").exists(),
            "command substitutions must remain literal"
        );
        for path in [&candidate, &cache, &outside] {
            assert_eq!(fs::read(path.join("artifact")).unwrap(), b"preserved");
        }
    }

    /// Exercise the actual discovery, per-root selection, sort records and
    /// record readers without running any collection or ownership mutation.
    #[cfg(unix)]
    #[test]
    fn literal_roots_keep_cap_and_pressure_selection_exact_and_separate() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let fixture = posix_inventory_fixture();
        let root = fixture.path();
        let temp = root.join("empty temp ");
        let scratch = root.join("scratch");
        fs::create_dir_all(&temp).unwrap();
        fs::create_dir_all(&scratch).unwrap();
        let bases = [
            root.join(r#"first ' " $HOME $(touch injected) \t *?[a] "#),
            root.join("second "),
        ];
        let candidates: Vec<_> = bases
            .iter()
            .map(|base| base.join(".rch-target-worker-pool-key "))
            .collect();
        let outside = root.join("outside/.rch-target-worker-pool-outside");
        for path in candidates.iter().chain([&outside]) {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("artifact"), b"preserved").unwrap();
        }
        let alias = root.join("first alias");
        symlink(&bases[0], &alias).unwrap();
        // A byte prefix of "second " is not a parent directory.
        let empty = root.join("second");
        fs::create_dir_all(&empty).unwrap();
        let another_empty = root.join("third");
        fs::create_dir_all(&another_empty).unwrap();
        let scan_bases: Vec<&str> = bases
            .iter()
            .chain([&alias, &empty, &another_empty])
            .map(|path| path.to_str().unwrap())
            .collect();
        let preamble = candidate_discovery_preamble(
            DiscoveryRoots::Inline(&scan_bases),
            "",
            &[".rch-target-*-pool-*"],
        );
        let generated = worker_sweep_script(
            DiscoveryRoots::Inline(&scan_bases),
            60,
            None,
            Some(1),
            Some(1000),
            None,
            "/unused/registry",
        );
        let (setup, visits) = generated
            .split_once("if __gc_scopes=")
            .unwrap()
            .1
            .split_once("while IFS= read -r __rt; do ")
            .unwrap();
        let (root_loop, cap_pass) = visits.split_once("if [ 1 -gt 0 ]").unwrap();
        let (cap_start, cap_eviction) = cap_pass
            .split_once("if [ \"$total_kb\" -gt 1 ]; then")
            .unwrap();
        let cap_reader = cap_eviction
            .split_once("while IFS= read -r __row; do ")
            .unwrap()
            .1
            .split_once("[ \"$total_kb\" -le 1 ]")
            .unwrap()
            .0;
        let pressure = pressure_eviction_pass(60, PressureLine::Placement(1000));
        let pressure_inventory = pressure
            .split_once("__gc_select \"$__tmpf4\"")
            .unwrap()
            .1
            .split_once("while IFS= read -r __row; do ")
            .unwrap()
            .0;
        let pressure_reader = pressure
            .split_once("while IFS= read -r __row; do ")
            .unwrap()
            .1
            .split_once("__under_pressure || break;")
            .unwrap()
            .0;
        let script = format!(
            "{preamble}if __gc_scopes={setup}\
             while IFS= read -r __rt; do {root_loop}\
               printf 'VISIT %s\\n' \"$__rt\"; \
               if [ 1 -gt 0 ]{cap_start}\
                 sort -n \"$__lst\" > \"$__tmpf3\" || exit 1; \
                 while IFS= read -r __row; do {cap_reader}\
                   printf 'SELECTION cap %s\\t%s\\n' \"$__rt\" \"$d\"; \
                 done < \"$__tmpf3\"; fi; \
               __lst4=$(rch_gc_mktemp) || exit 1; __tmpf4=$(rch_gc_mktemp) || exit 1; \
               __gc_select \"$__tmpf4\"{pressure_inventory}\
               while IFS= read -r __row; do {pressure_reader}\
                 printf 'SELECTION pressure %s\\t%s\\n' \"$__rt\" \"$d\"; \
               done < \"$__tmpf4\"; \
             done < \"$__gc_scopes\"; fi; fi;"
        );
        assert!(!script.contains("rm -rf"));
        assert!(!script.contains("__gc_source_begin"));
        let run = |program: &str| {
            std::process::Command::new("sh")
                .args(["-c", program])
                .current_dir(root)
                .env("TMPDIR", &temp)
                .env("RCH_GC_SCRATCH", &scratch)
                .env("RCH_WKR_BIN", "/absent/rch-wkr")
                .output()
                .unwrap()
        };
        let output = run(&script);
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(parse_scan_root_reports(&stdout).len(), scan_bases.len());
        assert_eq!(stdout.matches("VISIT ").count(), bases.len(), "{stdout}");
        let actual: Vec<_> = stdout
            .lines()
            .filter(|line| line.starts_with("SELECTION "))
            .collect();
        let mut expected = Vec::new();
        for (base, candidate) in bases.iter().zip(&candidates) {
            let base = fs::canonicalize(base).unwrap();
            let candidate = fs::canonicalize(candidate).unwrap();
            for pass in ["cap", "pressure"] {
                expected.push(format!(
                    "SELECTION {pass} {}\t{}",
                    base.display(),
                    candidate.display()
                ));
            }
        }
        assert_eq!(actual, expected, "{stdout}");
        // Every root shares the worker temp inventory. Both passes must see
        // that candidate for each root with targets of its own, and once for
        // all the roots without any, which would only repeat the same pass.
        let shared = temp.join(".rch-target-worker-pool-shared");
        fs::create_dir_all(&shared).unwrap();
        let shared = fs::canonicalize(shared).unwrap();
        let output = run(&script);
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            stdout.matches("VISIT ").count(),
            bases.len() + 1,
            "{stdout}"
        );
        for base in bases.iter().chain([&empty]) {
            let base = fs::canonicalize(base).unwrap();
            for pass in ["cap", "pressure"] {
                let row = format!("SELECTION {pass} {}\t{}", base.display(), shared.display());
                assert_eq!(
                    stdout.lines().filter(|line| *line == row).count(),
                    1,
                    "{stdout}"
                );
            }
        }
        // An unavailable discovery file is not evidence of an empty scope.
        // The failure helper in this isolated selection check exits before
        // any ownership operation or collection can run.
        for missing in ["__all", "__gc_roots"] {
            let broken = format!(
                "__gc_discovery_failed() {{ exit 74; }}; __tmpscan=; \
                 __all=/dev/null; __gc_roots=/dev/null; __gc_scopes=/dev/null; \
                 {missing}=missing; {SELECT_SCOPES} exit 3"
            );
            assert_eq!(run(&broken).status.code(), Some(74), "{missing}");
        }
        assert!(!root.join("injected").exists());
        for path in candidates.iter().chain([&outside]) {
            assert_eq!(fs::read(path.join("artifact")).unwrap(), b"preserved");
        }
    }

    #[cfg(unix)]
    #[test]
    fn posix_inventory_lists_the_rest_but_never_a_path_with_a_line_break() {
        use std::fs;

        for separator in ['\n', '\r'] {
            for placement in ["configured", "temp", "legacy-temp"] {
                let fixture = posix_inventory_fixture();
                let root = fixture.path();
                let base = root.join("projects");
                let temp = root.join("worker-temp");
                let ordinary = base.join(".rch-target-worker-job-valid");
                let outside = root.join("outside/.rch-target-worker-job-outside");
                fs::create_dir_all(&temp).unwrap();
                for candidate in [&ordinary, &outside] {
                    fs::create_dir_all(candidate).unwrap();
                    fs::write(candidate.join("artifact"), b"preserved").unwrap();
                }
                let malformed = if placement == "legacy-temp" {
                    temp.join(format!("rch_target_legacy{separator}forged"))
                } else {
                    let scan_root = if placement == "configured" {
                        &base
                    } else {
                        &temp
                    };
                    // With raw find -print, the LF separates an existing
                    // absolute candidate outside both authorized scan roots.
                    scan_root
                        .join(format!("ancestor{separator}"))
                        .join(outside.strip_prefix("/").unwrap())
                };
                fs::create_dir_all(&malformed).unwrap();
                fs::write(malformed.join("artifact"), b"preserved").unwrap();

                let output = posix_inventory_fixture_output(root, &base, &temp, None);
                assert!(
                    output.status.success(),
                    "{placement} {separator:?}: {output:?}"
                );
                // Neither the odd path nor the outside one it spells out.
                let stdout = String::from_utf8_lossy(&output.stdout);
                let listed: Vec<_> = parse_target_entries(&stdout)
                    .into_iter()
                    .map(|entry| entry.path)
                    .collect();
                assert_eq!(
                    listed,
                    [ordinary.canonicalize().unwrap().to_str().unwrap()],
                    "{placement} {separator:?}: {stdout}"
                );
                assert!(!stdout.contains("forged"), "{stdout}");
                assert!(!stdout.contains("job-outside"), "{stdout}");
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("RCH_GC_DISCOVERY_SKIPPED_PATH"),
                    "{placement} {separator:?}: {output:?}"
                );
                for candidate in [&ordinary, &outside, &malformed] {
                    assert_eq!(fs::read(candidate.join("artifact")).unwrap(), b"preserved");
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn posix_inventory_discards_partial_discovery_from_every_walk() {
        use std::fs;

        for depth in [8, 1, TMPBASE_MAXDEPTH] {
            let fixture = posix_inventory_fixture();
            let root = fixture.path();
            let base = root.join("projects");
            let temp = root.join("worker-temp");
            let candidates = [
                base.join(".rch-target-worker-job-valid"),
                temp.join("rch_target_legacy"),
                temp.join("rch/project/.rch-target-worker-pool-key"),
            ];
            for candidate in &candidates {
                fs::create_dir_all(candidate).unwrap();
                fs::write(candidate.join("artifact"), b"preserved").unwrap();
            }
            let wrapper = format!(
                "#!/bin/sh\n/usr/bin/find \"$@\" || exit $?\n\
                 if [ \"${{2:-}}\" = -maxdepth ] && [ \"${{3:-}}\" = {depth} ]; then exit 9; fi\n"
            );
            let output = posix_inventory_fixture_output(root, &base, &temp, Some(&wrapper));
            assert!(!output.status.success(), "depth {depth}: {output:?}");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(parse_target_entries(&stdout).is_empty(), "{stdout}");
            assert!(!stdout.contains("RCH_WORKER_REAP_METRICS"));
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("RCH_GC_DISCOVERY_INCOMPLETE")
            );
            for candidate in &candidates {
                assert_eq!(fs::read(candidate.join("artifact")).unwrap(), b"preserved");
            }
        }
    }

    /// An entry that vanishes between readdir and stat must not abort the
    /// sweep (bd-putwo). The wrapper reproduces what find does then: every
    /// walk run without `-ignore_readdir_race` reports the entry and exits 1.
    /// A find that rejects the option lists everything too: the entry its walk
    /// complains about is gone.
    #[cfg(unix)]
    #[test]
    fn posix_inventory_ignores_entries_that_vanish_mid_walk() {
        use std::fs;

        const SUPPORTED: &str = "";
        const UNSUPPORTED: &str = "for arg do if [ \"$arg\" = -ignore_readdir_race ]; then \
             echo \"find: unknown predicate -ignore_readdir_race\" >&2; exit 1; fi; done\n";
        const RACE: &str = "race=0\n\
             for arg do if [ \"$arg\" = -ignore_readdir_race ]; then race=1; fi; done\n\
             if [ \"${2:-}\" = -maxdepth ] && [ \"${3:-}\" != 0 ] && [ \"$race\" = 0 ]; then\n\
             /usr/bin/find \"$@\" || exit $?\n\
             echo \"find: '$1/recovery.done.started': No such file or directory\" >&2; exit 1\n\
             fi\n";
        for (support, race) in [(SUPPORTED, RACE), (UNSUPPORTED, ""), (UNSUPPORTED, RACE)] {
            let fixture = posix_inventory_fixture();
            let root = fixture.path();
            let base = root.join("projects");
            let temp = root.join("worker-temp");
            let candidates = [
                base.join("repo/.rch-target-worker-job-1"),
                temp.join("rch_target_legacy"),
                temp.join("rch/project/hash/.rch-target-worker-pool-key"),
            ];
            for candidate in &candidates {
                fs::create_dir_all(candidate).unwrap();
                fs::write(candidate.join("artifact"), b"preserved").unwrap();
            }
            let wrapper = format!("#!/bin/sh\n{support}{race}exec /usr/bin/find \"$@\"\n");
            let output = posix_inventory_fixture_output(root, &base, &temp, Some(&wrapper));
            let stdout = String::from_utf8_lossy(&output.stdout);
            let entries = parse_target_entries(&stdout);
            assert!(output.status.success(), "{wrapper}: {output:?}");
            assert_eq!(entries.len(), candidates.len(), "{wrapper}: {stdout}");
            for candidate in &candidates {
                let physical = fs::canonicalize(candidate).unwrap();
                assert!(
                    entries
                        .iter()
                        .any(|entry| entry.path == physical.to_str().unwrap()),
                    "{wrapper}: {stdout}"
                );
                assert_eq!(fs::read(candidate.join("artifact")).unwrap(), b"preserved");
            }
        }
    }

    /// `-ignore_readdir_race` does not cover a directory removed just before
    /// find opens it (bd-lvebw). A walk whose only complaints name such
    /// directories below its root is used at once, however many there are: a
    /// busy worker loses one during every walk. When a name reported missing
    /// is there again, or cannot be read back, the walk is repeated, at most
    /// twice. Everything else aborts.
    #[cfg(unix)]
    #[test]
    fn posix_inventory_uses_a_walk_that_lost_only_vanished_directories() {
        use std::fs;

        const VANISHED: &str = "No such file or directory";
        const GONE: &str = "find: '$1/.tmpGone': No such file or directory";
        let two_gone = format!("{GONE}\\nfind: $1/deep er/.tmpToo: {VANISHED}");
        let back = format!("find: '$1/repo': {VANISHED}");
        let gone_and_back = format!("{GONE}\\n{back}");
        let quoted = format!("find: '$1/it\\\\\\\\'s gone': {VANISHED}");
        let outside = format!("find: '$1-other/.tmpGone': {VANISHED}");
        let itself = format!("find: '$1': {VANISHED}");
        let mixed = format!("{GONE}\\nfind: '$1/bad': Input/output error");
        // A FUSE mount without its process, which complains in every walk.
        const DEAD: &str = "find: '$1/mnt': Transport endpoint is not connected";
        let gone_and_dead = format!("{GONE}\\n{DEAD}");
        for (failures, errors, complete, walks) in [
            (9, GONE, true, 1),
            (9, two_gone.as_str(), true, 1),
            (9, gone_and_dead.as_str(), true, 1),
            (1, back.as_str(), true, 2),
            (2, gone_and_back.as_str(), true, 3),
            (9, gone_and_back.as_str(), false, 3),
            (9, quoted.as_str(), false, 3),
            (9, outside.as_str(), false, 3),
            (9, itself.as_str(), false, 3),
            (9, mixed.as_str(), false, 1),
            (1, "find: '$1/bad': Input/output error", false, 1),
        ] {
            let fixture = posix_inventory_fixture();
            let root = fixture.path();
            let base = root.join("projects");
            let temp = root.join("worker-temp");
            let candidate = base.join("repo/.rch-target-worker-job-1");
            fs::create_dir_all(&candidate).unwrap();
            fs::create_dir_all(&temp).unwrap();
            // Its note beside the error must not decide what happens next.
            fs::create_dir_all(base.join("odd\n/.rch-target-worker-job-2")).unwrap();
            let log = root.join("walks");
            // The walk of the configured root lists its candidate and then
            // fails, as find does for a directory it can no longer open.
            let wrapper = format!(
                "#!/bin/sh\n\
                 if [ \"${{2:-}}\" = -maxdepth ] && [ \"${{3:-}}\" = 8 ]; then\n\
                 echo walk >> '{log}'\n\
                 /usr/bin/find \"$@\" || exit $?\n\
                 [ \"$(grep -c walk '{log}')\" -gt {failures} ] || {{\n\
                 printf '%b\\n' \"{errors}\" >&2; exit 1; }}\n\
                 exit 0\n\
                 fi\n\
                 exec /usr/bin/find \"$@\"\n",
                log = log.display(),
            );
            let output = posix_inventory_fixture_output(root, &base, &temp, Some(&wrapper));
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.success(),
                complete,
                "{failures} {errors}: {output:?}"
            );
            assert_eq!(
                fs::read_to_string(&log).unwrap().lines().count(),
                walks,
                "{failures} {errors}: {stderr}"
            );
            // Repeating a walk must not list its candidate twice.
            assert_eq!(
                parse_target_entries(&stdout).len(),
                usize::from(complete),
                "{stdout}"
            );
            assert_eq!(
                stderr.contains("RCH_GC_DISCOVERY_INCOMPLETE"),
                !complete,
                "{stderr}"
            );
            // An aborted sweep says why; a walk that was used names a dead
            // mount and the folder whose name no record can hold, no more.
            let dead = errors.ends_with(DEAD);
            assert_eq!(stderr.contains("find: "), !complete || dead, "{stderr}");
            assert!(!complete || !stderr.contains(VANISHED), "{stderr}");
            assert!(stderr.contains("RCH_GC_DISCOVERY_SKIPPED_PATH"), "{stderr}");
        }
    }

    /// macOS refuses to open some of its own folders in the user temp base,
    /// every time. A find without `-readable` reported each as an error.
    #[cfg(target_os = "macos")]
    #[test]
    fn posix_inventory_skips_protected_apple_folders_only_in_the_temp_base() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = posix_inventory_fixture();
        let root = fixture.path();
        let base = root.join("projects");
        let temp = root.join("worker-temp");
        let candidates = [
            base.join("TemporaryItems/.rch-target-worker-job-1"),
            temp.join("rch/TemporaryItems/hash/.rch-target-worker-pool-key"),
        ];
        for candidate in &candidates {
            fs::create_dir_all(candidate).unwrap();
            fs::write(candidate.join("artifact"), b"preserved").unwrap();
        }
        let protected = [
            temp.join("TemporaryItems"),
            temp.join("com.apple.appleaccountd/TemporaryItems"),
        ];
        for folder in &protected {
            fs::create_dir_all(folder).unwrap();
            fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let wrapper = "#!/bin/sh\nfor arg do if [ \"$arg\" = -readable ]; then \
             echo 'find: -readable: unknown primary or operator' >&2; exit 1; fi; done\n\
             exec /usr/bin/find \"$@\"\n";
        let output = posix_inventory_fixture_output(root, &base, &temp, Some(wrapper));
        for folder in &protected {
            fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(output.status.success(), "{output:?}");
        let entries = parse_target_entries(&String::from_utf8_lossy(&output.stdout));
        assert_eq!(entries.len(), candidates.len(), "{output:?}");
    }

    #[cfg(unix)]
    #[test]
    fn posix_inventory_refuses_unframed_roots_without_trimming_them() {
        use std::fs;
        use std::os::unix::fs::symlink;

        for separator in ['\n', '\r'] {
            for placement in ["configured-alias", "temp-alias", "temp-literal"] {
                let fixture = posix_inventory_fixture();
                let root = fixture.path();
                let mut base = root.join("projects");
                let mut temp = root.join("worker-temp");
                let physical = root.join("physical");
                let malformed = root.join(format!("physical{separator}"));
                let outside = physical.join(".rch-target-worker-job-wrong-root");
                fs::create_dir_all(&base).unwrap();
                fs::create_dir_all(&temp).unwrap();
                fs::create_dir_all(&malformed).unwrap();
                fs::create_dir_all(&outside).unwrap();
                fs::write(outside.join("artifact"), b"preserved").unwrap();
                match placement {
                    "configured-alias" => {
                        base = root.join("projects-alias");
                        symlink(&malformed, &base).unwrap();
                    }
                    "temp-alias" => {
                        temp = root.join("temp-alias");
                        symlink(&malformed, &temp).unwrap();
                    }
                    _ => temp = malformed.clone(),
                }
                let output = posix_inventory_fixture_output(root, &base, &temp, None);
                assert!(
                    !output.status.success(),
                    "{placement} {separator:?}: {output:?}"
                );
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(parse_target_entries(&stdout).is_empty(), "{stdout}");
                assert!(!stdout.contains(malformed.to_str().unwrap()));
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("RCH_GC_DISCOVERY_INCOMPLETE")
                );
                assert_eq!(fs::read(outside.join("artifact")).unwrap(), b"preserved");
            }
        }
    }

    /// A non-root GC login meets directories it can neither list nor enter:
    /// another user's `lost+found` or quarantine, or a test fixture left at
    /// mode 000. On hz2-4, ovh-a, ts1 and trj one of them made every walk exit
    /// 1, so every `rch gc` and periodic sweep there aborted with
    /// RCH_GC_DISCOVERY_INCOMPLETE and reclaimed nothing. This login can never
    /// enumerate or remove anything below such a directory, so the walk must
    /// skip it and list the rest. An unlistable scan root still fails closed.
    /// GNU find's `-readable`/`-executable` express "this login can enter it";
    /// BSD find keeps the strict walk, so this is a Linux test.
    #[cfg(target_os = "linux")]
    #[test]
    fn posix_inventory_skips_subtrees_the_login_cannot_enter_but_not_its_roots() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        struct Restore(Vec<std::path::PathBuf>);
        impl Drop for Restore {
            // A mode-000 tree left behind is exactly what broke these workers.
            fn drop(&mut self) {
                for path in &self.0 {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
                }
            }
        }

        let fixture = posix_inventory_fixture();
        let root = fixture.path();
        let base = root.join("projects");
        let temp = root.join("worker-temp");
        let candidates = [
            base.join("repo/.rch-target-worker-job-1"),
            temp.join("rch_target_legacy"),
            temp.join("rch/project/hash/.rch-target-worker-pool-key"),
        ];
        // Neither listable nor searchable, listable only, searchable only: one
        // in each walk (configured root, then the temp base's two walks).
        let denied = [
            (base.join("repo/.rch-tmp/.tmpA/unreadable"), 0o000),
            (base.join("other/unsearchable"), 0o400),
            (temp.join("lost+found"), 0o300),
        ];
        for candidate in &candidates {
            fs::create_dir_all(candidate).unwrap();
            fs::write(candidate.join("artifact"), b"preserved").unwrap();
        }
        for (directory, _) in &denied {
            fs::create_dir_all(directory.join(".rch-target-worker-job-hidden")).unwrap();
        }
        let _restore = Restore(
            denied
                .iter()
                .map(|(directory, _)| directory.clone())
                .chain([base.clone(), temp.clone()])
                .collect(),
        );
        for (directory, mode) in &denied {
            fs::set_permissions(directory, fs::Permissions::from_mode(*mode)).unwrap();
        }
        if fs::read_dir(&denied[0].0).is_ok() {
            eprintln!(
                "skipping: this login reads mode-000 directories; run as an unprivileged user"
            );
            return;
        }

        let output = posix_inventory_fixture_output(root, &base, &temp, None);
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let entries = parse_target_entries(&stdout);
        assert_eq!(entries.len(), candidates.len(), "{entries:?}");
        for candidate in &candidates {
            let physical = fs::canonicalize(candidate).unwrap();
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.path == physical.to_str().unwrap()),
                "{stdout}"
            );
            assert_eq!(fs::read(candidate.join("artifact")).unwrap(), b"preserved");
        }

        // A scan root this login cannot list is never reported as empty.
        for unlistable in [&base, &temp] {
            fs::set_permissions(unlistable, fs::Permissions::from_mode(0o300)).unwrap();
            let output = posix_inventory_fixture_output(root, &base, &temp, None);
            fs::set_permissions(unlistable, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(!output.status.success(), "{output:?}");
            assert!(parse_target_entries(&String::from_utf8_lossy(&output.stdout)).is_empty());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("RCH_GC_DISCOVERY_INCOMPLETE")
            );
        }
    }

    /// The glob gc enumerates with must stay welded to the prefix the creator
    /// uses; a rename on one side is exactly how these dirs went unscanned.
    #[test]
    fn cargo_cache_glob_tracks_the_creating_prefix() {
        assert_eq!(
            CARGO_CACHE_GLOB,
            format!("{}*", crate::gc_roots::RCH_CARGO_CACHE_PREFIX)
        );
        // ...and the durable-cache expression really produces a matching name.
        let expr = crate::gc_roots::remote_cargo_cache_expr("hz2");
        assert!(expr.ends_with("/rch-cargo-cache-hz2"), "{expr}");
        assert_eq!(
            GcClass::from_path(&expr.replace("${RCH_CH_BASE}", "/data/tmp")),
            GcClass::CargoCache
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_job_results_hold_exact_siblings_ancestors_and_descendants() {
        let base = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let enclosing = base.join(".rch-target-w-job-outer");
        let name = "project name.rch-job-results-0123456789abcdef0123456789abcdef";
        let retained = enclosing.join(name);
        let nested = retained.join("old/reports/.rch-target-w-job-1");
        let control = base.join(format!("{name}0/old/.rch-target-w-job-2"));
        for dir in [&nested, &control] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(nested.join("output"), b"saved").unwrap();
        for target in [
            ".rch-target",
            ".rch-target-w-job-1",
            "rch-cargo-cache-w",
            "rch_target_1",
        ] {
            let path = format!("{}/old/{target}", retained.display());
            assert_eq!(GcClass::from_path(&path), GcClass::Unrecognized);
            assert!(
                collect_target_rejection(&GcCollectTarget {
                    path,
                    idle_minutes: 60,
                    trigger: "age",
                })
                .is_some()
            );
        }
        assert_eq!(
            GcClass::from_path(control.to_str().unwrap()),
            GcClass::PerJob
        );
        let script = format!("{RETAINED_SOURCE_GC_GUARD}\nrch_retained_source_gc_hold \"$1\"");
        for ignore in ["0", "1"] {
            for (path, status) in [(&enclosing, 0), (&retained, 0), (&nested, 0), (&control, 1)] {
                let result = std::process::Command::new("sh")
                    .args(["-c", &script, "sh"])
                    .arg(path)
                    .env("rch_ignore_synced_markers", ignore)
                    .output()
                    .unwrap();
                assert_eq!(result.status.code(), Some(status), "{path:?} {result:?}");
            }
        }
        assert_eq!(std::fs::read(nested.join("output")).unwrap(), b"saved");
    }

    #[cfg(unix)]
    #[test]
    fn shared_state_is_retained_with_or_without_the_daemon_environment() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let target = ".rch-target-w-job-123";
        let shared = base.join(".cache/rch/private").join(target);
        let mac = base.join("Library/Caches/rch/project").join(target);
        let store = base.join("rabs-state/cas").join(target);
        let custom = base.join("custom store");
        let configured = base.join("previous store");
        let alias = base.join("configured alias");
        let xdg = base.join("user cache");
        let control = base.join(".cache/rch-other/project").join(target);
        let ordinary = base.join("rabs-state-backup").join(target);
        let state_sibling = custom.join("recovery").join(target);
        let old_cache = configured.join("cas").join(target);
        let xdg_data = xdg.join("rch/receipts");
        for dir in [
            &shared,
            &mac,
            &store,
            &control,
            &ordinary,
            &state_sibling,
            &old_cache,
            &xdg_data,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::create_dir(custom.join("cas")).unwrap();
        std::fs::write(custom.join("cas/.mount.lock"), b"").unwrap();
        std::os::unix::fs::symlink(&configured, &alias).unwrap();

        for path in [&shared, &mac, &store] {
            assert_eq!(
                GcClass::from_path(path.to_str().unwrap()),
                GcClass::Unrecognized
            );
        }
        assert_eq!(
            GcClass::from_path(control.to_str().unwrap()),
            GcClass::PerJob
        );
        let script = format!("{RETAINED_SOURCE_GC_GUARD}\nrch_retained_source_gc_hold \"$1\"");
        for ignore in ["0", "1"] {
            for (path, status) in [
                (&shared, 0),
                (&mac, 0),
                (&store, 0),
                (&base, 0),
                (&custom, 0),
                (&state_sibling, 0),
                (&old_cache, 0),
                (&xdg_data, 0),
                (&control, 1),
                (&ordinary, 1),
            ] {
                let result = std::process::Command::new("sh")
                    .args(["-uc", &script, "sh"])
                    .arg(path)
                    .env("HOME", &base)
                    .env("RABS_STATE_DIR", &alias)
                    .env("XDG_CACHE_HOME", &xdg)
                    .env("rch_ignore_synced_markers", ignore)
                    .output()
                    .unwrap();
                assert_eq!(result.status.code(), Some(status), "{path:?} {result:?}");
            }
        }
    }

    #[test]
    fn gc_class_is_derived_from_the_basename() {
        assert_eq!(GcClass::from_path(POOL), GcClass::Pooled);
        assert_eq!(GcClass::from_path(CACHE), GcClass::CargoCache);
        assert_eq!(
            GcClass::from_path("/data/projects/r/.rch-target-hz2-job-1-2-0"),
            GcClass::PerJob
        );
        assert_eq!(
            GcClass::from_path("/data/projects/r/.rch-target-hz2-pid-42-1-0"),
            GcClass::PerJob
        );
        assert_eq!(
            GcClass::from_path("/data/tmp/rch_target_old"),
            GcClass::LegacyTarget
        );
        // The hook's shared default target is a warm pool by another name.
        assert_eq!(
            GcClass::from_path("/data/projects/repo/.rch-target"),
            GcClass::Pooled
        );
        assert_eq!(
            GcClass::from_path("/data/projects/repo/.rch-target/"),
            GcClass::Pooled
        );
        // Never anything else: a bare target dir, a source tree, a git dir.
        for other in [
            "/data/projects/repo/target",
            "/data/projects/repo",
            "/data/projects/repo/.git",
            "/data/projects/repo/.rch-target-hz2",
            "/data/projects/repo/.rch-targets",
            "/data/projects/repo/rch-target",
            "/data/tmp/rch-cargo-home-hz2-run-7",
        ] {
            assert_eq!(
                GcClass::from_path(other),
                GcClass::Unrecognized,
                "{other} must never be collectible"
            );
        }
    }

    /// The behaviour the fix exists for: an old, quiet pooled dir IS eligible.
    #[test]
    fn pool_and_cache_dirs_are_eligible_when_every_gate_passes() {
        for (path, age) in [(POOL, 8 * DAY), (CACHE, 15 * DAY)] {
            assert_eq!(
                evaluate_gc_candidate(&entry(path, age, FREE), NOW, &policy()),
                GcVerdict::Collect,
                "{path} should be collectible"
            );
        }
    }

    /// Each gate ALONE must be able to veto a collection.
    #[test]
    fn every_gate_independently_blocks_collection() {
        let p = policy();

        // 1. age
        assert_eq!(
            evaluate_gc_candidate(&entry(POOL, 6 * DAY, FREE), NOW, &p),
            GcVerdict::Keep(GcKeepReason::TooYoung {
                age_secs: 6 * DAY,
                required_secs: 7 * DAY
            })
        );
        assert_eq!(
            evaluate_gc_candidate(&entry(CACHE, 13 * DAY, FREE), NOW, &p),
            GcVerdict::Keep(GcKeepReason::TooYoung {
                age_secs: 13 * DAY,
                required_secs: 14 * DAY
            })
        );

        // 2. open file descriptors
        assert_eq!(
            evaluate_gc_candidate(
                &entry(POOL, 99 * DAY, (GateEvidence::Held, GateEvidence::Free)),
                NOW,
                &p
            ),
            GcVerdict::Keep(GcKeepReason::OpenHandles)
        );

        // 3. a live build process rooted at the dir
        assert_eq!(
            evaluate_gc_candidate(
                &entry(POOL, 99 * DAY, (GateEvidence::Free, GateEvidence::Held)),
                NOW,
                &p
            ),
            GcVerdict::Keep(GcKeepReason::LiveProcess)
        );

        // 4. class disabled by configuration
        let disabled = GcPolicy {
            pooled_idle_secs: None,
            cache_idle_secs: None,
            ..p
        };
        for path in [POOL, CACHE] {
            assert_eq!(
                evaluate_gc_candidate(&entry(path, 99 * DAY, FREE), NOW, &disabled),
                GcVerdict::Keep(GcKeepReason::ClassDisabled)
            );
        }

        // 5. an unrecognized dir is never collected, at any age.
        assert_eq!(
            evaluate_gc_candidate(
                &entry("/data/projects/repo/target", 99 * DAY, FREE),
                NOW,
                &p
            ),
            GcVerdict::Keep(GcKeepReason::Unrecognized)
        );
    }

    /// The conservative rule: a gate that ERRORED reads as "in use". A dir that
    /// fails to prove itself free is never collected.
    #[test]
    fn an_unavailable_gate_blocks_every_class_even_under_cap_pressure() {
        let p = policy();
        for gates in [
            (GateEvidence::Unknown, GateEvidence::Free),
            (GateEvidence::Free, GateEvidence::Unknown),
            (GateEvidence::Unknown, GateEvidence::Unknown),
        ] {
            for path in [
                POOL,
                CACHE,
                "/data/projects/repo/.rch-target-hz2-job-1-2-0",
                "/data/projects/repo/.rch-target-hz2-pid-42",
                "/data/tmp/rch_target_old",
            ] {
                let candidate = entry(path, 99 * DAY, gates);
                let verdict = evaluate_gc_candidate(&candidate, NOW, &p);
                assert!(
                    matches!(verdict, GcVerdict::Keep(GcKeepReason::GateUnavailable(_))),
                    "{path} with gates {gates:?} must be ineligible, got {verdict:?}"
                );
                assert!(select_cap_evictions(&[candidate], &[verdict], NOW, &p, 1).is_empty());
                assert_eq!(
                    evaluate_gc_candidate(&entry(path, 99 * DAY, FREE), NOW, &p),
                    GcVerdict::Collect
                );
            }
        }
    }

    #[test]
    fn age_alone_cannot_clear_a_per_job_target() {
        let p = policy();
        let job = "/data/projects/repo/.rch-target-hz2-job-1-2-0";
        assert_eq!(
            evaluate_gc_candidate(
                &entry(job, 2 * DAY, (GateEvidence::Unknown, GateEvidence::Unknown)),
                NOW,
                &p
            ),
            GcVerdict::Keep(GcKeepReason::GateUnavailable("open-descriptor"))
        );
        assert_eq!(
            evaluate_gc_candidate(
                &entry(job, 2 * DAY, (GateEvidence::Held, GateEvidence::Unknown)),
                NOW,
                &p
            ),
            GcVerdict::Keep(GcKeepReason::OpenHandles)
        );
    }

    /// A worker mtime AHEAD of the client's clock must read as "just touched",
    /// never as a huge age that would collect a live dir.
    #[test]
    fn a_future_mtime_reads_as_zero_age() {
        let mut e = entry(POOL, 0, FREE);
        e.newest_mtime_unix = NOW + 10_000;
        assert_eq!(e.age_secs(NOW), 0);
        assert!(matches!(
            evaluate_gc_candidate(&e, NOW, &policy()),
            GcVerdict::Keep(GcKeepReason::TooYoung { .. })
        ));
    }

    #[test]
    fn idle_window_helpers_floor_and_disable() {
        assert_eq!(pooled_idle_minutes_from_hours(0), None);
        assert_eq!(
            pooled_idle_minutes_from_hours(1),
            Some(MIN_POOLED_IDLE_MINUTES)
        );
        assert_eq!(pooled_idle_minutes_from_hours(168), Some(168 * 60));
        assert_eq!(cargo_cache_idle_minutes_from_days(0), None);
        assert_eq!(
            cargo_cache_idle_minutes_from_days(1),
            Some(MIN_CARGO_CACHE_IDLE_MINUTES)
        );
        assert_eq!(cargo_cache_idle_minutes_from_days(14), Some(14 * 24 * 60));
    }

    /// An old worker script (or a truncated line) yields UNKNOWN gates, which
    /// is the ineligible direction — never eligible-by-omission.
    #[test]
    fn legacy_entry_lines_parse_with_unknown_gates_and_are_ineligible() {
        let legacy = format!("RCH_TARGET_ENTRY {} 4096 {POOL}\n", NOW - 99 * DAY);
        let entries = parse_target_entries(&legacy);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, POOL);
        assert_eq!(entries[0].open_handles, GateEvidence::Unknown);
        assert_eq!(entries[0].live_process, GateEvidence::Unknown);
        assert!(matches!(
            evaluate_gc_candidate(&entries[0], NOW, &policy()),
            GcVerdict::Keep(GcKeepReason::GateUnavailable(_))
        ));

        let current = format!(
            "RCH_TARGET_ENTRY {} 4096 free free {POOL}\n",
            NOW - 99 * DAY
        );
        let entries = parse_target_entries(&current);
        assert_eq!(entries[0].path, POOL);
        assert_eq!(entries[0].open_handles, GateEvidence::Free);
        assert_eq!(
            evaluate_gc_candidate(&entries[0], NOW, &policy()),
            GcVerdict::Collect
        );
    }

    #[test]
    fn gate_availability_defaults_to_unavailable() {
        assert_eq!(
            parse_gate_availability("nothing here"),
            GateAvailability::default()
        );
        assert!(!parse_gate_availability("").both());
        let ok = parse_gate_availability("RCH_GC_GATES handles=1 handles_source=proc procs=1\n");
        assert!(ok.both());
        let partial =
            parse_gate_availability("RCH_GC_GATES handles=1 handles_source=proc procs=0\n");
        assert!(!partial.both());
        assert!(partial.handles);
        for ambiguous in [
            "RCH_GC_GATES handles=0 handles=1 procs=1",
            "RCH_GC_GATES handles=1 procs=1 procs=1",
        ] {
            assert!(!parse_gate_availability(ambiguous).both(), "{ambiguous}");
        }
    }

    #[test]
    fn scan_roots_and_skips_are_reported_back() {
        let out = "RCH_GC_ROOT base /srv\nRCH_GC_ROOT_SKIPPED /srv too-shallow\n";
        let roots = parse_scan_roots(out);
        assert_eq!(roots.requested.as_deref(), Some("/srv"));
        assert_eq!(roots.resolved, None);
        assert_eq!(roots.skipped.as_deref(), Some("/srv too-shallow"));

        let out = "RCH_GC_ROOT base /data/projects\nRCH_GC_ROOT resolved /data/projects\nRCH_GC_ROOT tmp \n";
        let roots = parse_scan_roots(out);
        assert_eq!(roots.resolved.as_deref(), Some("/data/projects"));
        assert_eq!(
            roots.temp_base, None,
            "an unscanned tmp base is absent, not empty-string"
        );
        assert_eq!(roots.skipped, None);
    }

    #[test]
    fn collect_paths_command_refuses_anything_it_did_not_recognize() {
        let good = GcCollectTarget {
            path: POOL.to_string(),
            idle_minutes: 10_080,
            trigger: "pooled-ttl",
        };
        assert!(collect_paths_command(std::slice::from_ref(&good)).is_ok());
        assert!(collect_paths_command(&[]).is_err());

        for bad_path in [
            "/",
            "/tmp",
            "relative/.rch-target-w-pool-a",
            "/tmp/../etc/.rch-target-w-pool-a",
            "/tmp/x/.rch-target-w-pool-a; rm -rf /",
            "/data/projects/repo/target",
            "/data/projects/repo",
        ] {
            let t = GcCollectTarget {
                path: bad_path.to_string(),
                ..good.clone()
            };
            assert!(
                collect_paths_command(&[t]).is_err(),
                "{bad_path} must be refused"
            );
        }

        // A zero window would remove a dir that is being written to right now.
        let zero = GcCollectTarget {
            idle_minutes: 0,
            ..good.clone()
        };
        assert!(collect_paths_command(&[zero]).is_err());
    }

    #[test]
    fn collect_target_rejection_screens_unembeddable_paths_individually() {
        // Invalid framing is refused individually; ordinary literal worker
        // volumes now remain in the collectable batch.
        let good = GcCollectTarget {
            path: POOL.to_string(),
            idle_minutes: 10_080,
            trigger: "pooled-ttl",
        };
        let spaced = GcCollectTarget {
            path: "/data/tmp/rch/repo/.rch-tmp/.tmp8xieom/worker volume/.rch-target-w-pool-a"
                .to_string(),
            ..good.clone()
        };
        assert_eq!(collect_target_rejection(&good), None);
        assert_eq!(collect_target_rejection(&spaced), None);
        let invalid = GcCollectTarget {
            path: "/tmp/line\nbreak/.rch-target-w-pool-a".into(),
            ..good.clone()
        };
        let reason = collect_target_rejection(&invalid).expect("control must be rejected");
        assert!(reason.contains("control-free"), "{reason}");
        // The rejection is exactly what fails the batch...
        assert_eq!(
            collect_paths_command(&[good.clone(), spaced.clone(), invalid.clone()]),
            Err(reason)
        );
        // ...so screening it out leaves a collectable batch.
        let screened: Vec<GcCollectTarget> = [good, spaced, invalid]
            .into_iter()
            .filter(|t| collect_target_rejection(t).is_none())
            .collect();
        assert_eq!(screened.len(), 2);
        assert!(collect_paths_command(&screened).is_ok());
    }

    #[test]
    fn collect_paths_command_rechecks_every_gate_on_the_worker() {
        let cmd = collect_paths_command(&[GcCollectTarget {
            path: POOL.to_string(),
            idle_minutes: 10_080,
            trigger: "pooled-ttl",
        }])
        .expect("valid target");

        // Still a directory, still idle, still unheld — checked in that order,
        // immediately before the rm, so the enumerate→apply window is closed.
        assert!(cmd.contains("if [ ! -d \"$d\" ]; then printf 'RCH_GC_SKIP %s missing"));
        // 13da097f: the idle check is the shared, checked activity helper.
        assert!(cmd.contains("if __gc_source_recent_activity \"$d\" \"$__mins\"; then"));
        assert!(cmd.contains("if ! __gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP %s gate"));
        assert!(cmd.contains("rm -rf -- \"$d\""));
        assert!(cmd.contains("RCH_WORKER_REAP_METRICS"));
        // The gate snapshots exist, and an unavailable one fails closed.
        assert!(cmd.contains("__gc_gates_ok() {"));
        assert!(cmd.contains("[ \"$(__gc_handles \"$1\")\" = free ] || return 1"));
        assert!(cmd.contains("[ \"$(__gc_procs \"$1\")\" = free ] || return 1"));
        assert!(cmd.contains("__held_ok\" -ne 1 ]; then printf unknown"));
        assert!(cmd.contains("__proc_ok\" -ne 1 ]; then printf unknown"));
        // The collector uses the same checked census as the preview. Only
        // the claim-recovery protocol may request the legacy producer.
        let reader = cmd
            .find("if [ -e /usr/local/libexec/rch/gc-proc-references-v1 ]")
            .expect("reader-first handle snapshot");
        let native = cmd.find("proc-references-probe").expect("native probe");
        let targets = cmd
            .find("__gc_linux_references \"$__held\" targets")
            .expect("target census");
        let mac = cmd.find("[ \"$__gc_os\" = Darwin ]").expect("macOS gate");
        let lsof = cmd.find("lsof -w -n -P -F n").expect("macOS listing");
        assert!(reader < native && native < targets && targets < mac && mac < lsof);
    }

    /// Where the census reader is installed the real gate must use it.
    #[cfg(target_os = "linux")]
    #[test]
    fn gate_handle_snapshot_uses_the_installed_census_reader() {
        let base = tempfile::tempdir().unwrap();
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(enumerate_targets_command(base.path().to_str().unwrap()))
            .env("TMPDIR", base.path())
            .env("RCH_WKR_BIN", crate::testing::worker_binary())
            .output()
            .expect("enumerate should execute");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let gates = stdout
            .lines()
            .find(|line| line.starts_with("RCH_GC_GATES "))
            .unwrap_or_else(|| {
                panic!(
                    "no gate line: {stdout} {}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        let source = gates
            .split_whitespace()
            .find_map(|token| token.strip_prefix("handles_source="))
            .expect("handles_source");
        if std::path::Path::new("/usr/local/libexec/rch/gc-proc-references-v1").exists() {
            assert_eq!(source, "reader", "{gates}");
            assert!(gates.contains("handles=1"), "{gates}");
        } else {
            assert!(matches!(source, "proc" | "none"), "{gates}");
            assert_eq!(source == "proc", gates.contains("handles=1"), "{gates}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn literal_collect_operands_round_trip_without_running_collection() {
        let paths = [
            r#"/tmp/it's "quoted" $HOME $(touch injected) \n *?[root]/.rch-target-w-pool-a "#,
            "/tmp/colon:root/.rch-target-w-job-a ",
        ];
        let targets: Vec<_> = paths
            .iter()
            .map(|path| GcCollectTarget {
                path: (*path).to_owned(),
                idle_minutes: 60,
                trigger: "cap",
            })
            .collect();
        let command = collect_paths_command(&targets).unwrap();
        let loop_body = command
            .split_once("for __e in")
            .unwrap()
            .1
            .split_once("if [ ! -d \"$d\" ]")
            .unwrap()
            .0;
        let script = format!("for __e in{loop_body} printf '%s\\n' \"$d\"; done");
        assert!(!script.contains("rm "));
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("{}\n", paths.join("\n"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn liveness_matchers_treat_backslashes_and_metacharacters_literally() {
        let fixture = posix_inventory_fixture();
        let handles = fixture.path().join("handles");
        let processes = fixture.path().join("processes");
        let snapshot = gate_snapshot_fragment();
        // Only the production readers run: the fixture supplies checked
        // snapshot contents, avoiding the host's native capture dependency.
        let matchers = snapshot.split_once("__gc_handles() {").unwrap().1;
        let matchers = matchers.split_once("printf 'RCH_GC_GATES").unwrap().0;
        for path in [
            r#"/tmp/a\n\t\x41 ' " $HOME *?[glob]/.rch-target-w-pool-a "#,
            "/tmp/space root/.rch-target-w-pool-a ",
        ] {
            for source in ["proc", "lsof"] {
                let prefix = if source == "lsof" { "n" } else { "" };
                std::fs::write(&handles, format!("{prefix}{path}/artifact\n")).unwrap();
                std::fs::write(&processes, format!("123456 cargo --target-dir {path}\n")).unwrap();
                let script = format!(
                    "__held=$2; __proc=$3; __held_ok=1; __proc_ok=1; __hsrc=$4; __self_pids=' 999999 '; \
                     __gc_handles() {{{matchers}\
                     printf '%s %s %s %s\\n' \"$(__gc_handles \"$1\")\" \"$(__gc_procs \"$1\")\" \
                       \"$(__gc_handles \"$1-sibling\")\" \"$(__gc_procs \"$1-sibling\")\"; \
                     if __gc_gates_ok \"$1\"; then exit 9; fi; \
                     __held_ok=0; __proc_ok=0; \
                     printf '%s %s\\n' \"$(__gc_handles \"$1\")\" \"$(__gc_procs \"$1\")\";"
                );
                let output = std::process::Command::new("sh")
                    .args(["-c", &script, "literal-match", path])
                    .arg(&handles)
                    .arg(&processes)
                    .arg(source)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                assert_eq!(
                    String::from_utf8(output.stdout).unwrap(),
                    "held held free free\nunknown unknown\n",
                    "{path:?} {source}"
                );
            }
        }
    }

    /// Missing native support must disable both gates without inspecting an
    /// empty/partial file as a free inventory. Worker integration tests exercise
    /// successful captures, producer/writer failures and process settlement.
    #[cfg(unix)]
    #[test]
    fn gc_inventory_requires_native_snapshot_support() {
        let scratch = tempfile::tempdir().unwrap().keep();
        let script = format!(
            "__tmpbase=$TMPDIR; {} printf 'handles=%s processes=%s\\n' \
             \"$(__gc_handles /candidate/pool)\" \"$(__gc_procs /candidate/pool)\"; \
             if __gc_gates_ok /candidate/pool; then exit 9; fi; exit 0",
            gate_snapshot_fragment()
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .env("TMPDIR", &scratch)
            .env("RCH_GC_SCRATCH", &scratch)
            .env("RCH_WKR_BIN", "/absent/rch-wkr")
            .output()
            .expect("run native-inventory refusal");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("handles=unknown processes=unknown")
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_GC_SNAPSHOT_UNAVAILABLE"));
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_inventory_requires_success_and_preserves_mount_spaces() {
        for (row, status, expected) in [
            (
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/test 10000 9000 1000 90% /Volumes/Build  Disk\n",
                0,
                "mount=/Volumes/Build  Disk\n",
            ),
            (
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/test 10000 9000 1000 90% /Volumes/Build  Disk\n",
                1,
                "unknown\n",
            ),
            ("", 0, "unknown\n"),
            ("Filesystem only\n", 0, "unknown\n"),
            (
                "Filesystem\n/dev/test invalid 0 0 0% /tmp\n",
                0,
                "unknown\n",
            ),
        ] {
            let script = format!(
                "df() {{ printf '%s' \"$RCH_TEST_DF_ROW\"; return {status}; }}; \
                 {GC_FILESYSTEM_SNAPSHOT}\
                 if value=$(__gc_df_field /any mount); then printf 'mount=%s\\n' \"$value\"; \
                 else printf 'unknown\\n'; fi;"
            );
            let output = std::process::Command::new("sh")
                .args(["-c", &script])
                .env("RCH_TEST_DF_ROW", row)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
        }
    }

    /// The gates must ride on the SAME temp-base resolution that creates the
    /// dirs, not a second copy of the ladder.
    #[test]
    fn scan_roots_reuse_the_creating_prelude() {
        let prelude = crate::gc_roots::remote_cargo_home_base_prelude();
        for cmd in [
            enumerate_targets_command("/data/projects"),
            worker_sweep_command("/data/projects", 720, Some(10_080), None),
            collect_paths_command(&[GcCollectTarget {
                path: POOL.to_string(),
                idle_minutes: 10_080,
                trigger: "pooled-ttl",
            }])
            .unwrap(),
        ] {
            assert!(
                cmd.contains(&prelude),
                "the temp base must come from remote_cargo_home_base_prelude, not a copy"
            );
        }
        // ...and the old hand-copied ladder is gone for good.
        let cmd = enumerate_targets_command("/data/projects");
        assert!(!cmd.contains("__tmpbase=\"${TMPDIR:-}\""));
    }

    /// The enumeration is read-only and its exit status must mean "the SSH
    /// command ran", nothing else. A `[ -n "$x" ] && rm -f "$x"` tail would
    /// exit 1 on a worker whose `mktemp` failed and turn a healthy read-only
    /// scan into a reported worker failure.
    #[test]
    fn enumeration_cannot_exit_nonzero_because_a_temp_file_was_never_made() {
        let cmd = enumerate_targets_command("/data/projects");
        assert!(
            cmd.trim_end().ends_with("exit 0"),
            "enumerate must end with an explicit status"
        );
        for var in ["__held", "__proc"] {
            assert!(
                !cmd.contains(&format!("[ -n \"${var}\" ] && rm -f")),
                "${var} cleanup must be an `if`, not an `&&` whose failure becomes the exit status"
            );
            assert!(cmd.contains(&format!("if [ -n \"${var}\" ]; then rm -f \"${var}\"; fi")));
        }
    }

    /// The gates are consulted only for a dir the TTL pass would actually
    /// remove: the cheap idle test runs first, so a busy worker does not pay
    /// two `awk` scans per warm pool nor emit a skip line for every one.
    #[test]
    fn pooled_gate_runs_after_the_cheap_idle_test() {
        let cmd = worker_sweep_command("/data/projects", 720, Some(10_080), None);
        let gate = cmd
            .find("__gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP pooled-ttl")
            .expect("pooled gate present");
        let idle = cmd
            .find("find \"$d\" -mmin -10080 -print -quit")
            .expect("pooled idle test present");
        assert!(idle < gate, "the idle test must precede the gate check");
    }

    #[test]
    fn pressure_pass_is_opt_in_and_bounded_like_the_byte_cap() {
        // Without a line there is no pressure pass at all.
        for cmd in [
            worker_sweep_command("/data/projects", 720, Some(10_080), None),
            worker_sweep_command_under_pressure("/data/projects", 720, Some(10_080), None, 0),
        ] {
            assert!(!cmd.contains("RCH_REAP_PRESSURE"));
            assert!(!cmd.contains("__under_pressure"));
        }
        let cmd =
            worker_sweep_command_under_pressure("/data/projects", 720, Some(10_080), None, 70);
        assert!(cmd.contains("__want_kb=$((__fs_kb / 1000 * 70))"));
        // It reaches the shared default target, which REAP_GLOBS never names.
        assert!(cmd.contains(
            "__gc_select \"$__tmpf4\" \".rch-target-*-job-*\" \".rch-target-*-pid-*\" \".rch-target-*-pool-*\" \".rch-target\" \"rch_target_*\";"
        ));
        // The same floors as the byte cap: the short idle window, both
        // liveness gates and the source registry, in that order.
        let pass = &cmd[cmd.find("RCH_REAP_PRESSURE start").unwrap()..];
        let remeasure = pass.find("__under_pressure || break").unwrap();
        let same_fs = pass.find("= \"$__rt_mnt\" ] || continue").unwrap();
        let idle = pass
            .find("printf 'RCH_GC_SKIP %s active %s\\n' pressure")
            .unwrap();
        let gate = pass.find("RCH_GC_SKIP pressure gate").unwrap();
        let admission = pass.find("__gc_source_begin \"$d\"").unwrap();
        let yielded = pass.find("__gc_source_yield;").unwrap();
        let removal = pass.find("rm -rf -- \"$d\"").unwrap();
        assert!(remeasure < same_fs && same_fs < idle && idle < gate);
        // The registry lock is released only once the claim fences "$d".
        assert!(gate < admission && admission < yielded && yielded < removal);
        assert!(pass.contains("RCH_REAP_RM %s pressure %s"));
        // Under pressure the idle floor applies, not the 12 h TTL window.
        assert!(pass.contains("__gc_source_recent_activity \"$d\" 60;"));
        assert!(!pass.contains("__gc_source_recent_activity \"$d\" 720;"));
        assert!(pass.contains("RCH_REAP_ERR_V2 %s %s %s %s"));
        // An unreadable df never reads as pressure.
        assert!(cmd.contains("''|*[!0-9]*) __pa=unknown; return 1;; esac"));
    }

    /// The pressure pass on a real tree. A line of 1000 permille can never be
    /// met, so the pass evicts every eligible dir and the assertions pin
    /// exactly which dirs are eligible and in what order.
    #[cfg(unix)]
    #[test]
    fn pressure_pass_evicts_idle_targets_oldest_first_and_nothing_else() {
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let private_tmp = tmp.path().join("tmp");
        std::fs::create_dir_all(&private_tmp).unwrap();
        let oldest_pool = base.join("a").join(".rch-target-w1-pool-0123abcd");
        let old_default = base.join("b").join(".rch-target");
        let recent_default = base.join("c").join(".rch-target");
        let bare_target = base.join("d").join("target");
        let source = base.join("b").join("src");
        for d in [
            &oldest_pool,
            &old_default,
            &recent_default,
            &bare_target,
            &source,
        ] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("artifact.o"), vec![b'x'; 8 * 1024]).unwrap();
        }
        for (d, stamp) in [
            (&oldest_pool, "201901010000"),
            (&old_default, "202001010000"),
            (&bare_target, "201801010000"),
            (&source, "201801010000"),
        ] {
            let ok = Command::new("find")
                .arg(d)
                .args(["-exec", "touch", "-t", stamp, "{}", "+"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return; // no usable find/touch here; nothing to assert
            }
        }
        let registry = tmp.path().join("claims-v1");
        let run = |permille: u64| {
            let cmd = worker_sweep_command_under_pressure_with_registry(
                base.to_str().unwrap(),
                60,
                None,
                None,
                permille,
                registry.to_str().unwrap(),
            );
            let out = Command::new("sh")
                .arg("-c")
                .arg(&cmd)
                .env("TMPDIR", &private_tmp)
                .output()
                .expect("sweep should execute");
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "sweep failed; stderr: {stderr}");
            assert!(
                !stderr.contains("syntax error") && !stderr.contains("unexpected"),
                "generated sweep emitted shell errors: {stderr}"
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        // A line this host is surely above: nothing moves.
        let stdout = run(1);
        if !(stdout.contains("RCH_GC_GATES handles=1") && stdout.contains(" procs=1")) {
            return; // no usable liveness gates here; the pass would skip everything
        }
        assert!(!stdout.contains("RCH_REAP_RM"), "{stdout}");
        assert!(old_default.exists() && oldest_pool.exists());

        let stdout = run(1000);
        assert!(stdout.contains("RCH_REAP_PRESSURE start"), "{stdout}");
        let events = parse_reap_events(&stdout);
        let removed: Vec<&str> = events.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(events.len(), 2, "{stdout}");
        assert!(events.iter().all(|e| e.trigger == "pressure"));
        assert!(
            removed[0].ends_with("/a/.rch-target-w1-pool-0123abcd"),
            "{stdout}"
        );
        assert!(removed[1].ends_with("/b/.rch-target"), "{stdout}");
        assert!(!oldest_pool.exists() && !old_default.exists());
        assert!(recent_default.exists(), "inside the idle window");
        assert!(bare_target.exists(), "never an rch dir");
        assert!(source.join("artifact.o").exists(), "source beside a target");
        let (count, _) = parse_worker_reap_metrics(&stdout).unwrap();
        assert_eq!(count, 2, "{stdout}");
    }

    /// A worker above the placement line that still refuses builds. Free space
    /// and sizes are fixed here: 30 GiB free, and 10 GiB per cache.
    #[cfg(target_os = "linux")]
    #[test]
    fn room_line_evicts_only_when_idle_caches_can_reach_it() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;

        const GIB_KB: u64 = 1024 * 1024;
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let base = root.join("projects");
        let temporary = root.join("tmp");
        std::fs::create_dir(&temporary).unwrap();
        let cache = |path: &str, stamp: Option<&str>| {
            let path = base.join(path);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("artifact.o"), b"x").unwrap();
            if let Some(stamp) = stamp {
                let aged = Command::new("find")
                    .arg(&path)
                    .args(["-exec", "touch", "-t", stamp, "{}", "+"])
                    .status()
                    .unwrap();
                assert!(aged.success());
            }
            path
        };
        // Older than all others, but marked to be kept.
        let held = cache("held/.rch-target-w-pool-held", Some("201801010000"));
        std::fs::write(base.join("held/.rch-retention-v1"), b"retained\n").unwrap();
        let oldest = cache("a/.rch-target-w-pool-a", Some("201901010000"));
        let middle = cache("b/crates/b/.rch-target", Some("202001010000"));
        let newest = cache("c/.rch-target-w-pool-c", Some("202101010000"));
        let active = cache("d/.rch-target-w-pool-d", None);
        let worker = root.join("rch-wkr");
        std::fs::write(
            &worker,
            "#!/bin/sh\ncase \"$2\" in\n\
             snapshot-probe) echo 'rch-wkr control-capture snapshot v1' ;;\n\
             proc-references-probe) echo 'rch-wkr proc-references v1' ;;\n\
             probe) echo 'rch-wkr cache-inventory v1' ;;\n\
             snapshot) if [ \"$5\" = ps ]; then echo '99999999 cargo build' > \"$4\";\n\
             else echo /nowhere/held > \"$4\"; fi ;;\n\
             *) exit 125 ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sweep = |room_gib: Option<u64>| {
            let command = worker_sweep_script(
                DiscoveryRoots::Inline(&[base.to_str().unwrap()]),
                720,
                None,
                None,
                Some(1),
                room_gib.map(|gib| gib * GIB_KB),
                root.join("claims-v1").to_str().unwrap(),
            );
            let output = Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "du() {{ printf '%s\\t%s\\n' {size} \"$2\"; }}; \
                     df() {{ __free=30; for __c in '{}' '{}' '{}'; do \
                       [ -d \"$__c\" ] || __free=$((__free + 10)); done; \
                       printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n'; \
                       printf 'fs 1048576000 1 %s 1%% /disk\\n' $((__free * {GIB_KB})); }}; \
                     {command}",
                    oldest.display(),
                    middle.display(),
                    newest.display(),
                    size = 10 * GIB_KB,
                ))
                .env("TMPDIR", &temporary)
                .env("RCH_WKR_BIN", &worker)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(
                stdout.contains("RCH_GC_GATES handles=1") && stdout.contains(" procs=1"),
                "{stdout}"
            );
            let room = stdout
                .lines()
                .find_map(|line| line.strip_prefix("RCH_REAP_ROOM "))
                .map(str::to_owned);
            let removed: Vec<_> = parse_reap_events(&stdout)
                .into_iter()
                .map(|event| std::path::PathBuf::from(event.path))
                .collect();
            (room, removed)
        };
        let report = |want: u64, reach: u64| {
            Some(format!(
                "avail_kb={} want_kb={} reach_kb={}",
                30 * GIB_KB,
                want * GIB_KB,
                reach * GIB_KB
            ))
        };

        // No line, and a line the worker already meets.
        assert_eq!(sweep(None), (None, vec![]));
        assert_eq!(sweep(Some(30)), (None, vec![]));
        // Three idle caches reach 60 GiB. The held and the active one would
        // have to go as well, so all of them stay.
        assert_eq!(sweep(Some(61)), (report(61, 60), vec![]));
        // Two are enough, so the newest stays.
        assert_eq!(
            sweep(Some(45)),
            (report(45, 50), vec![oldest.clone(), middle.clone()])
        );
        for kept in [&held, &newest, &active] {
            assert!(kept.join("artifact.o").is_file(), "{kept:?}");
        }
        assert!(!oldest.exists() && !middle.exists());
    }

    #[test]
    fn byte_cap_eviction_is_gated_on_liveness_too() {
        let cmd = worker_sweep_command("/data/projects", 720, Some(10_080), Some(1024));
        assert!(
            cmd.contains("if ! __gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP cap gate"),
            "a disk budget must not evict a dir a build is holding open"
        );
        assert!(cmd.contains("printf 'RCH_GC_SKIP %s active %s\\n' cap"));
    }

    #[test]
    fn pooled_sweep_pass_is_gated_on_liveness() {
        let cmd = worker_sweep_command("/data/projects", 720, Some(10_080), None);
        assert!(
            cmd.contains("if ! __gc_gates_ok \"$d\"; then printf 'RCH_GC_SKIP pooled-ttl gate"),
            "the daemon sweep must apply the same liveness gates to pooled dirs"
        );
        // The daemon sweep must NOT delete durable Cargo caches: that class is
        // collected only by an explicit, dry-run-by-default `rch gc --apply`.
        assert!(!cmd.contains("rch-cargo-cache-*"));
    }

    #[test]
    fn byte_cap_evicts_oldest_first_and_only_past_the_active_floor() {
        let p = policy();
        // Three pools, all within their 7-day pooled TTL so none is collected
        // by the TTL pass; two are past the SHORT (12h) active-build floor.
        let mut entries = vec![
            entry(POOL, 5 * DAY, FREE), // oldest
            entry("/data/projects/r/.rch-target-hz2-pool-b", 2 * DAY, FREE),
            entry("/data/projects/r/.rch-target-hz2-pool-c", 60, FREE), // fresh
        ];
        for e in &mut entries {
            e.kb = 10_000;
        }
        let verdicts: Vec<GcVerdict> = entries
            .iter()
            .map(|e| evaluate_gc_candidate(e, NOW, &p))
            .collect();
        assert!(verdicts.iter().all(|v| !v.is_collect()));

        // No cap configured: nothing extra.
        assert!(select_cap_evictions(&entries, &verdicts, NOW, &p, 0).is_empty());
        // Under budget: nothing extra.
        assert!(select_cap_evictions(&entries, &verdicts, NOW, &p, 30_000).is_empty());
        // 30_000 KB on disk, 15_000 budget: evict the oldest until under.
        let evicted = select_cap_evictions(&entries, &verdicts, NOW, &p, 15_000);
        assert_eq!(evicted, vec![0, 1]);
        // The fresh dir is never evicted, however tight the budget.
        let evicted = select_cap_evictions(&entries, &verdicts, NOW, &p, 1);
        assert_eq!(
            evicted,
            vec![0, 1],
            "the active-build floor outranks the cap"
        );
    }

    #[test]
    fn byte_cap_still_honours_the_liveness_gates() {
        let p = policy();
        let mut held = entry(POOL, 5 * DAY, (GateEvidence::Held, GateEvidence::Free));
        held.kb = 10_000;
        let mut unknown = entry(
            "/data/projects/r/.rch-target-hz2-pool-b",
            5 * DAY,
            (GateEvidence::Unknown, GateEvidence::Unknown),
        );
        unknown.kb = 10_000;
        let entries = vec![held, unknown];
        let verdicts: Vec<GcVerdict> = entries
            .iter()
            .map(|e| evaluate_gc_candidate(e, NOW, &p))
            .collect();
        assert!(
            select_cap_evictions(&entries, &verdicts, NOW, &p, 1).is_empty(),
            "a held dir and an unprovable dir must both survive the cap"
        );
    }

    #[test]
    fn gc_skip_lines_parse_back() {
        let out = "RCH_GC_SKIP pooled-ttl gate /a/b/.rch-target-w-pool-x\n\
                   RCH_GC_SKIP cache-ttl active /a/b/rch-cargo-cache-w\n\
                   RCH_GC_SKIP bogus\n";
        let skips = parse_gc_skips(out);
        assert_eq!(skips.len(), 2);
        assert_eq!(skips[0].trigger, "pooled-ttl");
        assert_eq!(skips[0].reason, "gate");
        assert_eq!(skips[1].path, "/a/b/rch-cargo-cache-w");
    }

    /// End-to-end on a real fixture: an aged pooled dir and an aged Cargo cache
    /// are BOTH enumerated, both report free gates, and a dir this very test
    /// process holds a descriptor into reports `held` and survives `--apply`.
    ///
    /// Linux-only: the descriptor snapshot reads `/proc/<pid>/fd`, and the
    /// macOS `lsof` would scan every open file on the host — fine on a
    /// worker, not something to make a unit test wait for on a dev Mac.
    #[cfg(target_os = "linux")]
    #[test]
    fn open_descriptors_keep_a_stale_pool_alive_end_to_end() {
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let tmpbase = tmp.path().join("scratch");
        let free_pool = base.join("repo").join(".rch-target-w1-pool-free");
        let held_pool = base.join("repo").join(".rch-target-w1-pool-held");
        let cache = tmpbase.join("rch-cargo-cache-w1");
        for d in [&free_pool, &held_pool, &cache] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("artifact.o"), b"xxxx").unwrap();
        }
        for d in [&free_pool, &held_pool, &cache] {
            let ok = Command::new("find")
                .arg(d)
                .args(["-exec", "touch", "-t", "202001010000", "{}", "+"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return; // no usable find/touch here
            }
        }

        // Hold a descriptor open under one pool for the rest of the test.
        let _guard = std::fs::File::open(held_pool.join("artifact.o")).unwrap();

        let enumerate = enumerate_targets_command(base.to_str().unwrap());
        let out = Command::new("sh")
            .arg("-c")
            .arg(&enumerate)
            .env("TMPDIR", &tmpbase)
            .env("RCH_WKR_BIN", crate::testing::worker_binary())
            .output()
            .expect("enumerate should execute");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            parse_gate_availability(&stdout).both(),
            "both gate snapshots must be available on Linux: {stdout}"
        );
        let entries = parse_target_entries(&stdout);
        let find = |needle: &str| {
            entries
                .iter()
                .find(|e| e.path.contains(needle))
                .unwrap_or_else(|| panic!("{needle} not enumerated in {entries:?}"))
        };
        assert_eq!(find("rch-cargo-cache-w1").class(), GcClass::CargoCache);
        assert_eq!(find("pool-held").open_handles, GateEvidence::Held);
        assert_eq!(find("pool-free").open_handles, GateEvidence::Free);

        // `--apply` must remove the free pool and the cache, and refuse the
        // held one even though it is just as old.
        let targets: Vec<GcCollectTarget> = [&free_pool, &held_pool, &cache]
            .iter()
            .map(|d| GcCollectTarget {
                path: std::fs::canonicalize(d)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                idle_minutes: MIN_POOLED_IDLE_MINUTES,
                trigger: "pooled-ttl",
            })
            .collect();
        // A private registry: offloaded, this fixture sits inside a source
        // root the test build itself owns in the worker's real one.
        let cmd = collect_paths_command_with_registry(
            &targets,
            tmp.path().join("claims-v1").to_str().unwrap(),
        )
        .expect("targets are valid");
        let out = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("TMPDIR", &tmpbase)
            .env("RCH_WKR_BIN", crate::testing::worker_binary())
            .output()
            .expect("collect should execute");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "collect must be valid sh: {stderr}");
        assert!(
            !stderr.contains("syntax error") && !stderr.contains("unexpected"),
            "collect emitted shell errors: {stderr}"
        );
        assert!(
            !free_pool.exists(),
            "an idle, unheld pool must be collected"
        );
        assert!(
            !cache.exists(),
            "an idle, unheld cargo cache must be collected"
        );
        assert!(
            held_pool.exists(),
            "a pool with an open descriptor must survive: {stdout}"
        );
        let skipped = parse_gc_skips(&stdout);
        assert!(
            skipped
                .iter()
                .any(|s| s.path.contains("pool-held") && s.reason == "gate"),
            "the held pool must be reported as gate-skipped: {stdout}"
        );
        assert_eq!(parse_worker_reap_metrics(&stdout).map(|m| m.0), Some(2));
    }

    #[test]
    fn safe_reap_path_accepts_deep_abs() {
        assert!(is_safe_reap_path("/tmp/rch/myproject/abc123"));
        assert!(is_safe_reap_path("/tmp/rch"));
    }

    #[test]
    fn safe_reap_path_rejects_dangerous() {
        assert!(!is_safe_reap_path("/"));
        assert!(!is_safe_reap_path("/tmp")); // only one segment
        assert!(!is_safe_reap_path("/tmp/../etc"));
        assert!(!is_safe_reap_path("/tmp/rch; rm -rf x"));
        assert!(!is_safe_reap_path("relative/path"));
        assert!(!is_safe_reap_path("/tmp/$(whoami)"));
    }

    #[test]
    fn safe_reap_base_allows_single_segment_but_not_root() {
        assert!(is_safe_reap_base("/srv"));
        assert!(is_safe_reap_base("/tmp/rch"));
        assert!(!is_safe_reap_base("/"));
        assert!(!is_safe_reap_base("//"));
        assert!(!is_safe_reap_base("/../x"));
    }

    #[test]
    fn safe_reap_token_rules() {
        assert!(is_safe_reap_token(".rch-target-ts2-job-1-2-0"));
        assert!(!is_safe_reap_token(""));
        assert!(!is_safe_reap_token("."));
        assert!(!is_safe_reap_token(".."));
        assert!(!is_safe_reap_token("a/b"));
        assert!(!is_safe_reap_token("a b"));
    }

    #[test]
    fn idle_minutes_floor() {
        assert_eq!(idle_minutes_from_hours(0), 60);
        assert_eq!(idle_minutes_from_hours(12), 720);
    }

    /// Pooled/per-job targets staged under the tmp base
    /// (`/data/tmp/rch/<project>/<hash>/.rch-target-<worker>-pool-<key>`) sit
    /// three levels below it and outside the sync-root walk, so before the
    /// tmp-base pass they were invisible to every discovery pass and grew to
    /// 110-129 GB per worker while gc reported "removed 0 dir(s)".
    #[test]
    fn tmp_base_dot_prefixed_targets_are_discovered() {
        let cmd = worker_sweep_command("/data/projects", 720, Some(10_080), Some(1024));

        // The one discovery walk reaches the tmp base for every name an
        // enabled pass selects, not just depth-1 `rch_target_*`.
        assert!(cmd.contains(&format!(
            "__gc_walk \"$__tmpscan\" {TMPBASE_MAXDEPTH} -name \".rch-target-*-job-*\" -o -name \".rch-target-*-pid-*\" -o -name \".rch-target-*-pool-*\" -o -name \".rch-target\" >> \"$__all\""
        )));
        // The legacy depth-1 pass is retained, not replaced.
        assert!(cmd.contains("__gc_walk \"$__tmpscan\" 1 -name \"rch_target_*\" >> \"$__all\""));
        // Each pass selects its own names from that list.
        for selection in [
            "__gc_select \"$__tmpf\" \".rch-target-*-job-*\" \".rch-target-*-pid-*\" \"rch_target_*\";",
            "__gc_select \"$__tmpf2\" \".rch-target-*-pool-*\" \".rch-target\";",
            "__gc_select \"$__tmpf3\" \".rch-target-*-job-*\" \".rch-target-*-pid-*\" \".rch-target-*-pool-*\" \"rch_target_*\";",
        ] {
            assert!(cmd.contains(selection), "missing {selection}");
        }
        // The walk happens once per root, however many passes are enabled.
        assert_eq!(cmd.matches("__gc_walk \"$__rt\" 8 ").count(), 1);
        // A base that is also under the tmp base can list a dir twice; dedup
        // of the one list keeps the byte-cap pass's total_kb honest.
        assert!(cmd.contains("sort -u \"$__all\" -o \"$__ded\""));
        assert!(
            cmd.contains("mv -f \"$__ded\" \"$__all\""),
            "dedup must move the sorted temp back into place"
        );
        // Dedup must NEVER sort a candidate list onto itself: gc runs on full
        // disks, and a sort that fails after opening its output would empty the
        // list exactly when gc is needed most.
        for var in ["__all", "__tmpf", "__tmpf2", "__tmpf3"] {
            assert!(
                !cmd.contains(&format!("sort -u \"${var}\" -o \"${var}\"")),
                "in-place sort of ${var} can truncate the candidate list"
            );
        }
    }

    /// The tmp-base walk stays behind the same two-segment guard as the sync
    /// root, so a bare `/tmp` fallback is never swept wholesale.
    #[test]
    fn tmp_base_passes_keep_shallow_root_guard() {
        let cmd = worker_sweep_command("/data/projects", 720, Some(10_080), Some(1024));

        // The depth guard is applied to the raw tmp base before resolution AND
        // to the resolved path, so neither a shallow `/tmp` nor a `/tmp` that
        // canonicalizes deeper (macOS `/private/tmp`) becomes sweepable.
        assert!(cmd.contains("case \"$__tmpbase\" in /*/*) if __tmpscan="));
        assert!(cmd.contains("case \"$__tmpscan\" in /*/*) ;; *) __tmpscan=\"\";; esac"));
        // Both roots are canonicalized, which is what makes string dedup sound.
        assert!(cmd.contains("__rt=$(cd \"$base\" 2>/dev/null && pwd -P && printf '.')"));
        assert!(cmd.contains("__tmpscan=$(cd \"$__tmpbase\" 2>/dev/null && pwd -P && printf '.')"));

        // Every tmp-base scan must sit behind the resolved, guarded variable —
        // never scan `$__tmpbase` directly, which is only the mktemp location.
        assert!(
            !cmd.contains("find \"$__tmpbase\"") && !cmd.contains("__gc_walk \"$__tmpbase\""),
            "tmp-base scans must use the resolved $__tmpscan, not $__tmpbase"
        );
        // ...and each such scan is gated on it being non-empty.
        let scans = cmd.matches("__gc_walk \"$__tmpscan\"").count();
        let gates = cmd.matches("if [ -n \"$__tmpscan\" ]; then").count();
        assert_eq!(
            scans, 2,
            "expected the one legacy scan and the one name scan"
        );
        assert_eq!(
            gates, 1,
            "the tmp-base scans must be gated on $__tmpscan being set"
        );
    }

    #[test]
    fn loop_body_keeps_recent_and_excludes_current() {
        let body = reap_loop_body(720, Some(".rch-target-self"), "", "");
        // Excludes the current job dir.
        assert!(body.contains("[ \"$d\" = \".rch-target-self\" ] && continue"));
        // Keeps dirs with recent activity (no -type f).
        assert!(body.contains("find \"$d\" -mmin -720 -print -quit"));
        assert!(!body.contains("-type f"));
        // Removes otherwise.
        assert!(body.contains("rm -rf -- \"$d\""));
    }

    #[test]
    fn loop_body_with_metrics_accounts_size() {
        let body = reap_loop_body(720, None, "removed", "freed_kb");
        assert!(body.contains("du -sk \"$d\""));
        assert!(body.contains("removed=$((removed + 1))"));
        assert!(body.contains("freed_kb=$((freed_kb + sz))"));
    }

    /// Minimal shell-style glob match (`*` = any run of chars) for asserting a
    /// dir name is covered by one of the `REAP_GLOBS`.
    fn glob_matches(glob: &str, name: &str) -> bool {
        // Split on `*` and require each literal segment to appear in order, with
        // the first/last anchored when the glob has no leading/trailing `*`.
        let parts: Vec<&str> = glob.split('*').collect();
        let mut pos = 0usize;
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            match name[pos..].find(part) {
                Some(idx) => {
                    if i == 0 && !glob.starts_with('*') && idx != 0 {
                        return false;
                    }
                    pos += idx + part.len();
                }
                None => return false,
            }
        }
        // Trailing literal must end the name when glob doesn't end in `*`.
        if !glob.ends_with('*') {
            return name.ends_with(parts.last().copied().unwrap_or(""));
        }
        true
    }

    #[test]
    fn pooled_target_dir_name_is_reapable() {
        // The pooled remote target dir (`.rch-target-<worker>-pool-<key>`) minted
        // by the hook for target-dir REUSE must still be matched by a reap glob so
        // the existing idle-based reaper reclaims abandoned pools.
        let name = ".rch-target-ts2-pool-deadbeefcafef00ddeadbeefcafef00d";
        assert!(
            REAP_GLOBS.iter().any(|g| glob_matches(g, name)),
            "pooled target dir {name} must match a reap glob: {REAP_GLOBS:?}"
        );
        assert!(
            is_safe_reap_token(name),
            "pooled name must be reap-token-safe"
        );
        // The legacy per-job/per-pid names stay reapable too.
        assert!(
            REAP_GLOBS
                .iter()
                .any(|g| glob_matches(g, ".rch-target-ts2-job-7-123-0"))
        );
        assert!(
            REAP_GLOBS
                .iter()
                .any(|g| glob_matches(g, ".rch-target-ts2-pid-99-123-0"))
        );
        // A bare `target` (or non-rch dir) is NEVER matched.
        assert!(!REAP_GLOBS.iter().any(|g| glob_matches(g, "target")));
        assert!(!REAP_GLOBS.iter().any(|g| glob_matches(g, ".rch-target")));
    }

    #[test]
    fn worker_sweep_pooled_pass_is_optional_and_floored() {
        // Without a pooled window, pool dirs are never touched.
        let cmd = worker_sweep_command("/data/projects", 720, None, None);
        assert!(!cmd.contains("-name \".rch-target-*-pool-*\""));
        assert!(!cmd.contains("RCH_REAP_RM %s pooled-ttl"));

        // With one, a second pass targets exactly the pool glob and the shared
        // default target under its own (floored) window, feeding the same
        // counters.
        let cmd = worker_sweep_command("/data/projects", 720, Some(168 * 60), None);
        assert!(
            cmd.contains("-name \".rch-target-*-pool-*\" -o -name \".rch-target\" >> \"$__all\"")
        );
        assert!(
            cmd.contains("-mmin -10080"),
            "pooled window must reach the predicate"
        );
        assert!(cmd.contains("done < \"$__tmpf2\""));
        assert!(!cmd.contains("| while"));

        // A dangerously small non-zero window is floored to 24h.
        let cmd = worker_sweep_command("/data/projects", 720, Some(60), None);
        assert!(cmd.contains("-mmin -1440"));
    }

    #[test]
    fn worker_sweep_cap_pass_is_optional_and_shaped() {
        // Without a cap there is no accounting pass at all.
        let cmd = worker_sweep_command("/data/projects", 720, None, None);
        assert!(!cmd.contains("total_kb"));

        let cmd = worker_sweep_command("/data/projects", 720, None, Some(100 * 1024 * 1024));
        // The budget (KiB) reaches the comparison verbatim.
        assert!(cmd.contains("104857600"));
        // Oldest-first eviction order via numeric sort on newest-mtime.
        assert!(cmd.contains("sort -n"));
        // The active-build safety floor uses the SHORT idle window: once for
        // the TTL pass, once inside the eviction loop.
        assert!(
            cmd.matches("__gc_source_recent_activity \"$d\" 720")
                .count()
                >= 2
        );
        // Counter mutations survive: eviction loop reads from a file.
        assert!(cmd.contains("done < \"$__tmpf3\""));
        assert!(!cmd.contains("| while"));
    }

    #[test]
    fn worker_sweep_command_keeps_the_load_bearing_shape() {
        let cmd = worker_sweep_command("/data/projects", 720, None, None);
        // Per-job discovery is depth-bounded, pruned, and job/pid-only (pooled
        // dirs are reused and never swept).
        assert!(cmd.contains(
            "__gc_walk \"$__rt\" 8 -name \".rch-target-*-job-*\" -o -name \".rch-target-*-pid-*\" >> \"$__all\""
        ));
        assert_eq!(cmd.matches("-o \\( \"$@\" \\) -prune").count(), 2);
        assert!(!cmd.contains("sweep-pool"));
        // 6dj11: the legacy tmp-base pass, depth-guarded so /tmp is never swept.
        assert!(cmd.contains(
            "if [ -n \"$__tmpscan\" ]; then if ! __gc_walk \"$__tmpscan\" 1 -name \"rch_target_*\" >> \"$__all\""
        ));
        // Metrics survive the loop: no `find | while` pipe subshell.
        assert!(cmd.contains("done < \"$__tmpf\""));
        assert!(!cmd.contains("| while"));
        assert!(cmd.contains("RCH_WORKER_REAP_METRICS removed=%s freed_kb=%s"));
        // The idle window (already minutes) reaches the predicate verbatim.
        assert!(cmd.contains("__gc_source_recent_activity \"$d\" 720"));
    }

    #[test]
    fn enumerate_command_is_read_only_and_includes_pooled_dirs() {
        let cmd = enumerate_targets_command("/data/projects");
        // Pooled dirs, the shared default target AND the durable per-worker
        // Cargo caches, in one pass: what the dry run lists is what the sweep
        // acts on.
        assert!(cmd.contains(
            "-o -name \".rch-target-*-pool-*\" -o -name \".rch-target\" -o -name \"rch-cargo-cache-*\" >> \"$__all\""
        ));
        assert!(cmd.contains(
            "__gc_select \"$__tmpf\" \".rch-target-*-pool-*\" \".rch-target\" \"rch-cargo-cache-*\";"
        ));
        assert!(cmd.contains("RCH_TARGET_ENTRY"));
        assert!(cmd.contains("done < \"$__tmpf\""));
        // Read-only: never a recursive removal, and every `rm` targets a shell
        // temp-file variable this script created — never a discovered path.
        // (Stated as an invariant rather than an occurrence count so adding
        // temp bookkeeping cannot silently weaken it.)
        assert!(!cmd.contains("rm -rf"));
        let removals: Vec<&str> = cmd
            .match_indices("rm -f ")
            .map(|(i, _)| &cmd[i + "rm -f ".len()..])
            .collect();
        assert!(
            !removals.is_empty(),
            "enumerate should still clean up its temp files"
        );
        for tail in removals {
            // The streamed-root inventory uses the conventional option
            // terminator for its own scratch path. It does not change which
            // operands this read-only command may remove.
            let tail = tail.strip_prefix("-- ").unwrap_or(tail);
            assert!(
                tail.starts_with("\"$__"),
                "enumerate must only rm its own temp files, found: rm -f {}",
                &tail[..tail.len().min(40)]
            );
        }
        assert!(cmd.contains("rm -f \"$__tmpf\""));
    }

    /// The string-shape tests above cannot catch a malformed generated script.
    /// Actually RUN the sweep against a fixture and assert behaviour: a stale
    /// pool under the TMP BASE (the case that was invisible before) is reaped,
    /// a stale job dir under `$base` is reaped, and an ACTIVE dir in either
    /// location survives.
    #[cfg(unix)]
    #[test]
    fn worker_sweep_executes_and_reaps_only_idle_dirs() {
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let tmpbase = tmp.path().join("scratch");
        // Pools live 3 levels below the tmp base, mirroring the real layout:
        // <tmpbase>/rch/<project>/<hash>/.rch-target-<worker>-pool-<key>
        let stale_pool = tmpbase
            .join("rch")
            .join("proj")
            .join("hash")
            .join(".rch-target-w1-pool-deadbeef");
        let active_pool = tmpbase
            .join("rch")
            .join("proj2")
            .join("hash")
            .join(".rch-target-w1-pool-cafe");
        let stale_job = base.join("repo").join(".rch-target-w1-job-1-2-0");
        let active_job = base.join("repo").join(".rch-target-w1-job-9-9-9");
        for d in [&stale_pool, &active_pool, &stale_job, &active_job] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("artifact.o"), b"xxxx").unwrap();
        }

        // Age the stale ones well past the idle window. Whole-tree, because the
        // predicate is `find <dir> -mmin -N` over everything inside.
        for d in [&stale_pool, &stale_job] {
            let ok = Command::new("find")
                .arg(d)
                .args(["-exec", "touch", "-t", "202001010000", "{}", "+"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return; // no usable find/touch here; nothing to assert
            }
        }

        // A private registry: offloaded, this fixture sits inside a source
        // root the test build itself owns in the worker's real one.
        let cmd = worker_sweep_command_with_registry(
            base.to_str().unwrap(),
            60,
            Some(MIN_POOLED_IDLE_MINUTES),
            None,
            tmp.path().join("claims-v1").to_str().unwrap(),
        );
        let out = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("TMPDIR", &tmpbase)
            .env("RCH_WKR_BIN", crate::testing::worker_binary())
            .output()
            .expect("sweep should execute");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "generated sweep must be a valid script; stderr: {stderr}"
        );
        // A malformed script can still exit 0 while emitting syntax errors.
        assert!(
            !stderr.contains("syntax error") && !stderr.contains("unexpected"),
            "generated sweep emitted shell errors: {stderr}"
        );

        // The sweep's own output says why it kept something.
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stale_pool.exists(),
            "stale pool under the TMP BASE must be reaped (the regression this fixes); \
             stdout: {stdout}; stderr: {stderr}"
        );
        assert!(
            !stale_job.exists(),
            "stale job dir under $base must be reaped; stdout: {stdout}; stderr: {stderr}"
        );
        assert!(active_pool.exists(), "recently-touched pool must survive");
        assert!(active_job.exists(), "recently-touched job dir must survive");

        let (removed, _freed) =
            parse_worker_reap_metrics(&stdout).expect("sweep must print its metrics line");
        assert_eq!(removed, 2, "exactly the two idle dirs; stdout: {stdout}");
    }

    #[cfg(target_os = "linux")]
    fn source_gc_fixture_dir(path: &std::path::Path) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::write(path.join("artifact.o"), vec![b'x'; 16 * 1024]).unwrap();
        assert!(
            std::process::Command::new("find")
                .arg(path)
                .args(["-exec", "touch", "-t", "202001010000", "{}", "+"])
                .status()
                .unwrap()
                .success()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scheduled_ttl_keeps_quiet_builds_and_requires_complete_snapshots() {
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let base = root.join("projects");
        let scratch = root.join("scratch");
        let registry = root.join("claims");
        let job = base.join("repo/.rch-target-w-job-1");
        let pid = base.join("repo/.rch-target-w-pid-2");
        let legacy = scratch.join("rch_target_old");
        let idle = base.join("repo/.rch-target-w-job-idle");
        for dir in [&job, &pid, &legacy, &idle] {
            source_gc_fixture_dir(dir);
        }
        let script = root.join("sweep.sh");
        std::fs::write(
            &script,
            worker_sweep_command_with_registry(
                base.to_str().unwrap(),
                60,
                None,
                None,
                registry.to_str().unwrap(),
            ),
        )
        .unwrap();
        let run = |worker: &std::path::Path| {
            let output = Command::new("sh")
                .arg(&script)
                .env("TMPDIR", &scratch)
                .env("RCH_WKR_BIN", worker)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let unavailable = run(&root.join("missing-worker"));
        assert_eq!(parse_worker_reap_metrics(&unavailable), Some((0, 0)));
        assert_eq!(parse_gc_skips(&unavailable).len(), 4, "{unavailable}");
        assert!(!registry.exists(), "a skipped dir must not publish a claim");

        // Hold one file, one directory, and one name in a live process's
        // argv only. A fourth, equally old directory remains collectible.
        let _file = std::fs::File::open(job.join("artifact.o")).unwrap();
        let _dir = std::fs::File::open(&legacy).unwrap();
        let mut owner = Command::new("cat")
            .arg0(&pid)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = run(&crate::testing::worker_binary());
        drop(owner.stdin.take());
        assert!(owner.wait().unwrap().success());
        assert!(parse_gate_availability(&stdout).both(), "{stdout}");
        let skips = parse_gc_skips(&stdout);
        for dir in [&job, &pid, &legacy] {
            assert!(dir.join("artifact.o").is_file(), "{stdout}");
            assert!(
                skips.iter().any(|skip| skip.trigger == "ttl"
                    && skip.reason == "gate"
                    && std::path::Path::new(&skip.path) == dir),
                "{stdout}"
            );
        }
        assert!(!idle.exists(), "{stdout}");
        assert_eq!(parse_worker_reap_metrics(&stdout).unwrap().0, 1);
    }

    #[cfg(target_os = "linux")]
    fn source_gc_fixture_claim(
        registry: &std::path::Path,
        root: &std::path::Path,
        token: &str,
        extension: &str,
    ) -> std::path::PathBuf {
        std::fs::create_dir_all(registry).unwrap();
        let pending = registry.join(format!("input-{token}"));
        std::fs::write(&pending, format!("{}\n", root.display())).unwrap();
        let output = std::process::Command::new("sha256sum")
            .arg(&pending)
            .output()
            .unwrap();
        assert!(output.status.success());
        let digest = std::str::from_utf8(&output.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        let record = registry.join(format!("{token}.{digest}.{extension}"));
        std::fs::rename(pending, &record).unwrap();
        record
    }

    /// A candidate that disappears while the sweep waits for the registry
    /// lock is skipped, not "unknown": with several dispatchers sweeping one
    /// worker, one removing a dir aborted the other's whole sweep.
    #[cfg(unix)]
    #[test]
    fn gc_admission_reports_a_vanished_candidate_as_gone_not_unknown() {
        let flock = std::process::Command::new("sh")
            .args(["-c", "command -v flock >/dev/null"])
            .status()
            .is_ok_and(|status| status.success());
        if !flock {
            return; // no flock here; the registry gate cannot run at all
        }
        let tmp = tempfile::tempdir().unwrap();
        let registry = tmp.path().join("claims");
        let gone = tmp.path().join("projects/repo/.rch-target-w-job-gone");
        std::fs::create_dir_all(gone.parent().unwrap()).unwrap();
        let link = tmp.path().join("projects/repo/.rch-target-w-job-link");
        std::os::unix::fs::symlink(tmp.path(), &link).unwrap();
        let script = format!(
            "{}\nset -u; expected=$2;\n{}",
            source_claim_gc_guard_fragment_with_registry(registry.to_str().unwrap()),
            r#"
if __gc_source_begin "$1"; then exit 10; else status=$?; fi;
[ "$status" -eq "$expected" ] || exit "$((20 + status))";
[ -z "$__gc_reservation" ] || exit 12;
for record in "$__gc_source_registry"/*.claim "$__gc_source_registry"/*.pending; do
    if [ -e "$record" ] || [ -L "$record" ]; then exit 13; fi;
done;
flock -n "$__gc_source_registry/metadata.lock" true || exit 14;
"#
        );
        for (candidate, expected) in [(&gone, "4"), (&link, "2")] {
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "source-gc-vanished"])
                .arg(candidate)
                .arg(expected)
                .output()
                .unwrap();
            assert!(output.status.success(), "{candidate:?}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                expected == "4",
                stderr.contains("RCH_GC_VANISHED"),
                "{stderr}"
            );
        }
        // The sweep loop skips status 4 instead of aborting.
        let admission = checked_source_admission("ttl");
        assert!(admission.contains("4) continue;;"));
        assert!(admission.find("4) continue;;") < admission.find("RCH_GC_ADMISSION_UNKNOWN"));
    }

    /// The race itself: the registry lock is held while the sweep starts, the
    /// first candidate is removed, and the lock is released. The sweep must
    /// finish and still reap the second candidate. (On a host too slow to
    /// reach admission in time the loop's own `-d` check skips the dir; the
    /// test then passes without exercising the race.)
    #[cfg(target_os = "linux")]
    #[test]
    fn worker_sweep_survives_a_candidate_removed_while_it_waits_for_the_registry() {
        use std::process::{Command, Stdio};

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let private_tmp = tmp.path().join("tmp");
        std::fs::create_dir_all(&private_tmp).unwrap();
        let registry = tmp.path().join("claims");
        std::fs::create_dir_all(&registry).unwrap();
        let first = base.join("a").join(".rch-target-w-job-1-1-0");
        let second = base.join("b").join(".rch-target-w-job-2-2-0");
        for dir in [&first, &second] {
            source_gc_fixture_dir(dir);
        }
        let lock = registry.join("metadata.lock");
        let ready = tmp.path().join("holder-ready");
        let release = tmp.path().join("holder-release");
        let mut holder = Command::new("flock")
            .arg("-x")
            .arg(&lock)
            .args([
                "sh",
                "-c",
                "touch \"$1\"; while [ ! -e \"$2\" ]; do sleep 0.05; done",
                "holder",
            ])
            .arg(&ready)
            .arg(&release)
            .spawn()
            .unwrap();
        while !ready.exists() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let sweep = Command::new("sh")
            .arg("-c")
            .arg(worker_sweep_command_with_registry(
                base.to_str().unwrap(),
                60,
                None,
                None,
                registry.to_str().unwrap(),
            ))
            .env("TMPDIR", &private_tmp)
            .env("RCH_WKR_BIN", crate::testing::worker_binary())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(3));
        std::fs::remove_dir_all(&first).unwrap();
        std::fs::write(&release, b"").unwrap();
        let output = sweep.wait_with_output().unwrap();
        holder.wait().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(!stderr.contains("RCH_GC_ADMISSION_UNKNOWN"), "{stderr}");
        assert!(!second.exists(), "the later candidate must still be reaped");
        let (removed, _) = parse_worker_reap_metrics(&stdout).unwrap();
        assert_eq!(removed, 1, "stdout: {stdout}\nstderr: {stderr}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_gc_preserves_active_pending_and_aliased_source_claims() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let registry = tmp.path().join("claims");
        let scratch = tmp.path().join("scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let exact = base.join("exact/.rch-target-w-job-exact");
        let ancestor = base.join("ancestor/.rch-target-w-job-ancestor");
        let descendant = base.join("descendant/.rch-target-w-job-descendant");
        let aliased = base.join("aliased/.rch-target-w-job-aliased");
        let disjoint = base.join("free/.rch-target-w-job-free");
        std::fs::create_dir_all(descendant.join("nested")).unwrap();
        for path in [&exact, &ancestor, &descendant, &aliased, &disjoint] {
            source_gc_fixture_dir(path);
        }
        let alias = tmp.path().join("source-alias");
        symlink(aliased.parent().unwrap(), &alias).unwrap();
        let claims = [
            source_gc_fixture_claim(&registry, &exact, "aa", "claim"),
            source_gc_fixture_claim(&registry, ancestor.parent().unwrap(), "ab", "claim"),
            source_gc_fixture_claim(&registry, &descendant.join("nested"), "ac", "pending"),
            source_gc_fixture_claim(&registry, &alias, "ad", "claim"),
        ];
        let command = worker_sweep_command_with_registry(
            base.to_str().unwrap(),
            60,
            None,
            None,
            registry.to_str().unwrap(),
        );
        let run = || {
            Command::new("sh")
                .arg("-c")
                .arg(&command)
                .env("TMPDIR", &scratch)
                .env("RCH_WKR_BIN", crate::testing::worker_binary())
                .output()
                .unwrap()
        };
        let output = run();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for path in [&exact, &ancestor, &descendant, &aliased] {
            assert!(
                path.join("artifact.o").exists(),
                "claimed output removed: {path:?}"
            );
        }
        assert!(
            !disjoint.exists(),
            "a disjoint unowned candidate should be collected"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(parse_worker_reap_metrics(&stdout).unwrap().0, 1, "{stdout}");
        assert_eq!(
            parse_gc_skips(&stdout)
                .iter()
                .filter(|skip| skip.reason == "source-ownership")
                .count(),
            4,
            "{stdout}"
        );

        // Terminal receipts retain history without pinning the paths forever.
        std::fs::create_dir_all(registry.join("released")).unwrap();
        std::fs::create_dir_all(registry.join("cancelled")).unwrap();
        for claim in claims {
            let destination =
                if claim.extension().and_then(|extension| extension.to_str()) == Some("pending") {
                    registry
                        .join("cancelled")
                        .join(claim.with_extension("claim").file_name().unwrap())
                } else {
                    registry.join("released").join(claim.file_name().unwrap())
                };
            std::fs::rename(&claim, destination).unwrap();
        }
        let output = run();
        assert!(output.status.success());
        for path in [&exact, &ancestor, &descendant, &aliased] {
            assert!(!path.exists(), "released path remained pinned: {path:?}");
        }
        assert_eq!(
            parse_worker_reap_metrics(&String::from_utf8_lossy(&output.stdout))
                .unwrap()
                .0,
            4
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_gc_corrupt_source_record_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let scratch = tmp.path().join("scratch");
        let registry = tmp.path().join("claims");
        std::fs::create_dir_all(&scratch).unwrap();
        let candidate = base.join("repo/.rch-target-w-job-unclaimed");
        source_gc_fixture_dir(&candidate);
        // Active corruption may hide an acknowledged source owner. It must
        // keep blocking GC even though incomplete pending writes can retire.
        let record = source_gc_fixture_claim(&registry, &tmp.path().join("other"), "aa", "claim");
        std::fs::write(record, b"/truncated").unwrap();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(worker_sweep_command_with_registry(
                base.to_str().unwrap(),
                60,
                None,
                None,
                registry.to_str().unwrap(),
            ))
            .env("TMPDIR", scratch)
            .env("RCH_WKR_BIN", crate::testing::worker_binary())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(candidate.join("artifact.o").exists());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(parse_worker_reap_metrics(&stdout).is_none());
        assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_GC_ADMISSION_UNKNOWN"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_gc_quarantines_incomplete_pending_and_preserves_real_owners() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let registry = tmp.path().join("claims");
        let scratch = tmp.path().join("scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let active = base.join("active/.rch-target-w-job-active");
        let pending = base.join("pending/.rch-target-w-job-pending");
        let free = base.join("free/.rch-target-w-job-free");
        for candidate in [&active, &pending, &free] {
            source_gc_fixture_dir(candidate);
        }
        let held = source_gc_fixture_claim(&registry, &active, "ca01", "claim");
        let ready = source_gc_fixture_claim(&registry, &pending, "ca02", "pending");
        let mut corrupt = Vec::new();
        for (token, bytes) in [("ca03", b"".as_slice()), ("ca04", b"/truncated".as_slice())] {
            let path = source_gc_fixture_claim(&registry, &free, token, "pending");
            std::fs::write(&path, bytes).unwrap();
            corrupt.push((path, bytes));
        }
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                &worker_sweep_command_with_registry(
                    base.to_str().unwrap(),
                    60,
                    None,
                    None,
                    registry.to_str().unwrap(),
                ),
            ])
            .env("TMPDIR", &scratch)
            .env("RCH_WKR_BIN", crate::testing::worker_binary())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(active.join("artifact.o").is_file());
        assert!(pending.join("artifact.o").is_file());
        assert!(held.is_file());
        assert!(ready.is_file());
        assert!(
            !free.exists(),
            "a failed ungranted write must not poison all GC"
        );
        assert_eq!(
            parse_worker_reap_metrics(&String::from_utf8_lossy(&output.stdout))
                .unwrap()
                .0,
            1
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stderr)
                .matches("RCH_SOURCE_CLAIM_QUARANTINED")
                .count(),
            2
        );
        for (path, bytes) in corrupt {
            assert!(!path.exists());
            assert_eq!(
                std::fs::read(registry.join("quarantine").join(path.file_name().unwrap())).unwrap(),
                bytes
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_gc_failed_claim_write_keeps_candidate_and_partial_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = tmp.path().join("claims");
        let candidate = tmp.path().join("projects/repo/.rch-target-w-job-free");
        source_gc_fixture_dir(&candidate);
        let gate = source_claim_gate_fragment(registry.to_str().unwrap());
        let script = format!(
            "{gate}\nif __gc_source_begin {}; then __gc_source_end; printf admitted; else printf refused; fi",
            shell_escape::escape(candidate.to_string_lossy()),
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("trap '' XFSZ; ulimit -f 0; {script}")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"refused");
        assert!(candidate.join("artifact.o").is_file());
        assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_SOURCE_CLAIM_WRITE_FAILED"));
        let names: Vec<_> = std::fs::read_dir(&registry)
            .unwrap()
            .map(Result::unwrap)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|name| name.starts_with(".record-write.")));
        assert!(
            !names
                .iter()
                .any(|name| name.ends_with(".pending") || name.ends_with(".claim"))
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"admitted");
        assert_eq!(
            std::fs::read_dir(registry.join("released"))
                .unwrap()
                .count(),
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn source_gc_registry_setup_failure_stops_before_success_metrics() {
        use std::io::Write;

        let directory = tempfile::Builder::new()
            .prefix("source-gc-registry-failure-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep();
        let directory = directory.canonicalize().unwrap();
        let candidate = directory.join("candidate");
        std::fs::create_dir(&candidate).unwrap();
        let original = candidate.join("original-input");
        let registry = directory.join("occupied-registry");
        for (path, bytes) in [
            (&original, b"candidate bytes".as_slice()),
            (&registry, b"registry obstruction".as_slice()),
        ] {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
        let script = format!(
            "{}\nset -eu; while IFS= read -r d; do {}\n\
             __gc_source_end; done; printf 'RCH_WORKER_REAP_METRICS removed=0 freed_kb=0\\n'",
            source_claim_gc_guard_fragment_with_registry(registry.to_str().unwrap()),
            checked_source_admission("ttl"),
        );
        let mut child = std::process::Command::new("sh")
            .args(["-c", &script, "registry-failure"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{}", candidate.display()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_GC_ADMISSION_UNKNOWN"));
        assert_eq!(std::fs::read(original).unwrap(), b"candidate bytes");
        assert_eq!(std::fs::read(registry).unwrap(), b"registry obstruction");
    }

    #[test]
    fn source_gc_recent_activity_distinguishes_live_idle_and_missing_inputs() {
        use std::io::Write;

        let directory = tempfile::Builder::new()
            .prefix("source-gc-recent-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep();
        let directory = directory.canonicalize().unwrap();
        let original = directory.join("original-input");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&original)
            .unwrap()
            .write_all(b"recent input bytes")
            .unwrap();
        let script = format!(
            "{}\n__gc_source_recent_activity \"$1\" 5",
            source_claim_gc_guard_fragment_with_registry(
                directory.join("unused-registry").to_str().unwrap()
            ),
        );
        for expected in [0, 1] {
            if expected == 1 {
                let old = std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 60);
                for path in [&original, &directory] {
                    std::fs::File::open(path)
                        .unwrap()
                        .set_modified(old)
                        .unwrap();
                }
            }
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "recent-activity"])
                .arg(&directory)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            assert!(output.stdout.is_empty() && output.stderr.is_empty());
            assert_eq!(std::fs::read(&original).unwrap(), b"recent input bytes");
        }
        let unknown = std::process::Command::new("sh")
            .args(["-c", &script, "missing-activity"])
            .arg(directory.join("missing-root"))
            .output()
            .unwrap();
        assert_eq!(unknown.status.code(), Some(2), "{unknown:?}");
        assert!(String::from_utf8_lossy(&unknown.stderr).contains("RCH_GC_ACTIVITY_UNKNOWN"));
        assert_eq!(std::fs::read(original).unwrap(), b"recent input bytes");
        assert!(!directory.join("unused-registry").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_long_source_claim_is_compared_to_its_last_root_in_a_few_processes() {
        use std::os::unix::fs::symlink;
        use std::path::Path;

        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().canonicalize().unwrap();
        let candidate = base.join("project /.rch-target-w-job-x");
        std::fs::create_dir_all(candidate.join("inner")).unwrap();
        let alias = base.join("alias");
        symlink(candidate.parent().unwrap(), &alias).unwrap();
        let line_feed = base.join("line-feed");
        symlink("/absent\n/elsewhere", &line_feed).unwrap();
        let admission = |case: &str, last: &Path| {
            let registry = base.join(format!("claims-{case}"));
            let log = base.join(format!("resolved-{case}"));
            let mut roots: Vec<_> = (0..300)
                .map(|n| base.join(format!("other {n}")).display().to_string())
                .collect();
            roots.push(last.display().to_string());
            source_gc_fixture_claim(&registry, Path::new(&roots.join("\n")), "aa", "claim");
            let script = format!(
                "{}\nrealpath() {{ echo call >> '{}'; command realpath \"$@\"; }}; {}",
                source_claim_gc_guard_fragment_with_registry(registry.to_str().unwrap()),
                log.display(),
                "__gc_source_begin \"$1\"; status=$?; __gc_source_end || exit 9; exit $status",
            );
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "source-gc-roots"])
                .arg(&candidate)
                .output()
                .unwrap();
            let calls = std::fs::read_to_string(&log).unwrap_or_default();
            (output.status.code(), calls.lines().count())
        };
        // One call for the candidate, then 128 + 128 + 45 roots.
        assert_eq!(admission("free", &base.join("free")), (Some(0), 4));
        assert_eq!(admission("alias", &alias).0, Some(1));
        assert_eq!(admission("inner", &candidate.join("inner")).0, Some(1));
        assert_eq!(admission("everything", Path::new("/")).0, Some(2));
        assert_eq!(admission("line-feed", &line_feed).0, Some(2));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sweep_removes_its_candidate_under_its_claim_without_holding_the_registry_lock() {
        let directory = tempfile::Builder::new()
            .prefix("source-gc-yield-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep()
            .canonicalize()
            .unwrap();
        let candidate = directory.join("project/.rch-target-yield");
        let registry = directory.join("claims");
        std::fs::create_dir_all(&candidate).unwrap();
        let script = format!(
            "{}\nset -eu; candidate=$1; ready=$2;\n{}",
            source_claim_gc_guard_fragment_with_registry(registry.to_str().unwrap()),
            r#"
lock="$__gc_source_registry/metadata.lock";
__gc_source_begin "$candidate";
claim=$__gc_reservation;
RCH_RECOVERY_RESERVE_FD=64;
for mode in exclusive unknown ""; do
    RCH_RECOVERY_RESERVE_MODE=$mode; __gc_source_yield;
    if flock -n -E 73 "$lock" true; then exit 11; else [ "$?" -eq 73 ]; fi;
done;
RCH_RECOVERY_RESERVE_MODE=shared; __gc_source_yield;
flock -n "$lock" true;
unset RCH_RECOVERY_RESERVE_FD RCH_RECOVERY_RESERVE_MODE;
rch_claim_record_valid "$claim";
[ "$(cat "$claim")" = "$candidate" ];
flock -x "$lock" sh -c ': > "$1"; sleep 1; [ -f "$2" ]' holder "$ready" "$claim" &
holder=$!;
while [ ! -e "$ready" ]; do sleep 0.05; done;
__gc_source_end;
wait "$holder";
[ ! -e "$claim" ];
rch_claim_record_valid "$__gc_source_registry/released/${claim##*/}";
flock -n "$lock" true;
"#,
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &script, "source-gc-yield"])
            .arg(&candidate)
            .arg(directory.join("holder-ready"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "{output:?}"
        );
        assert!(candidate.is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn source_gc_retention_blocks_without_a_claim_and_keeps_unmarked_siblings_admissible() {
        use std::io::Write;
        use std::os::unix::fs::symlink;

        for marker_location in ["candidate", "descendant", "ancestor", "sibling"] {
            // Removed afterwards: kept on a worker, the marker in it would
            // hold the whole mirror for good (bd-q7vsu).
            let guard = tempfile::Builder::new()
                .prefix("source-gc-retention-")
                .tempdir()
                .unwrap();
            let directory = guard.path().canonicalize().unwrap();
            let candidate = directory.join("project/candidate with ' quote");
            let registry = directory.join("claims");
            std::fs::create_dir_all(&candidate).unwrap();
            let original = candidate.join("original-input");
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&original)
                .unwrap()
                .write_all(b"source retention input")
                .unwrap();
            let marker_root = match marker_location {
                "candidate" => candidate.clone(),
                "descendant" => candidate.join("retired-source"),
                "ancestor" => directory.join("project"),
                "sibling" => directory.join("project/marked-sibling"),
                _ => unreachable!(),
            };
            std::fs::create_dir_all(&marker_root).unwrap();
            symlink(
                "retention-metadata-not-a-path",
                marker_root.join(".rch-retention-v1"),
            )
            .unwrap();
            let held = marker_location != "sibling";
            let script = format!(
                "{}\nset -eu; candidate=$1;\n{}",
                source_claim_gc_guard_fragment_with_registry(registry.to_str().unwrap()),
                if held {
                    r#"
if __gc_source_begin "$candidate"; then exit 10; else [ "$?" -eq 3 ]; fi;
[ -z "$__gc_reservation" ];
[ ! -e "$__gc_source_registry/released" ];
for record in "$__gc_source_registry"/*.claim "$__gc_source_registry"/*.pending; do
    [ ! -e "$record" ] && [ ! -L "$record" ];
done;
flock -n "$__gc_source_registry/metadata.lock" true;
"#
                } else {
                    r#"
__gc_source_begin "$candidate";
claim=$__gc_reservation;
rch_claim_record_valid "$claim";
[ "$(cat "$claim")" = "$candidate" ];
if flock -n -E 73 "$__gc_source_registry/metadata.lock" true; then exit 11;
else [ "$?" -eq 73 ]; fi;
__gc_source_end;
[ ! -e "$claim" ];
rch_claim_record_valid "$__gc_source_registry/released/${claim##*/}";
[ "$(cat "$__gc_source_registry/released/${claim##*/}")" = "$candidate" ];
flock -n "$__gc_source_registry/metadata.lock" true;
"#
                },
            );
            // Exercise the real private registry and kernel lock; never run
            // candidate deletion or the shared worker registry in this fixture.
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "source-gc-retention"])
                .arg(&candidate)
                .output()
                .unwrap();
            assert!(output.status.success(), "{marker_location}: {output:?}");
            assert_eq!(std::fs::read(original).unwrap(), b"source retention input");
            assert!(
                std::fs::symlink_metadata(marker_root.join(".rch-retention-v1"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            if held {
                assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_GC_RETENTION_HOLD"));
                assert!(!registry.join("released").exists());
            } else {
                assert_eq!(
                    std::fs::read_dir(registry.join("released"))
                        .unwrap()
                        .count(),
                    1
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn checked_source_admission_uses_the_same_physical_candidate_as_its_claim() {
        use std::io::Write;
        use std::os::unix::fs::symlink;

        let directory = tempfile::Builder::new()
            .prefix("source-gc-physical-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep();
        let directory = directory.canonicalize().unwrap();
        let candidate = directory.join("physical-parent/candidate");
        std::fs::create_dir_all(&candidate).unwrap();
        let original = candidate.join("original-input");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&original)
            .unwrap()
            .write_all(b"physical candidate bytes")
            .unwrap();
        let alias = directory.join("alias-parent");
        symlink(candidate.parent().unwrap(), &alias).unwrap();
        let registry = directory.join("claims");
        let script = format!(
            "{}\nset -eu; for d in \"$1\"; do {}\n\
             [ \"$(cat \"$__gc_reservation\")\" = \"$d\" ]; \
             __gc_source_end; printf '%s\\n' \"$d\"; done",
            source_claim_gc_guard_fragment_with_registry(registry.to_str().unwrap()),
            checked_source_admission("ttl"),
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &script, "source-gc-physical"])
            .arg(alias.join("candidate"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("{}\n", candidate.display())
        );
        assert_eq!(
            std::fs::read(original).unwrap(),
            b"physical candidate bytes"
        );
        assert_eq!(
            std::fs::read_link(alias).unwrap(),
            candidate.parent().unwrap()
        );
        assert_eq!(
            std::fs::read_dir(registry.join("released"))
                .unwrap()
                .count(),
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_gc_recent_skip_checks_real_source_retirement_before_success() {
        use std::io::Write;

        for failed_retirement in [false, true] {
            let directory = tempfile::Builder::new()
                .prefix("gc-retirement-skip-")
                .disable_cleanup(true)
                .tempdir()
                .unwrap()
                .keep();
            let directory = directory.canonicalize().unwrap();
            let registry = directory.join("claims");
            let candidate = directory.join("candidate");
            std::fs::create_dir(&registry).unwrap();
            std::fs::create_dir(&candidate).unwrap();
            let original = candidate.join("original-input");
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&original)
                .unwrap()
                .write_all(b"recent source bytes")
                .unwrap();
            if failed_retirement {
                std::os::unix::fs::symlink(&directory, registry.join("released")).unwrap();
            }
            // The actual production loop's recent-input branch retires its
            // real claim before continuing. No removal branch is reached.
            let body = reap_loop_body_with_source_gate(60, None, "", "", Some("ttl"), true);
            let script = format!(
                "{}\nset -u; for d in \"$1\"; do {body} done; printf completed",
                source_claim_gate_fragment(registry.to_str().unwrap())
            );
            let output = std::process::Command::new("sh")
                .args(["-c", &script, "retirement-skip"])
                .arg(&candidate)
                .output()
                .unwrap();
            assert_eq!(std::fs::read(&original).unwrap(), b"recent source bytes");
            assert_eq!(
                output.status.code(),
                Some(if failed_retirement { 1 } else { 0 }),
                "{output:?}"
            );
            if failed_retirement {
                assert!(!String::from_utf8_lossy(&output.stdout).contains("completed"));
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("RCH_GC_RETIREMENT_FAILED")
                );
                let claims: Vec<_> = std::fs::read_dir(&registry)
                    .unwrap()
                    .map(Result::unwrap)
                    .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "claim"))
                    .collect();
                assert_eq!(claims.len(), 1);
                assert_eq!(
                    std::fs::read(claims[0].path()).unwrap(),
                    format!("{}\n", candidate.display()).as_bytes()
                );
            } else {
                assert_eq!(
                    output.stdout,
                    format!("RCH_GC_SKIP ttl active {}\ncompleted", candidate.display()).as_bytes()
                );
                assert_eq!(
                    std::fs::read_dir(registry.join("released"))
                        .unwrap()
                        .count(),
                    1
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn source_claim_atomic_rename_failure_preserves_private_record() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = tmp.path().join("claims");
        std::fs::create_dir(&registry).unwrap();
        // The destination's missing parent makes the real rename fail after
        // the real file write and fsync have completed.
        let destination = registry.join("missing/record.pending");
        let script = format!(
            "{SOURCE_CLAIM_RECORD_HELPERS}\nset -eu; registry=$1; destination=$2; \
             digest=$(printf '/source\\n' | sha256sum); digest=${{digest%% *}}; \
             rch_claim_write_atomic \"$registry\" \"$destination\" \"$digest\" /source",
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &script, "claim-rename-fixture"])
            .arg(&registry)
            .arg(&destination)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!destination.exists());
        let retained: Vec<_> = std::fs::read_dir(&registry)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(retained.len(), 1);
        assert!(
            retained[0]
                .file_name()
                .to_string_lossy()
                .starts_with(".record-write.")
        );
        assert_eq!(std::fs::read(retained[0].path()).unwrap(), b"/source\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_mount_guard_finds_what_is_mounted_in_a_folder_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        for folder in ["plain/in/deep", "plai", "with space", "with\\back"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        std::os::unix::fs::symlink(&root, root.join("alias")).unwrap();
        std::os::unix::fs::symlink("plain", root.join("link")).unwrap();
        let list = root.join("mountinfo");
        let point = |name: &str| format!("{}/{name}", root.display());
        // Each lies on the one before it. The one at `with\back` is not shared,
        // although its device has a name which looks like that.
        let lines: String = [
            ("/".to_string(), "shared:1"),
            (point("plain/in"), "shared:2 master:7"),
            (point("plain/in/deep"), "shared:3"),
            (point("plainer"), "shared:4"),
            (point("with\\040space/m"), "shared:5"),
            (point("with\\134back"), "master:6"),
            (point("with\\134back/m"), "shared:7"),
        ]
        .into_iter()
        .enumerate()
        .map(|(id, (mounted, sharing))| {
            let on = id.wrapping_sub(1);
            format!("{id} {on} 8:1 / {mounted} rw {sharing} - ext4 shared:9 rw\n")
        })
        .collect();
        let ask_on = |system: &str, folder: &str| {
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "uname() {{ echo {system}; }}\n{}\nrch_mounted_in \"$1\"\n\
                     printf '%s %s %s' \"$?\" \"$rch_mount\" \"$rch_mount_around\"",
                    MOUNT_GUARD_SHELL.replace("/proc/self/mountinfo", list.to_str().unwrap())
                ))
                .args(["sh", folder])
                .output()
                .unwrap();
            String::from_utf8(output.stdout).unwrap()
        };
        let ask = |folder: &str| ask_on("Linux", folder);
        // Only macOS is known to have no list.
        for (system, answer) in [("Darwin", "1  "), ("Linux", "2  "), ("", "2  ")] {
            assert_eq!(ask_on(system, &point("plain")), answer, "{system}");
        }
        std::fs::write(&list, "").unwrap();
        assert_eq!(ask(&point("plain")), "2  ", "an empty list");
        std::fs::write(&list, lines).unwrap();
        // The last one lies on the third one, a shared mount in the folder.
        for (folder, last, around) in [
            ("plain", "plain/in/deep", "plain/in"),
            ("plain///", "plain/in/deep", "plain/in"),
            ("plain/in/deep", "plain/in/deep", ""),
            ("alias/plain", "plain/in/deep", "plain/in"),
            ("with space", "with\\040space/m", ""),
            ("with\\back", "with\\134back/m", ""),
        ] {
            let around = if around.is_empty() {
                String::new()
            } else {
                point(around)
            };
            let expected = format!("0 {} {around}", point(last));
            assert_eq!(ask(&point(folder)), expected, "{folder}");
        }
        // Removing a link leaves alone what it points to.
        for folder in ["plai", "link"] {
            assert_eq!(ask(&point(folder)), "1  ", "{folder}");
        }
        for folder in ["/", "//", "", &point("gone/child"), &point("plain/..")] {
            assert_eq!(ask(folder), "2  ", "{folder}");
        }
        // Another mount hides the newest one, or hides an old one of the host.
        // In the last case it lies on two with the same path, of which only one
        // can be named, so the outermost one has to stand for them.
        for (mounts, around) in [
            (
                &[(2, 1, "plain/in"), (3, 1, "plain/in/deep")][..],
                "plain/in/deep",
            ),
            (
                &[(2, 1, "plain/in"), (3, 1, "plain"), (4, 3, "plain/in/deep")][..],
                "plain",
            ),
            (
                &[
                    (2, 1, "plain"),
                    (3, 2, "plain/in"),
                    (4, 3, "plain/in"),
                    (5, 4, "plain/in/deep"),
                ][..],
                "plain",
            ),
        ] {
            let mut lines = "1 0 8:1 / / rw shared:1 - ext4 d rw\n".to_string();
            for (id, on, name) in mounts {
                let mounted = point(name);
                lines += &format!("{id} {on} 8:1 / {mounted} rw shared:{id} - ext4 d rw\n");
            }
            std::fs::write(&list, lines).unwrap();
            let expected = format!("0 {} {}", point("plain/in/deep"), point(around));
            assert_eq!(ask(&point("plain")), expected);
        }
    }

    /// A test can leave something mounted in its output folder. No pass may
    /// empty what is mounted there (bd-igg12).
    #[cfg(target_os = "linux")]
    #[test]
    fn gc_never_empties_what_is_mounted_in_a_candidate() {
        use crate::testing::{TestMount, in_private_mounts};

        if !in_private_mounts(concat!(
            module_path!(),
            "::gc_never_empties_what_is_mounted_in_a_candidate"
        )) {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let (base, scratch) = (root.join("projects"), root.join("scratch"));
        let registry = root.join("claims");
        std::fs::create_dir_all(&scratch).unwrap();
        let outside = root.join("outside");
        source_gc_fixture_dir(&outside);
        let run = |command: &str| {
            let output = std::process::Command::new("sh")
                .args(["-c", command])
                .env("TMPDIR", &scratch)
                .env("RCH_WKR_BIN", crate::testing::worker_binary())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            (parse_worker_reap_metrics(&stdout).unwrap().0, stdout)
        };
        let sweep = |pooled_minutes, cap_kb| {
            worker_sweep_command_with_registry(
                base.to_str().unwrap(),
                60,
                pooled_minutes,
                cap_kb,
                registry.to_str().unwrap(),
            )
        };
        for (pass, folder) in [
            ("ttl", ".rch-target-w-job-1"),
            ("pooled-ttl", ".rch-target-w-pool-1"),
            ("cap", ".rch-target-w-pool-1"),
            ("collect", ".rch-target-w-pool-1"),
        ] {
            let mounted = base.join("mounted").join(folder);
            let free = base.join("free").join(folder);
            let point = mounted.join("mnt point");
            std::fs::create_dir_all(&point).unwrap();
            for path in [&mounted, &free] {
                source_gc_fixture_dir(path);
            }
            let command = match pass {
                "ttl" => sweep(None, None),
                "pooled-ttl" => sweep(Some(60), None),
                "cap" => sweep(None, Some(1)),
                _ => {
                    let targets = [&mounted, &free].map(|path| GcCollectTarget {
                        path: path.to_string_lossy().into_owned(),
                        idle_minutes: 60,
                        trigger: "manual",
                    });
                    collect_paths_command_with_registry(&targets, registry.to_str().unwrap())
                        .unwrap()
                }
            };

            let mount = TestMount::bind(&outside, &point);
            let (removed, stdout) = run(&command);
            assert!(outside.join("artifact.o").is_file(), "{pass}: {stdout}");
            assert!(mounted.join("artifact.o").is_file(), "{pass}: {stdout}");
            assert!(!free.exists(), "{pass}: {stdout}");
            assert_eq!(removed, 1, "{pass}: {stdout}");
            let skips = parse_gc_skips(&stdout);
            let skip = skips
                .iter()
                .find(|skip| std::path::Path::new(&skip.path) == mounted)
                .unwrap_or_else(|| panic!("{pass}: {stdout}"));
            assert_eq!(
                skip.reason,
                format!("mounted:{}/mnt\\040point", mounted.display()),
                "{pass}"
            );

            // Only the mount held it.
            drop(mount);
            let (removed, stdout) = run(&command);
            assert_eq!(removed, 1, "{pass}: {stdout}");
            assert!(!mounted.exists(), "{pass}: {stdout}");
        }
        assert!(outside.join("artifact.o").is_file());

        // The size limit removes no idle folder to make up for what is mounted
        // in one that stays.
        let [mounted, free] =
            ["mounted", "free"].map(|name| base.join(name).join(".rch-target-w-pool-1"));
        std::fs::create_dir_all(mounted.join("mnt")).unwrap();
        for path in [&mounted, &free] {
            source_gc_fixture_dir(path);
        }
        std::fs::write(outside.join("large"), vec![b'x'; 4 << 20]).unwrap();
        let mount = TestMount::bind(&outside, &mounted.join("mnt"));
        let (removed, stdout) = run(&sweep(None, Some(1024)));
        assert!(!stdout.contains("RCH_REAP_CAP "), "{stdout}");
        assert!(removed == 0 && free.exists(), "{stdout}");
        drop(mount);
    }

    /// When a test leaves the whole disk mounted in its folder, a walk finds the
    /// caches of all projects there, under paths which no claim and no process
    /// names. A FUSE mount whose process is gone must not end the walk either
    /// (bd-igg12).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_leftover_mount_adds_no_candidates_and_hides_no_others() {
        use crate::testing::{TestMount, in_private_mounts};

        if !in_private_mounts(concat!(
            module_path!(),
            "::a_leftover_mount_adds_no_candidates_and_hides_no_others"
        )) {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        // The worker's program walks the first one, `find` the other.
        let (base, temp) = (root.join("projects"), root.join("temp"));
        let registry = root.join("claims");
        let cache = |project: &std::path::Path| project.join(".rch-target-w-pool-1");
        let others = ["one", "two"].map(|name| cache(&root.join("disk").join(name)));
        let free = [base.join("free"), temp.join("free")].map(|project| cache(&project));
        let broken = cache(&base.join("broken"));
        std::fs::create_dir_all(broken.join("mnt")).unwrap();
        for folder in others.iter().chain(&free).chain([&broken]) {
            source_gc_fixture_dir(folder);
        }
        // A disk of the worker's own, and a scan root like the base.
        let volume = base.join("volume");
        let left = [
            base.join("project/.rch-tmp/a b/disk"),
            temp.join("test/disk"),
        ];
        let dead = [
            base.join("project/mnt"),
            temp.join("mnt"),
            broken.join("mnt"),
        ];
        for folder in left.iter().chain(&dead).chain([&volume]) {
            std::fs::create_dir_all(folder).unwrap();
        }
        let disk = root.join("disk");
        let mut mounts = vec![TestMount::bind(&disk.join("one"), &volume)];
        mounts.extend(left.iter().map(|point| TestMount::bind(&disk, point)));
        mounts.extend(dead.iter().map(|point| TestMount::dead_fuse(point)));

        let run = |command: &str| {
            let output = std::process::Command::new("sh")
                .args(["-c", command])
                .env("TMPDIR", &temp)
                .env("RCH_WKR_BIN", crate::testing::worker_binary())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let text = |path: &std::path::Path| path.to_str().unwrap().to_string();
        let left_out = |stdout: &str| {
            let mut points: Vec<_> = parse_gc_skips(stdout)
                .into_iter()
                .map(|skip| (skip.trigger, skip.reason))
                .collect();
            points.sort();
            points
        };
        // One line for each mount, however many caches lie behind it.
        let mut skips = [
            ("behind", &left[0]),
            ("behind", &left[1]),
            ("mounted", &dead[2]),
        ]
        .map(|(why, point)| {
            let point = text(point).replace(' ', "\\040");
            ("discovery".to_string(), format!("{why}:{point}"))
        });
        skips.sort();

        let stdout =
            run(&enumerate_targets_command_for_roots(&[text(&base), text(&volume)]).unwrap());
        let mut found: Vec<_> = parse_target_entries(&stdout)
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        found.sort();
        let mut expected = [&free[0], &free[1], &cache(&volume)].map(|path| text(path));
        expected.sort();
        assert_eq!(found, expected, "{stdout}");
        assert_eq!(left_out(&stdout), skips, "{stdout}");

        let stdout = run(&worker_sweep_command_with_registry(
            &text(&base),
            60,
            Some(60),
            Some(1),
            registry.to_str().unwrap(),
        ));
        assert!(!free[0].exists() && !free[1].exists(), "{stdout}");
        for kept in others.iter().chain([&broken]) {
            assert!(kept.join("artifact.o").is_file(), "{stdout}");
        }
        // Without its own entry the volume counts as something left over.
        assert_eq!(left_out(&stdout).len(), 4, "{stdout}");
        drop(mounts);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn byte_cap_and_explicit_gc_cannot_override_source_ownership() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let scratch = tmp.path().join("scratch");
        let registry = tmp.path().join("claims");
        std::fs::create_dir_all(&scratch).unwrap();
        let owned = base.join("owned/.rch-target-w-pool-owned");
        let free = base.join("free/.rch-target-w-pool-free");
        source_gc_fixture_dir(&owned);
        source_gc_fixture_dir(&free);
        source_gc_fixture_claim(&registry, &owned, "aa", "claim");
        let run = |command: String| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(command)
                .env("TMPDIR", &scratch)
                .env("RCH_WKR_BIN", crate::testing::worker_binary())
                .output()
                .unwrap()
        };
        let output = run(worker_sweep_command_with_registry(
            base.to_str().unwrap(),
            60,
            None,
            Some(1),
            registry.to_str().unwrap(),
        ));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(owned.join("artifact.o").exists());
        assert!(!free.exists());
        assert_eq!(
            parse_worker_reap_metrics(&String::from_utf8_lossy(&output.stdout))
                .unwrap()
                .0,
            1
        );
        source_gc_fixture_dir(&free);
        let targets = [&owned, &free].map(|path| GcCollectTarget {
            path: path.to_string_lossy().into_owned(),
            idle_minutes: 60,
            trigger: "manual",
        });
        let output =
            run(collect_paths_command_with_registry(&targets, registry.to_str().unwrap()).unwrap());
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(owned.join("artifact.o").exists());
        assert!(!free.exists());
        assert_eq!(
            parse_worker_reap_metrics(&String::from_utf8_lossy(&output.stdout))
                .unwrap()
                .0,
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    // Both signal cases reap the supervisor (`-KILL` right after the kill,
    // `-HUP` after resume); clippy cannot follow the branch on `signal`.
    #[allow(clippy::zombie_processes)]
    fn source_gc_preserves_ownership_through_hup_and_killed_supervisor() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        for signal in ["-HUP", "-KILL"] {
            let tmp = tempfile::tempdir().unwrap();
            let candidate = tmp.path().join(".rch-target-w-job-interrupted");
            let registry = tmp.path().join("claims");
            let ready = tmp.path().join("ready");
            let resume = tmp.path().join("resume");
            let bin = tmp.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            source_gc_fixture_dir(&candidate);
            let remover = bin.join("rm");
            std::fs::write(&remover, b"#!/bin/sh\nexec 8>&-\n: > \"$RCH_GC_TEST_READY\"\ni=0\nwhile [ ! -e \"$RCH_GC_TEST_RESUME\" ]; do i=$((i+1)); [ \"$i\" -lt 6000 ] || exit 9; sleep 0.01; done\nexec /bin/rm \"$@\"\n").unwrap();
            std::fs::set_permissions(&remover, std::fs::Permissions::from_mode(0o755)).unwrap();
            let script = format!(
                "{} __gc_source_begin \"$1\" || exit 1; rm -rf -- \"$1\"; __gc_source_end;",
                source_claim_gate_fragment(registry.to_str().unwrap())
            );
            let mut child = Command::new("sh")
                .args(["-c", &script, "gc-lifetime"])
                .arg(&candidate)
                .env(
                    "PATH",
                    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
                )
                .env("RCH_GC_TEST_READY", &ready)
                .env("RCH_GC_TEST_RESUME", &resume)
                .env("RCH_WKR_BIN", crate::testing::worker_binary())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !ready.exists() && Instant::now() < deadline {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "source guard exited before deletion"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(ready.exists(), "removal child failed to reach barrier");
            assert!(
                Command::new("kill")
                    .args([signal, &child.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            let contender = || {
                Command::new("flock")
                    .arg("-n")
                    .arg(registry.join("metadata.lock"))
                    .arg("true")
                    .status()
                    .unwrap()
            };
            if signal == "-KILL" {
                assert!(!child.wait().unwrap().success());
                assert!(
                    contender().success(),
                    "the killed supervisor should release its kernel lock"
                );
                let retry = format!(
                    "{} __gc_source_begin \"$1\"",
                    source_claim_gate_fragment(registry.to_str().unwrap())
                );
                assert!(
                    !Command::new("sh")
                        .args(["-c", &retry, "gc-retry"])
                        .arg(&candidate)
                        .env("RCH_WKR_BIN", crate::testing::worker_binary())
                        .status()
                        .unwrap()
                        .success(),
                    "surviving deletion lost its durable overlap blocker"
                );
            } else {
                assert!(
                    !contender().success(),
                    "admission crossed a still-running deletion"
                );
            }
            assert!(candidate.exists());
            let release_claims = || {
                let script =
                    abandoned_gc_claims_command_with_registry(true, registry.to_str().unwrap(), 0);
                let output = Command::new("sh")
                    .args(["-c", &script])
                    .env("RCH_WKR_BIN", crate::testing::worker_binary())
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                let (status, claims) =
                    parse_gc_claim_reports(&String::from_utf8_lossy(&output.stdout));
                assert_eq!(status.as_deref(), Some("ok"), "{output:?}");
                claims
            };
            if signal == "-KILL" {
                // bd-gyehj: the orphaned rm still names the tree, so the
                // operator release must keep the claim while it runs.
                let claims = release_claims();
                assert_eq!(claims.len(), 1, "{claims:?}");
                assert_eq!(claims[0].verdict, "keep", "{claims:?}");
                assert!(
                    ["open-handle", "live-process"].contains(&claims[0].reason.as_str()),
                    "{claims:?}"
                );
            }
            std::fs::write(resume, b"continue").unwrap();
            if signal == "-HUP" {
                assert!(child.wait().unwrap().success());
            } else {
                let deadline = Instant::now() + Duration::from_secs(10);
                while candidate.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(
                    std::fs::read_dir(&registry).unwrap().any(|entry| entry
                        .unwrap()
                        .path()
                        .extension()
                        .is_some_and(|extension| extension == "claim")),
                    "an interrupted GC claim must remain after its unobserved child completes"
                );
                // Once nothing references the tree, the release retires it
                // exactly as __gc_source_end would.
                let mut claims = release_claims();
                let deadline = Instant::now() + Duration::from_secs(10);
                while claims.first().is_some_and(|c| c.verdict == "keep")
                    && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(50));
                    claims = release_claims();
                }
                assert_eq!(claims.len(), 1, "{claims:?}");
                assert_eq!(claims[0].verdict, "released", "{claims:?}");
                assert!(registry.join("released").join(&claims[0].name).is_file());
                assert!(release_claims().is_empty());
            }
            assert!(!candidate.exists());
            assert!(
                contender().success(),
                "metadata lock was not released after deletion"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abandoned_claims_require_complete_census_from_the_selected_reader() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let registry = tmp.path().join("claims");
        std::fs::create_dir(&registry).unwrap();
        let worker = tmp.path().join("rch-wkr");
        let calls = tmp.path().join("calls");
        // Model the snapshot producer and checked writer together. A failed
        // writer deliberately leaves a nonempty prefix at its destination.
        std::fs::write(
            &worker,
            r#"#!/bin/sh
case "$2" in
proc-references-probe)
    [ "$RCH_TEST_CAPTURE_MODE" != legacy ] || exit 125
    printf 'rch-wkr proc-references v1\n' ;;
snapshot-probe) printf 'rch-wkr control-capture snapshot v1\n' ;;
snapshot)
    case "$5" in
    "$RCH_TEST_HELPER") printf 'helper\n' >> "$RCH_TEST_CAPTURE_LOG"
          [ "$#" = 5 ] || exit 125
          case "$RCH_TEST_CAPTURE_MODE" in
          helper-held) printf '/fixture-owned-target/output\n' > "$4" ;;
          helper-free) printf '/unrelated\n' > "$4" ;;
          *) printf '/unrelated\n' > "$4"; exit 125 ;;
          esac ;;
    "$0") printf 'native\n' >> "$RCH_TEST_CAPTURE_LOG"
          printf '/unrelated\n' > "$4"; exit 125 ;;
    find) printf 'legacy\n' >> "$RCH_TEST_CAPTURE_LOG"
          printf '/unrelated\n' > "$4" ;;
    ps)   printf 'args\n' >> "$RCH_TEST_CAPTURE_LOG"
          printf '123 sleep\n' > "$4" ;;
    *) exit 125 ;;
    esac ;;
*) exit 125 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let record = tmp.path().join("record");
        std::fs::write(&record, b"/fixture-owned-target\n").unwrap();
        let digest = Command::new("sha256sum").arg(&record).output().unwrap();
        assert!(digest.status.success());
        let digest = std::str::from_utf8(&digest.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        let name = format!("fc-00000000-0000-4000-8000-000000000001.{digest}.claim");
        let claim = registry.join(&name);
        std::fs::rename(record, &claim).unwrap();
        let helper = tmp.path().join("system-reader");
        let command =
            abandoned_gc_claims_command_with_registry(true, registry.to_str().unwrap(), 0).replace(
                "/usr/local/libexec/rch/gc-proc-references-v1",
                &shell_escape::escape(helper.to_str().unwrap().into()),
            );
        let run = |mode: &str| {
            std::fs::write(&calls, "").unwrap();
            let output = Command::new("sh")
                .args(["-c", &command])
                .env("RCH_WKR_BIN", &worker)
                .env("RCH_GC_SCRATCH", tmp.path())
                .env("TMPDIR", tmp.path())
                .env_remove("RCH_RECOVERY_GC_CLAIM")
                .env("RCH_TEST_HELPER", &helper)
                .env("RCH_TEST_CAPTURE_MODE", mode)
                .env("RCH_TEST_CAPTURE_LOG", &calls)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            parse_gc_claim_reports(&String::from_utf8(output.stdout).unwrap())
        };

        let (status, reports) = run("native-failure");
        assert_eq!(status.as_deref(), Some("incomplete-handles"));
        assert!(reports.is_empty());
        assert!(claim.is_file());
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), "native\n");

        std::fs::write(&helper, "").unwrap();
        let (status, reports) = run("helper-failed");
        assert_eq!(status.as_deref(), Some("incomplete-handles"));
        assert!(reports.is_empty());
        assert!(claim.is_file());
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), "helper\n");

        let (status, reports) = run("helper-held");
        assert_eq!(status.as_deref(), Some("ok"));
        assert_eq!(reports[0].reason, "open-handle");
        assert!(claim.is_file());
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), "helper\nargs\n");

        let (status, reports) = run("helper-free");
        assert_eq!(status.as_deref(), Some("ok"));
        assert_eq!(reports[0].verdict, "released");
        let released = registry.join("released").join(&name);
        std::fs::rename(released, &claim).unwrap();
        std::fs::remove_file(&helper).unwrap();

        let (status, reports) = run("legacy");
        assert_eq!(status.as_deref(), Some("ok"));
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].verdict, "released");
        assert!(registry.join("released").join(name).is_file());
        assert_eq!(std::fs::read_to_string(calls).unwrap(), "legacy\nargs\n");
    }

    /// bd-mxp3v: a macOS worker has no `/proc` and a BSD `stat`. The sweep left
    /// every claim of an interrupted removal there, and each fenced its tree
    /// for good. Stand-ins for `uname`, `stat` and the snapshot worker let this
    /// run anywhere; the test below runs the real tools on Linux and macOS.
    #[cfg(unix)]
    #[test]
    fn abandoned_claims_are_released_on_a_worker_without_proc() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let registry = tmp.path().join("claims");
        std::fs::create_dir(&registry).unwrap();
        let tools = tmp.path().join("tools");
        std::fs::create_dir(&tools).unwrap();
        let tool = |name: &str, body: &str| {
            let path = tools.join(name);
            std::fs::write(&path, body).unwrap();
            // Executable for everyone: on a network share the file can belong to
            // another user, and the shell would then run the real tool instead.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        tool("uname", "#!/bin/sh\nprintf '%s\\n' \"$RCH_TEST_OS\"\n");
        tool(
            "stat",
            r#"#!/bin/sh
[ "$1 $2 $3" = '-f %m --' ] || { echo 'stat: illegal option -- c' >&2; exit 1; }
printf '%s\n' "$RCH_TEST_MTIME"
"#,
        );
        let worker = tool(
            "rch-wkr",
            r#"#!/bin/sh
case "$2" in
snapshot-probe) printf 'rch-wkr control-capture snapshot v1\n' ;;
snapshot)
    out=$4; shift 4
    case "$*" in
    'lsof -w -n -P -F n')
        flock -n -x "$RCH_TEST_LOCK" true || { echo 'listed under the lock' >&2; exit 7; }
        if [ "$RCH_TEST_LSOF" = empty ]; then : > "$out"; exit 0; fi
        printf 'p7\nfcwd\nn/unrelated\n%s\n' "$RCH_TEST_HANDLE" > "$out"
        [ "$RCH_TEST_LSOF" = complete ] ;;
    ps\ *) printf '123 sleep\n' > "$out" ;;
    *) exit 125 ;;
    esac ;;
sync) [ "$1" = file-sync ] && printf '%s\n' "$3" >> "$RCH_TEST_SYNCED" ;;
*) exit 125 ;;
esac
"#,
        );
        // Every build on the worker waits while the claim is moved, so the move
        // must not wait for what other builds have written.
        tool(
            "sync",
            "#!/bin/sh\nprintf 'whole file system\\n' >> \"$RCH_TEST_SYNCED\"\n",
        );
        let synced = tmp.path().join("synced");
        let record = tmp.path().join("record");
        std::fs::write(&record, b"/fixture-owned-target\n").unwrap();
        let digest = Command::new("sha256sum").arg(&record).output().unwrap();
        assert!(digest.status.success());
        let digest = String::from_utf8(digest.stdout).unwrap();
        let digest = digest.split_whitespace().next().unwrap();
        let name = format!("fc-00000000-0000-4000-8000-000000000001.{digest}.claim");
        let claim = registry.join(&name);
        std::fs::rename(record, &claim).unwrap();
        let command =
            abandoned_gc_claims_command_with_registry(true, registry.to_str().unwrap(), 360)
                .replace("/proc/self/fd", "/nonexistent/proc/self/fd");
        let path = format!("{}:{}", tools.display(), std::env::var("PATH").unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ago = |minutes: u64| (now - minutes * 60).to_string();
        let run = |os: &str, lsof: &str, handle: &str, mtime: &str| {
            let output = Command::new("sh")
                .args(["-c", &command])
                .env("PATH", &path)
                .env("RCH_WKR_BIN", &worker)
                .env("RCH_RECOVERY_RESERVE_WKR", &worker)
                .env("RCH_GC_SCRATCH", tmp.path())
                .env_remove("RCH_RECOVERY_GC_CLAIM")
                .env("RCH_TEST_SYNCED", &synced)
                .env("RCH_TEST_OS", os)
                .env("RCH_TEST_LSOF", lsof)
                .env("RCH_TEST_HANDLE", handle)
                .env("RCH_TEST_LOCK", registry.join("metadata.lock"))
                .env("RCH_TEST_MTIME", mtime)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let (status, claims) =
                parse_gc_claim_reports(&String::from_utf8(output.stdout).unwrap());
            let verdict = claims
                .first()
                .map(|claim| format!("{} {}", claim.verdict, claim.reason));
            (status.unwrap(), verdict)
        };
        let keep = |reason: &str| ("ok".to_string(), Some(format!("keep {reason}")));
        // A longer name, and the path itself in a record that is not a file name.
        let free = "n/fixture-owned-target-of-another-build\n/fixture-owned-target";
        let old = ago(420);

        // No census at all, an empty one or only its start proves nothing.
        assert_eq!(
            run("FreeBSD", "complete", free, &old),
            ("no-proc".into(), None)
        );
        for lsof in ["failed", "empty"] {
            assert_eq!(
                run("Darwin", lsof, free, &old),
                ("incomplete-handles".into(), None)
            );
        }
        for young in [ago(300).as_str(), "not a time", ""] {
            assert_eq!(run("Darwin", "complete", free, young), keep("young"));
        }
        for held in ["n/fixture-owned-target", "n/fixture-owned-target/debug"] {
            assert_eq!(run("Darwin", "complete", held, &old), keep("open-handle"));
        }
        assert!(claim.is_file());
        assert!(!synced.exists(), "nothing was moved, so nothing to flush");

        assert_eq!(
            run("Darwin", "complete", free, &old),
            ("ok".into(), Some("released abandoned".into()))
        );
        assert!(!claim.exists());
        let released = registry.join("released").join(name);
        assert!(released.is_file());
        assert_eq!(
            std::fs::read_to_string(&synced).unwrap(),
            format!(
                "{}\n{}\n{}\n",
                released.display(),
                registry.join("released").display(),
                registry.display()
            ),
            "only the moved record and the two folders are flushed"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn abandoned_gc_claims_respect_age_integrity_and_live_references() {
        use std::process::{Command, Stdio};

        let tmp = tempfile::tempdir().unwrap();
        // macOS keeps its temporary folder behind a link; lsof prints the real path.
        let root = tmp.path().canonicalize().unwrap();
        let registry = root.join("claims");
        let tree = root.join(".rch-target-w-pool-stranded");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::create_dir_all(&registry).unwrap();
        let record = format!("{}\n", tree.display());
        let staged = tmp.path().join("record");
        std::fs::write(&staged, &record).unwrap();
        let digest = String::from_utf8(
            Command::new("sha256sum")
                .arg(&staged)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
        let name = format!("fc-00000000-0000-4000-8000-000000000001.{digest}.claim");
        let claim = registry.join(&name);
        std::fs::write(&claim, &record).unwrap();
        let scan = |apply: bool, min_age: u64| {
            let script = abandoned_gc_claims_command_with_registry(
                apply,
                registry.to_str().unwrap(),
                min_age,
            );
            let output = Command::new("sh")
                .args(["-c", &script])
                .env("RCH_WKR_BIN", crate::testing::worker_binary())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let (status, claims) = parse_gc_claim_reports(&String::from_utf8_lossy(&output.stdout));
            assert_eq!(status.as_deref(), Some("ok"), "{output:?}");
            claims
        };
        let only = |claims: Vec<GcClaimReport>| {
            assert_eq!(claims.len(), 1, "{claims:?}");
            (claims[0].verdict.clone(), claims[0].reason.clone())
        };

        assert_eq!(only(scan(true, 60)), ("keep".into(), "young".into()));
        assert_eq!(
            only(scan(false, 0)),
            ("would-release".into(), "abandoned".into())
        );
        assert!(claim.is_file(), "a preview must not release");

        let mut holder = Command::new("sleep")
            .arg("30")
            .current_dir(&tree)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let held = only(scan(true, 0));
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert_eq!(held, ("keep".into(), "open-handle".into()));

        std::fs::write(&claim, b"/tampered\n").unwrap();
        assert_eq!(only(scan(true, 0)), ("keep".into(), "unsafe-record".into()));
        std::fs::write(&claim, &record).unwrap();

        let released = scan(true, 0);
        assert_eq!(released[0].path, tree.display().to_string());
        assert_eq!(only(released), ("released".into(), "abandoned".into()));
        assert!(!claim.exists());
        assert!(registry.join("released").join(&name).is_file());
    }

    #[test]
    fn gc_claim_report_lines_parse_with_spaces_in_the_path() {
        let (status, claims) = parse_gc_claim_reports(
            "noise\nRCH_GC_CLAIMS ok\nRCH_GC_CLAIM keep young 12 fc-a.b.claim /data/my dir\n\
             RCH_GC_CLAIM keep x notanumber fc-c.d.claim /p\nRCH_GC_CLAIM short\n",
        );
        assert_eq!(status.as_deref(), Some("ok"));
        assert_eq!(
            claims,
            vec![GcClaimReport {
                verdict: "keep".into(),
                reason: "young".into(),
                age_minutes: 12,
                name: "fc-a.b.claim".into(),
                path: "/data/my dir".into(),
            }]
        );
        assert_eq!(parse_gc_claim_reports("").0, None);
    }

    /// `rch gc --dry-run` enumerates; the real run sweeps. If enumerate cannot
    /// SEE a dir the sweep would reap, the dry run lies about what will happen.
    /// Both must cover the tmp base, for pooled dirs as well as job/pid dirs.
    #[cfg(unix)]
    #[test]
    fn enumerate_and_sweep_agree_on_tmp_base_discovery() {
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let tmpbase = tmp.path().join("scratch");
        let tmp_pool = tmpbase
            .join("rch")
            .join("proj")
            .join("hash")
            .join(".rch-target-w1-pool-abc");
        let base_pool = base.join("repo").join(".rch-target-w1-pool-def");
        let tmp_job = tmpbase
            .join("rch")
            .join("proj")
            .join("hash")
            .join(".rch-target-w1-job-1-2-0");
        for d in [&tmp_pool, &base_pool, &tmp_job] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("artifact.o"), b"xxxx").unwrap();
        }

        let cmd = enumerate_targets_command(base.to_str().unwrap());
        let out = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("TMPDIR", &tmpbase)
            .output()
            .expect("enumerate should execute");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "enumerate must be valid sh: {stderr}");
        assert!(
            !stderr.contains("syntax error") && !stderr.contains("unexpected"),
            "enumerate emitted shell errors: {stderr}"
        );

        let stdout = String::from_utf8_lossy(&out.stdout);
        let entries = parse_target_entries(&stdout);
        let listed: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();

        // Both roots are canonicalized by the script (`pwd -P`), so compare
        // canonical paths — on macOS a tempdir under /var resolves to
        // /private/var and a literal comparison would spuriously fail.
        for expected in [&tmp_pool, &base_pool, &tmp_job] {
            let want = std::fs::canonicalize(expected).unwrap_or_else(|_| expected.clone());
            let matched = listed.iter().any(|p| {
                std::fs::canonicalize(p).map(|c| c == want).unwrap_or(false)
                    || std::path::Path::new(p) == want
            });
            assert!(
                matched,
                "enumerate must list {}; listed: {listed:?}",
                want.display()
            );
        }
        // Dedup must leave each dir exactly once, so the dry run cannot
        // double-report (and double-count KB) for a single directory.
        for want in &listed {
            assert_eq!(
                listed.iter().filter(|p| *p == want).count(),
                1,
                "duplicate entry for {want} in {listed:?}"
            );
        }
    }

    /// When the sync root sits UNDER the tmp base, both discovery passes match
    /// the same dirs. Without dedup the byte-cap pass would count them twice.
    #[cfg(unix)]
    #[test]
    fn overlapping_roots_are_deduped_not_double_counted() {
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        // base is INSIDE tmpbase: every candidate matches both finds.
        let tmpbase = tmp.path().join("scratch");
        let base = tmpbase.join("projects");
        let stale = base.join("repo").join(".rch-target-w1-job-1-2-0");
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("artifact.o"), b"xxxx").unwrap();
        let aged = Command::new("find")
            .arg(&stale)
            .args(["-exec", "touch", "-t", "202001010000", "{}", "+"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !aged {
            return;
        }

        // A private registry: offloaded, this fixture sits inside a source
        // root the test build itself owns in the worker's real one.
        let cmd = worker_sweep_command_with_registry(
            base.to_str().unwrap(),
            60,
            Some(MIN_POOLED_IDLE_MINUTES),
            None,
            tmp.path().join("claims-v1").to_str().unwrap(),
        );
        let out = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("TMPDIR", &tmpbase)
            .output()
            .expect("sweep should execute");
        assert!(out.status.success());

        let stdout = String::from_utf8_lossy(&out.stdout);
        let (removed, _) =
            parse_worker_reap_metrics(&stdout).expect("sweep must print its metrics line");
        assert!(!stale.exists(), "the stale dir should be reaped");
        assert_eq!(
            removed, 1,
            "a dir matched by both passes must be counted once; stdout: {stdout}"
        );
    }

    #[test]
    fn combined_gc_commands_reject_unsafe_or_unbounded_roots() {
        for roots in [
            Vec::new(),
            vec!["/".to_string()],
            vec!["/tmp/cache/../source".to_string()],
            vec!["/tmp/cache/./source".to_string()],
            vec!["/tmp//cache".to_string()],
            vec!["/tmp/cache/".to_string()],
            vec!["/tmp/cache\tother".to_string()],
            vec!["/tmp/cache\n/other".to_string()],
            vec!["/tmp/cache".to_string(); MAX_DISCOVERY_ROOTS + 1],
            vec![format!("/tmp/{}", "a".repeat(4092))],
            vec![format!("/tmp/{}", "'".repeat(4092))],
        ] {
            assert!(enumerate_targets_command_for_roots(&roots).is_err());
            assert!(
                enumerate_targets_command_for_roots_with_reserve(&roots, SOURCE_CLAIM_REGISTRY)
                    .is_err()
            );
            assert!(
                worker_sweep_command_for_roots_under_pressure(
                    &roots,
                    60,
                    Some(MIN_POOLED_IDLE_MINUTES),
                    None,
                    0,
                    None,
                )
                .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn combined_inventory_streams_large_root_sets_without_losing_scope() {
        use std::process::Stdio;
        use std::time::Duration;

        let retained = posix_inventory_fixture().keep();
        let configured = retained.join("projects");
        let temporary = retained.join("worker-temp");
        let scratch = retained.join("inventory-scratch");
        for path in [&configured, &temporary, &scratch] {
            std::fs::create_dir_all(path).unwrap();
        }
        // A full recorded-root inventory plus a configured base exceeds the
        // inventory's own count limit and Linux's per-argument limit. Literal
        // shell syntax forces both layers of quoting to preserve every path.
        let mut roots = vec![configured.to_str().unwrap().to_owned()];
        for index in 0..crate::gc_roots::SOURCE_CLAIM_ROOTS_MAX_ROOTS {
            roots.push(format!(
                "{}/offroot/{index:04}-{}-'literal $HOME [x]'",
                retained.display(),
                "a".repeat(160),
            ));
        }
        assert!(roots.iter().map(String::len).sum::<usize>() > 128 * 1024);
        let inventory = serde_json::json!({
            "schema_version": crate::gc_roots::SOURCE_CLAIM_ROOTS_SCHEMA_VERSION,
            "roots": &roots[1..],
        })
        .to_string();
        assert!(inventory.len() <= crate::gc_roots::SOURCE_CLAIM_ROOTS_MAX_BYTES);
        assert!(crate::gc_roots::parse_source_claim_roots_inventory(&inventory).is_ok());
        let mut expected = std::collections::BTreeSet::new();
        for index in [0, 1, roots.len() / 2, roots.len() - 1] {
            let target = std::path::Path::new(&roots[index]).join(".rch-target");
            std::fs::create_dir_all(&target).unwrap();
            std::fs::write(target.join("sentinel"), b"preserved").unwrap();
            expected.insert(
                std::fs::canonicalize(target)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        let unrecorded = retained.join("offroot/unrecorded/.rch-target");
        std::fs::create_dir_all(&unrecorded).unwrap();
        std::fs::write(unrecorded.join("sentinel"), b"not in scan scope").unwrap();

        let worker = crate::WorkerConfig::default();
        let command = enumerate_targets_command_for_roots(&roots).unwrap();
        let prepared = crate::ssh::remote_shell_command(&worker, &command);
        assert_eq!(prepared.command, "sh -s");
        let input = prepared.stdin_script.unwrap();
        // Exercise the production SSH payload through a real POSIX shell,
        // concurrently writing stdin and draining output just as SshClient
        // does. No large program is passed as a process argument.
        let mut child = tokio::process::Command::new("sh")
            .arg("-s")
            .env("TMPDIR", &temporary)
            .env("RCH_GC_SCRATCH", &scratch)
            .env("RCH_WKR_BIN", retained.join("absent-worker"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let (written, output) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                crate::ssh::write_ssh_command_stdin(stdin, &input),
                child.wait_with_output(),
            )
        })
        .await
        .expect("complete GC inventory must finish within its deadline");
        written.unwrap();
        let output = output.unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        let reports = parse_scan_root_reports(&stdout);
        assert_eq!(reports.len(), roots.len(), "no root may be truncated");
        assert_eq!(
            reports
                .iter()
                .map(|report| report.requested.as_deref().unwrap())
                .collect::<Vec<_>>(),
            roots.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let entries = parse_target_entries(&stdout);
        assert_eq!(entries.len(), expected.len());
        assert_eq!(
            entries
                .into_iter()
                .map(|entry| entry.path)
                .collect::<std::collections::BTreeSet<_>>(),
            expected,
        );
        assert_eq!(stdout.matches("RCH_GC_GATES ").count(), 1);
        assert_eq!(stdout.matches("RCH_GC_ROOT tmp ").count(), 1);
        assert_eq!(
            std::fs::read(unrecorded.join("sentinel")).unwrap(),
            b"not in scan scope",
        );

        // The periodic reaper accepts the identical complete set and uses the
        // same bounded stdin transport, retaining its source/liveness gates.
        let sweep = worker_sweep_command_for_roots_under_pressure(
            &roots,
            60,
            Some(MIN_POOLED_IDLE_MINUTES),
            Some(1024),
            50,
            Some(1024),
        )
        .unwrap();
        let prepared = crate::ssh::remote_shell_command(&worker, &sweep);
        assert_eq!(prepared.command, "sh -s");
        assert!(prepared.stdin_script.is_some());

        // Removing the obsolete argv budget must not accept a valid prefix
        // when a later root fails validation.
        roots.push("/tmp/safe\n/outside".to_owned());
        assert!(enumerate_targets_command_for_roots(&roots).is_err());
        assert!(
            worker_sweep_command_for_roots_under_pressure(&roots, 60, None, None, 0, None).is_err()
        );
    }

    #[test]
    fn combined_scan_reports_keep_each_request_and_skip_separate() {
        let output = "RCH_GC_ROOT base /data/projects\n\
            RCH_GC_ROOT resolved /data/projects\n\
            RCH_GC_ROOT base /missing/source\n\
            RCH_GC_ROOT_SKIPPED /missing/source missing\n\
            RCH_GC_ROOT base /dp/project\n\
            RCH_GC_ROOT resolved /data/projects/project\n\
            RCH_GC_ROOT tmp /data/tmp\n\
            RCH_GC_ROOT tmp-other /ignored\n";
        let reports = parse_scan_root_reports(output);
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[0].requested.as_deref(), Some("/data/projects"));
        assert_eq!(reports[0].resolved.as_deref(), Some("/data/projects"));
        assert!(reports[0].skipped.is_none());
        assert_eq!(reports[1].requested.as_deref(), Some("/missing/source"));
        assert!(reports[1].resolved.is_none());
        assert_eq!(
            reports[1].skipped.as_deref(),
            Some("/missing/source missing")
        );
        assert_eq!(reports[2].requested.as_deref(), Some("/dp/project"));
        assert_eq!(
            reports[2].resolved.as_deref(),
            Some("/data/projects/project")
        );
        assert!(reports[2].skipped.is_none());
        assert!(
            reports
                .iter()
                .all(|report| report.temp_base.as_deref() == Some("/data/tmp"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn streamed_sweep_roots_require_the_complete_frame_before_discovery() {
        use std::process::Stdio;
        use std::time::Duration;

        let retained = posix_inventory_fixture().keep();
        let base = retained.join("offroot/project");
        let temporary = retained.join("worker-temp");
        let scratch = retained.join("inventory-scratch");
        let target = base.join(".rch-target");
        for path in [&target, &temporary, &scratch] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::write(target.join("sentinel"), b"preserved").unwrap();
        let base = base.to_str().unwrap();
        let missing = retained.join("missing");
        let missing = missing.to_str().unwrap();
        let program = worker_sweep_script(
            DiscoveryRoots::Stdin { count: 2 },
            60,
            Some(MIN_POOLED_IDLE_MINUTES),
            None,
            None,
            None,
            retained.join("claims-v1").to_str().unwrap(),
        );
        let complete = format!("{base}\n{missing}\n{DISCOVERY_ROOTS_COMPLETE}\n");
        for (case, input, valid) in [
            ("complete", complete.clone(), true),
            ("empty", String::new(), false),
            ("truncated root", format!("{base}\n"), false),
            ("no completion", format!("{base}\n{missing}\n"), false),
            (
                "short count",
                format!("{base}\n{DISCOVERY_ROOTS_COMPLETE}\n"),
                false,
            ),
            ("extra record", format!("{complete}{missing}\n"), false),
            (
                "foreign root",
                format!("relative\n{missing}\n{DISCOVERY_ROOTS_COMPLETE}\n"),
                false,
            ),
        ] {
            let mut child = tokio::process::Command::new("sh")
                .args(["-c", &program])
                .env("TMPDIR", &temporary)
                .env("RCH_GC_SCRATCH", &scratch)
                .env("RCH_WKR_BIN", retained.join("absent-worker"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            let (written, output) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(
                    crate::ssh::write_ssh_command_stdin(stdin, &input),
                    child.wait_with_output(),
                )
            })
            .await
            .expect("framed-root sweep must finish");
            written.unwrap();
            let output = output.unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert_eq!(
                output.status.success(),
                valid,
                "{case}: {stdout}\n{:?}",
                output.stderr
            );
            if valid {
                assert_eq!(parse_scan_root_reports(&stdout).len(), 2);
                assert_eq!(parse_worker_reap_metrics(&stdout), Some((0, 0)));
            } else {
                assert!(parse_scan_root_reports(&stdout).is_empty(), "{case}");
                assert!(parse_worker_reap_metrics(&stdout).is_none(), "{case}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("RCH_GC_DISCOVERY_INCOMPLETE")
                );
            }
            assert_eq!(
                std::fs::read(target.join("sentinel")).unwrap(),
                b"preserved"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn combined_inventory_finds_exact_off_root_targets_once_without_broadening() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let retained = tempfile::tempdir().unwrap().keep();
        let configured = retained.join("projects");
        let off_root = retained.join("private/tmp/session/scratchpad/project");
        let alias = retained.join("project-alias");
        let temporary = retained.join("worker-temp");
        let configured_pool = configured.join("repo/.rch-target-w-pool-configured");
        let off_root_pool = off_root.join(".rch-target-w-pool-scratch");
        let temporary_pool = temporary.join("rch/project/hash/.rch-target-w-pool-temp");
        let unrelated = retained.join("private/tmp/unrecorded/.rch-target-w-pool-other");
        let source = off_root.join("src");
        let nested_artifact = off_root_pool.join(".rch-target-w-pool-nested");
        for path in [
            &configured_pool,
            &off_root_pool,
            &temporary_pool,
            &unrelated,
            &source,
            &nested_artifact,
        ] {
            std::fs::create_dir_all(path).unwrap();
            std::fs::write(path.join("sentinel"), b"preserved").unwrap();
        }
        symlink(&off_root, &alias).unwrap();
        let roots: Vec<String> = [
            retained.join("missing"),
            configured.clone(),
            off_root.clone(),
            alias,
            temporary.clone(),
        ]
        .iter()
        .map(|path| path.to_str().unwrap().to_string())
        .collect();
        let command = enumerate_targets_command_for_roots(&roots).unwrap();
        let output = Command::new("sh")
            .args(["-c", &command])
            .env("TMPDIR", &temporary)
            .env("RCH_WKR_BIN", retained.join("absent-worker"))
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let entries = parse_target_entries(&stdout);
        let listed: std::collections::BTreeSet<_> =
            entries.iter().map(|entry| entry.path.clone()).collect();
        let expected: std::collections::BTreeSet<_> =
            [&configured_pool, &off_root_pool, &temporary_pool]
                .into_iter()
                .map(|path| {
                    std::fs::canonicalize(path)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string()
                })
                .collect();
        assert_eq!(listed, expected, "{stdout}");
        assert_eq!(entries.len(), 3, "aliases and temp overlap must dedup");
        assert_eq!(stdout.matches("RCH_GC_GATES ").count(), 1);
        assert_eq!(stdout.matches("RCH_GC_ROOT tmp ").count(), 1);
        let reports = parse_scan_root_reports(&stdout);
        assert_eq!(reports.len(), roots.len());
        assert!(reports[0].skipped.as_ref().unwrap().ends_with(" missing"));
        assert_eq!(reports[2].resolved, reports[3].resolved);
        for path in [unrelated, source, nested_artifact] {
            assert_eq!(std::fs::read(path.join("sentinel")).unwrap(), b"preserved");
        }
    }

    #[cfg(unix)]
    #[test]
    fn combined_inventory_preserves_nested_depth_and_literal_root_identity() {
        use std::os::unix::fs::symlink;
        use std::path::Path;
        use std::process::Command;

        let retained = posix_inventory_fixture().keep();
        let parent = retained.join("projects");
        let child = parent.join("repo");
        let alias = retained.join("alias");
        let temporary = retained.join("worker-temp");
        let literal = retained.join("build[12]*");
        let sibling = retained.join("build1-longer");
        // The first target is at depth nine from parent, eight from child.
        // Treating the literal root as a glob would match the earlier sibling.
        let deep = child.join("a/b/c/d/e/f/g/.rch-target-w-pool-deep");
        let common = child.join(".rch-target-w-pool-common");
        let special = literal.join(".rch-target-w-pool-literal");
        for path in [&deep, &common, &special, &sibling, &temporary] {
            std::fs::create_dir_all(path).unwrap();
        }
        symlink(&child, &alias).unwrap();
        let roots = [&parent, &sibling, &literal, &child, &alias]
            .map(|path| path.to_str().unwrap().to_owned());
        let script = retained.join("inventory.sh");
        std::fs::write(
            &script,
            enumerate_targets_command_for_roots(&roots).unwrap(),
        )
        .unwrap();
        let output = Command::new("sh")
            .arg(&script)
            .env("TMPDIR", &temporary)
            .env("RCH_WKR_BIN", retained.join("absent-worker"))
            .env("__gc_seen", format!("\n{}\n", literal.display()))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let reports = parse_scan_root_reports(&stdout);
        assert_eq!(reports.len(), roots.len());
        assert_eq!(reports[3].resolved, reports[4].resolved);
        let entries = parse_target_entries(&stdout);
        assert_eq!(entries.len(), 3, "{stdout}");
        for path in [deep, common, special] {
            let expected = path.canonicalize().unwrap();
            assert!(
                entries
                    .iter()
                    .any(|entry| Path::new(&entry.path) == expected),
                "{stdout}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn combined_inventory_includes_an_exact_registered_managed_target_root() {
        use std::process::Command;

        let retained = tempfile::tempdir().unwrap().keep();
        let configured = retained.join("projects");
        let temporary = retained.join("worker-temp");
        let target = retained.join("off-root/.rch-target-w-pool-direct");
        let nested = target.join(".rch-target-w-pool-nested");
        for directory in [&configured, &temporary, &nested] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::write(target.join("artifact.o"), b"preserved").unwrap();

        // Source-authority records contain exact auxiliary target pools as
        // well as source mirrors. Discovery must inspect the root itself when
        // its name is managed; excluding depth zero would hide these pools.
        // This remains only inventory: the usual live-process, source-claim
        // and idle checks separately decide whether a target can be removed.
        let mut roots = crate::gc_roots::derive_gc_roots(
            &crate::remediation_config::PooledTargetConfig {
                remote_base: configured.to_str().unwrap().to_string(),
                ..Default::default()
            },
            &[],
        );
        roots
            .extend_source_claim_roots(&crate::gc_roots::SourceClaimRootsInventory {
                schema_version: crate::gc_roots::SOURCE_CLAIM_ROOTS_SCHEMA_VERSION,
                roots: vec![target.to_str().unwrap().to_string()],
            })
            .unwrap();
        let command = enumerate_targets_command_for_roots(&roots.scan_bases()).unwrap();
        let output = Command::new("sh")
            .args(["-c", &command])
            .env("TMPDIR", &temporary)
            .env("RCH_WKR_BIN", retained.join("absent-worker"))
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let entries = parse_target_entries(&stdout);
        assert_eq!(entries.len(), 1, "{stdout}");
        assert_eq!(
            entries[0].path,
            std::fs::canonicalize(&target).unwrap().to_str().unwrap()
        );
        assert!(
            nested.is_dir(),
            "managed target discovery must prune its contents"
        );
        assert_eq!(
            std::fs::read(target.join("artifact.o")).unwrap(),
            b"preserved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn combined_sweep_keeps_independent_roots_under_their_individual_cap() {
        use std::process::Command;

        let retained = tempfile::tempdir().unwrap().keep();
        let temporary = retained.join("worker-temp");
        std::fs::create_dir(&temporary).unwrap();
        let roots = [retained.join("first"), retained.join("second")];
        let targets = roots
            .iter()
            .map(|root| root.join("project/.rch-target-w-pool-cache"))
            .collect::<Vec<_>>();
        let mut sizes = Vec::new();
        for target in &targets {
            std::fs::create_dir_all(target).unwrap();
            std::fs::write(target.join("artifact.o"), vec![b'x'; 80 * 1024]).unwrap();
            let output = Command::new("du").arg("-sk").arg(target).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            sizes.push(
                String::from_utf8(output.stdout)
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap(),
            );
        }
        let budget = sizes.iter().copied().max().unwrap() + 1;
        assert!(sizes.iter().sum::<u64>() > budget);
        let bases = roots
            .iter()
            .map(|root| root.to_str().unwrap())
            .collect::<Vec<_>>();
        let command = worker_sweep_script(
            DiscoveryRoots::Inline(&bases),
            60,
            None,
            Some(budget),
            None,
            None,
            retained.join("claims-v1").to_str().unwrap(),
        );
        let output = Command::new("sh")
            .args(["-c", &command])
            .env("TMPDIR", &temporary)
            .env("RCH_WKR_BIN", retained.join("absent-worker"))
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(parse_worker_reap_metrics(&stdout), Some((0, 0)));
        assert!(
            !stdout.contains("RCH_REAP_CAP initial"),
            "separate root budgets must not turn into one shared budget: {stdout}"
        );
        assert_eq!(stdout.matches("RCH_GC_GATES ").count(), 1);
        for target in targets {
            assert!(target.join("artifact.o").is_file());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_sweep_measures_a_shared_cache_once_and_still_applies_each_budget() {
        // An older worker refuses the request, so the sweep runs `du` itself.
        check_a_sweep_measures_a_shared_cache_once("exit 74");
        check_a_sweep_measures_a_shared_cache_once("tee -a \"$LOG\" | \"$WORKER\" \"$@\"; exit");
    }

    #[cfg(unix)]
    fn check_a_sweep_measures_a_shared_cache_once(sizes: &str) {
        use std::process::Command;

        let fixture = posix_inventory_fixture();
        let base = fixture.path().canonicalize().unwrap();
        let temporary = base.join("worker temp");
        let log = base.join("measured");
        let roots: Vec<_> = (0..12).map(|n| base.join(format!("root-{n}"))).collect();
        for root in &roots {
            std::fs::create_dir(root).unwrap();
        }
        let shared: Vec<_> = (0..3)
            .map(|n| temporary.join(format!("offroot/{n}/.rch-target-w-pool-{n}")))
            .collect();
        let own = roots[5].join("project/.rch-target-w-pool-own");
        let caches: Vec<_> = shared.iter().chain([&own]).collect();
        let mut kilobytes = 0;
        for (index, cache) in caches.iter().enumerate() {
            std::fs::create_dir_all(cache).unwrap();
            std::fs::write(cache.join("artifact.o"), vec![b'x'; 80 * 1024]).unwrap();
            let aged = Command::new("find")
                .arg(cache)
                .args(["-exec", "touch", "-t", &format!("201{index}01010000")])
                .args(["{}", "+"])
                .status()
                .unwrap();
            assert!(aged.success());
            let output = Command::new("du").arg("-sk").arg(cache).output().unwrap();
            let output = String::from_utf8(output.stdout).unwrap();
            kilobytes += output
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap();
        }
        let worker = base.join("rch-wkr");
        let run_sizes = |sizes: &str| {
            let program = format!(
                "#!/bin/sh\nif [ \"$2\" = sizes ]; then {sizes}; fi\nexec \"$WORKER\" \"$@\"\n"
            );
            crate::testing::write_program(&worker, program, 0o755);
        };
        run_sizes(sizes);
        let sweep = |roots: &[&str], cap, permille| {
            let command = worker_sweep_script(
                DiscoveryRoots::Inline(roots),
                60,
                None,
                cap,
                permille,
                None,
                base.join("claims-v1").to_str().unwrap(),
            );
            let output = Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "du() {{ printf '%s\\n' \"$2\" >> '{}'; command du \"$@\"; }}; {command}",
                    log.display()
                ))
                .env("TMPDIR", &temporary)
                .env("RCH_WKR_BIN", &worker)
                .env("WORKER", crate::testing::worker_binary())
                .env("LOG", &log)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let all: Vec<_> = roots.iter().map(|root| root.to_str().unwrap()).collect();

        // Far over the budget, but the worker measured nothing in time.
        run_sizes("echo RCH_REAP_UNMEASURED folders=4 >&2; exit 0");
        let stdout = sweep(&all, Some(1), None);
        assert!(
            stdout.contains("\nRCH_REAP_UNMEASURED folders=4\n"),
            "{stdout}"
        );
        assert!(caches.iter().all(|cache| cache.exists()), "{stdout}");
        assert!(!log.exists(), "{stdout}");
        run_sizes(sizes);

        // The shared caches fit the budget. Together with its own cache, only
        // root-5 exceeds it, by less than the oldest shared one.
        let stdout = sweep(&all, Some(kilobytes - 1), None);
        let mut measured: Vec<_> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(std::path::PathBuf::from)
            .collect();
        measured.sort();
        let mut expected: Vec<_> = caches.iter().map(|path| path.to_path_buf()).collect();
        expected.sort();
        assert_eq!(measured, expected, "{stdout}");
        assert_eq!(
            stdout.matches("RCH_REAP_CAP initial").count(),
            1,
            "{stdout}"
        );
        if !(stdout.contains("RCH_GC_GATES handles=1") && stdout.contains(" procs=1")) {
            return; // no usable liveness gates here; nothing may be removed
        }
        let removed = |stdout: &str| -> Vec<(String, std::path::PathBuf)> {
            parse_reap_events(stdout)
                .into_iter()
                .map(|event| (event.trigger, event.path.into()))
                .collect()
        };
        assert_eq!(
            removed(&stdout),
            [("cap".to_owned(), shared[0].clone())],
            "{stdout}"
        );

        // Roots that only share the temp base still collect it under pressure,
        // in one visit instead of one per root.
        let stdout = sweep(&all[..5], None, Some(1000));
        assert_eq!(
            stdout.matches("RCH_REAP_PRESSURE start").count(),
            1,
            "{stdout}"
        );
        assert_eq!(
            removed(&stdout),
            [
                ("pressure".to_owned(), shared[1].clone()),
                ("pressure".to_owned(), shared[2].clone())
            ],
            "{stdout}"
        );
        assert!(own.join("artifact.o").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn combined_inventory_does_not_trim_a_physical_alias_into_another_root() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        // Under RCH this TMPDIR lies inside a worker root that every
        // stale-target sweep scans, and workers with an older rch-wkr fail the
        // whole sweep on the pool-named directory below "physical\n" (the
        // bd-b9rjs trap). Nest the fixture deeper than either walk reaches and
        // remove it when the test ends.
        let fixture = tempfile::tempdir().unwrap();
        let retained = (0..8u32.max(TMPBASE_MAXDEPTH))
            .fold(fixture.path().to_owned(), |parent, _| parent.join("d"));
        std::fs::create_dir_all(&retained).unwrap();
        let ordinary = retained.join("physical");
        let with_newline = retained.join("physical\n");
        let alias = retained.join("alias");
        let temporary = retained.join("worker-temp");
        for root in [&ordinary, &with_newline] {
            let target = root.join(".rch-target-w-pool-cache");
            std::fs::create_dir_all(&target).unwrap();
            std::fs::write(target.join("sentinel"), b"preserved").unwrap();
        }
        std::fs::create_dir(&temporary).unwrap();
        symlink(&with_newline, &alias).unwrap();
        let command =
            enumerate_targets_command_for_roots(&[alias.to_str().unwrap().to_string()]).unwrap();
        let output = Command::new("sh")
            .args(["-c", &command])
            .env("TMPDIR", &temporary)
            .env("RCH_WKR_BIN", retained.join("absent-worker"))
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Since 40d410c8 a resolved root containing a newline aborts the whole
        // discovery instead of being trimmed into its sibling and inventoried.
        assert!(!output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stderr.contains("RCH_GC_DISCOVERY_INCOMPLETE"),
            "{stdout}\n{stderr}"
        );
        assert!(!stdout.contains("RCH_GC_ROOT resolved"), "{stdout}");
        assert!(parse_target_entries(&stdout).is_empty(), "{stdout}");
        for root in [ordinary, with_newline] {
            assert_eq!(
                std::fs::read(root.join(".rch-target-w-pool-cache/sentinel")).unwrap(),
                b"preserved"
            );
        }
    }

    #[test]
    fn parse_worker_reap_metrics_roundtrips() {
        let out = "noise\nRCH_WORKER_REAP_METRICS removed=3 freed_kb=204800\n";
        assert_eq!(parse_worker_reap_metrics(out), Some((3, 204_800)));
        assert!(parse_worker_reap_metrics("no metrics here").is_none());
    }

    #[test]
    fn retained_source_sweep_needs_a_safe_base_and_complete_totals() {
        for base in ["", "/", "/data", "relative/rch", "/data/../rch"] {
            assert!(retained_source_retirement_command(base).is_err(), "{base}");
        }
        let line = "RCH_RETAINED_SOURCES seen=9 removed=2 freed_kb=4096 young=3 held=1 \
                    claimed=1 busy=1 unknown=1 failed=0 stopped=time shared=2 shared_kb=512 \
                    sharing=no";
        assert_eq!(
            parse_retained_source_sweep(&format!("RCH_REAP_RM 1 retained-source /a\n{line}\n")),
            Some(RetainedSourceSweep {
                seen: 9,
                removed: 2,
                freed_kb: 4096,
                young: 3,
                held: 1,
                claimed: 1,
                busy: 1,
                unknown: 1,
                failed: 0,
                stopped: "time".into(),
                shared: 2,
                shared_kb: 512,
                sharing: "no".into(),
            })
        );
        for cut in ["", "RCH_REAP_RM 1 retained-source /a", &line[..60]] {
            assert_eq!(parse_retained_source_sweep(cut), None, "{cut:?}");
        }
    }

    #[test]
    fn parse_target_entries_parses_and_skips_garbage() {
        let out = "RCH_TARGET_ENTRY 1754700000 1024 /data/tmp/rch_target_old\n\
                   garbage line\n\
                   RCH_TARGET_ENTRY notanum 5 /x\n\
                   RCH_TARGET_ENTRY 1754700001 2048 /data/projects/repo/.rch-target-css-pool-abc\n";
        let entries = parse_target_entries(out);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "/data/tmp/rch_target_old");
        assert_eq!(entries[0].kb, 1024);
        assert!(!entries[0].is_pooled());
        assert!(entries[1].is_pooled());
    }

    #[test]
    fn reap_events_are_emitted_per_pass_and_parse_back() {
        // Each pass tags its removals so any deletion is attributable.
        let cmd = worker_sweep_command("/data/projects", 720, Some(168 * 60), Some(1024));
        assert!(cmd.contains("RCH_REAP_RM %s ttl %s"));
        assert!(cmd.contains("RCH_REAP_RM %s pooled-ttl %s"));
        assert!(cmd.contains("RCH_REAP_RM %s cap %s"));

        let out = "RCH_REAP_RM 2048 ttl /data/projects/r/.rch-target-w-job-1\n\
                   RCH_REAP_RM 512 cap /data/projects/r/.rch-target-w-pool-x\n\
                   RCH_WORKER_REAP_METRICS removed=2 freed_kb=2560\n";
        let events = parse_reap_events(out);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].trigger, "ttl");
        assert_eq!(events[1].kb, 512);
        assert_eq!(events[1].trigger, "cap");
        // Untagged bodies (the orchestrator hook path) emit no events.
        let hook_body = reap_loop_body(720, None, "", "");
        assert!(!hook_body.contains("RCH_REAP_RM"));
    }

    #[test]
    fn rm_failures_are_captured_in_tagged_contexts_only() {
        // Tagged sweep bodies capture rm stderr into an ERR event…
        let tagged = reap_loop_body_with_event(720, None, "removed", "freed_kb", Some("ttl"));
        assert!(tagged.contains("RCH_REAP_ERR_V2 %s %s %s %s"));
        assert!(!tagged.contains("rm -rf -- \"$d\" 2>/dev/null"));
        // …while the untagged hook body keeps its historical silent shape.
        let untagged = reap_loop_body(720, None, "removed", "freed_kb");
        assert!(!untagged.contains("RCH_REAP_ERR"));
        assert!(untagged.contains("rm -rf -- \"$d\" 2>/dev/null"));

        // The cap pass captures failures and accounts totals.
        let cmd = worker_sweep_command("/data/projects", 720, None, Some(1024));
        assert!(cmd.contains("RCH_REAP_ERR_V2 %s %s %s %s"));
        assert!(cmd.contains("RCH_REAP_CAP initial_kb=%s cap_kb=1024"));
        assert!(cmd.contains("RCH_REAP_CAP final_kb=%s"));
        // Cap skips now speak the parseable `RCH_GC_SKIP <trigger> <reason>
        // <path>` shape the gc surfaces read back, and carry the gate reason.
        assert!(cmd.contains("printf 'RCH_GC_SKIP %s active %s\\n' cap \"$d\""));
        assert!(cmd.contains("RCH_GC_SKIP cap gate %s"));
    }

    #[test]
    fn parse_reap_errors_reads_trigger_path_and_message() {
        let path = "/data/projects/r/.rch-target-w-pool-x";
        let out = format!(
            "RCH_REAP_RM 5 ttl /data/projects/r/.rch-target-w-job-1\n\
                   RCH_REAP_ERR_V2 cap {} {path} rm: cannot remove 'x': Permission denied\n\
                   garbage\n",
            path.len()
        );
        let errors = parse_reap_errors(&out);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].trigger, "cap");
        assert_eq!(errors[0].path, "/data/projects/r/.rch-target-w-pool-x");
        assert!(errors[0].message.contains("Permission denied"));
    }

    #[cfg(unix)]
    #[test]
    fn literal_error_records_are_byte_framed_and_read_only() {
        let path = r#"/tmp/é :: ' " $HOME \t/.rch-target-w-pool-key "#;
        let message = format!("cannot remove {path} :: permission denied");
        let script = format!("d=$1; __rmerr=$2; {}", reap_error_event("cap"));
        assert!(!script.contains("rm -"));
        let output = std::process::Command::new("sh")
            .args(["-c", &script, "literal-error", path, &message])
            .env("LC_ALL", "C.UTF-8")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let errors = parse_reap_errors(&String::from_utf8(output.stdout).unwrap());
        assert_eq!(
            errors,
            [ReapError {
                trigger: "cap".into(),
                path: path.into(),
                message
            }]
        );
        for malformed in [
            "RCH_REAP_ERR_V2 cap 100 /tmp/short message",
            "RCH_REAP_ERR_V2 cap 0  message",
            "RCH_REAP_ERR_V2 cap 1 éx message",
            "RCH_REAP_ERR_V2 cap 2 /xmissing-separator",
            "RCH_REAP_ERR_V2 cap invalid /tmp/path message",
        ] {
            assert!(parse_reap_errors(malformed).is_empty(), "{malformed}");
        }
    }

    #[test]
    fn literal_path_reports_never_trim_trailing_spaces() {
        let path = r#"/tmp/it's "quoted" $HOME \t *?[root]/.rch-target-w-pool-key "#;
        let output = format!(
            "RCH_REAP_RM 12 cap {path}\n\
             RCH_GC_SKIP cap gate {path}\n\
             RCH_TARGET_ENTRY 1000000000 12 free held {path}\n\
             RCH_TARGET_ENTRY 1000000000 12 {path}\n\
             RCH_GC_ROOT base {path}\n\
             RCH_GC_ROOT resolved {path}\n\
             RCH_GC_ROOT tmp {path}\n\
             RCH_GC_CLAIM keep open-handle 600 abc {path}\n"
        );
        assert_eq!(parse_reap_events(&output)[0].path, path);
        assert_eq!(parse_gc_skips(&output)[0].path, path);
        let entries = parse_target_entries(&output);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|entry| entry.path == path));
        let report = parse_scan_roots(&output);
        assert_eq!(report.requested.as_deref(), Some(path));
        assert_eq!(report.resolved.as_deref(), Some(path));
        assert_eq!(report.temp_base.as_deref(), Some(path));
        assert_eq!(parse_gc_claim_reports(&output).1[0].path, path);
    }

    #[cfg(unix)]
    #[test]
    fn retained_source_trees_census_reports_claimed_and_unclaimed_without_deleting() {
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("Build Disk's $(printf unexpected) $HOME");
        assert!(
            retained_source_trees_census_command("/data/tmp/rch", &["/data/../tmp".into()])
                .contains("skipped-invalid")
        );
        let registry = tmp.path().join("claims-v1");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&registry).unwrap();

        let unclaimed = base.join("source-content-pair-aaaa1111.retained-101-deadbeef");
        std::fs::create_dir_all(&unclaimed).unwrap();
        std::fs::write(unclaimed.join(".rch-retention-v1"), b"retained\n").unwrap();
        std::fs::write(unclaimed.join("payload.bin"), vec![b'x'; 4096]).unwrap();

        let claimed = base.join("source-content-pair-bbbb2222.retained-202-cafef00d");
        std::fs::create_dir_all(&claimed).unwrap();
        std::fs::write(claimed.join(".rch-retention-v1"), b"retained\n").unwrap();
        std::fs::write(
            registry.join("202-cafef00d.0123456789abcdef.claim"),
            format!("{}\n", claimed.display()),
        )
        .unwrap();

        let cmd = retained_census_script(
            base.to_str().unwrap(),
            &[
                tmp.path().join("absent").display().to_string(),
                base.display().to_string(),
                tmp.path().join("also absent").display().to_string(),
            ],
            registry.to_str().unwrap(),
        );
        assert!(
            !cmd.contains("rm ") && !cmd.contains("rmdir") && !cmd.contains("-delete"),
            "retained source census must be strictly read-only: {cmd}"
        );

        let out = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .output()
            .expect("retained source census should execute");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (status, reports) = parse_retained_source_reports(&stdout);
        assert_eq!(status.as_deref(), Some("ok"));
        assert_eq!(reports.len(), 2, "stdout: {stdout}");

        let unclaimed_canon = std::fs::canonicalize(&unclaimed).unwrap();
        let claimed_canon = std::fs::canonicalize(&claimed).unwrap();
        let unclaimed_entry = reports
            .iter()
            .find(|r| std::path::Path::new(&r.path) == unclaimed_canon)
            .expect("unclaimed entry present");
        assert_eq!(unclaimed_entry.verdict, "unclaimed-preview");
        assert_eq!(unclaimed_entry.reason, "retention-v1");
        assert!(unclaimed_entry.kb > 0);

        let claimed_entry = reports
            .iter()
            .find(|r| std::path::Path::new(&r.path) == claimed_canon)
            .expect("claimed entry present");
        assert_eq!(claimed_entry.verdict, "keep");
        assert_eq!(claimed_entry.reason, "active-claim");

        // Both directories must still exist intact after the census.
        assert!(unclaimed.exists());
        assert!(claimed.exists());
    }

    /// bd-dn484: the report looked only for `source-content-pair-*` directly
    /// below the base, where 24 of 311 copies were.
    #[cfg(unix)]
    #[test]
    fn retained_source_census_looks_wherever_the_removal_looks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (staging, other) = (root.join("staging"), root.join("other"));
        let registry = root.join("claims-v1");
        std::fs::create_dir_all(&registry).unwrap();
        let id = |digit: &str| digit.repeat(32);
        let copy = |path: std::path::PathBuf| {
            std::fs::create_dir_all(&path).unwrap();
            path
        };
        let pair = format!("source-content-pair-{}.retained-", id("a"));
        let paired = format!("paired-{}.retained-", id("b"));

        let direct = copy(staging.join(format!("{pair}{}", id("1"))));
        let below_project = copy(staging.join(format!("project/{paired}{}", id("2"))));
        let claimed = copy(staging.join(format!("project/{paired}{}", id("3"))));
        let short_key = format!("{}.retained-{}", "c".repeat(16), id("4"));
        let off_root = copy(staging.join("offroot/hash").join(short_key));
        let elsewhere = copy(other.join(format!("{pair}{}", id("5"))));
        // Neither is a finished copy: a folder of the project's own, and one
        // below a base in which nobody stages builds.
        copy(staging.join("project/notes.retained-forever"));
        copy(other.join(format!("project/{paired}{}", id("6"))));

        // Two copies share 4 MiB, as they do once a sweep has linked them.
        std::fs::write(direct.join("shared"), vec![b'x'; 4 << 20]).unwrap();
        std::fs::hard_link(direct.join("shared"), below_project.join("shared")).unwrap();
        // One claim names the path only, its file has another job's identity.
        // The other one has the identity, but names another path.
        for (name, path) in [
            (format!("{}.0.claim", id("9")), &claimed),
            (format!("{}.0.pending", id("4")), &registry),
        ] {
            std::fs::write(registry.join(name), format!("{}\n", path.display())).unwrap();
        }

        let base = |path: &std::path::Path| path.to_str().unwrap().to_string();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(retained_census_script(
                &base(&staging),
                &[base(&staging), base(&other)],
                registry.to_str().unwrap(),
            ))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let (status, reports) = parse_retained_source_reports(&stdout);
        assert_eq!(status.as_deref(), Some("ok"), "{output:?}");

        let mut found: Vec<_> = reports
            .iter()
            .map(|report| (report.path.clone(), report.verdict.as_str()))
            .collect();
        found.sort_unstable();
        let mut expected = vec![
            (base(&direct), "unclaimed-preview"),
            (base(&below_project), "unclaimed-preview"),
            (base(&claimed), "keep"),
            (base(&off_root), "keep"),
            (base(&elsewhere), "unclaimed-preview"),
        ];
        expected.sort_unstable();
        assert_eq!(found, expected, "{stdout}");

        let total: u64 = reports.iter().map(|report| report.kb).sum();
        assert!(
            (4096..8192).contains(&total),
            "counted twice or not at all: {stdout}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn enumerate_metadata_distinguishes_recent_and_expired_pools_and_bsd_fallback() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("projects");
        let tmpbase = tmp.path().join("scratch");
        std::fs::create_dir_all(&tmpbase).unwrap();

        let recent_pool = base
            .join("frankensonos")
            .join(".rch-target-mminiold-pool-recent");
        let expired_pool = base
            .join("frankensonos")
            .join(".rch-target-mminiold-pool-expired");
        std::fs::create_dir_all(recent_pool.join("nested")).unwrap();
        std::fs::create_dir_all(expired_pool.join("nested")).unwrap();

        let recent_file = recent_pool.join("nested/artifact.rlib");
        let expired_file = expired_pool.join("nested/artifact.rlib");
        std::fs::write(&recent_file, vec![b'r'; 6 * 1024]).unwrap();
        std::fs::write(&expired_file, vec![b'e'; 10 * 1024]).unwrap();

        let now = SystemTime::now();
        let now_unix = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        // 5.04 days old (435,872 seconds), strictly below the 168h (604,800s) pooled window.
        let recent_mtime = now - Duration::from_secs(435_872);
        let older_mtime = now - Duration::from_secs(8 * DAY);
        for (root, nested, file, mtime) in [
            (
                &recent_pool,
                recent_pool.join("nested"),
                &recent_file,
                recent_mtime,
            ),
            (
                &expired_pool,
                expired_pool.join("nested"),
                &expired_file,
                older_mtime,
            ),
        ] {
            std::fs::File::open(file)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
            std::fs::File::open(nested)
                .unwrap()
                .set_modified(older_mtime)
                .unwrap();
            std::fs::File::open(root)
                .unwrap()
                .set_modified(older_mtime)
                .unwrap();
        }

        // 1. Native enumeration pass:
        let cmd = enumerate_targets_command(base.to_str().unwrap());
        let out = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("TMPDIR", &tmpbase)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let entries = parse_target_entries(&String::from_utf8_lossy(&out.stdout));
        let recent_entry = entries
            .iter()
            .find(|e| e.path.ends_with(".rch-target-mminiold-pool-recent"))
            .expect("recent pool enumerated");
        let expired_entry = entries
            .iter()
            .find(|e| e.path.ends_with(".rch-target-mminiold-pool-expired"))
            .expect("expired pool enumerated");
        assert!(recent_entry.kb >= 6);
        assert!(expired_entry.kb >= 10);

        let mut recent_eval = recent_entry.clone();
        recent_eval.open_handles = GateEvidence::Free;
        recent_eval.live_process = GateEvidence::Free;
        let mut expired_eval = expired_entry.clone();
        expired_eval.open_handles = GateEvidence::Free;
        expired_eval.live_process = GateEvidence::Free;

        assert!(
            matches!(
                evaluate_gc_candidate(&recent_eval, now_unix, &policy()),
                GcVerdict::Keep(GcKeepReason::TooYoung { .. })
            ),
            "5.04-day-old pooled target must be kept under 168h retention: {recent_eval:?}"
        );
        assert_eq!(
            evaluate_gc_candidate(&expired_eval, now_unix, &policy()),
            GcVerdict::Collect,
            "8-day-old pooled target must be collectible under 168h retention: {expired_eval:?}"
        );

        // 2. BSD fallback (`find` lacks `-printf`, `stat -f '%m %z'` used) and >32-bit KiB:
        let shim_bin = tmp.path().join("bsd-shims");
        std::fs::create_dir_all(&shim_bin).unwrap();
        let find_shim = shim_bin.join("find");
        std::fs::write(
            &find_shim,
            "#!/bin/sh\nfor arg in \"$@\"; do [ \"$arg\" = \"-printf\" ] && exit 1; done\nfor real in /usr/bin/find /bin/find; do [ -x \"$real\" ] && exec \"$real\" \"$@\"; done\nexit 127\n",
        )
        .unwrap();
        std::fs::set_permissions(&find_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let gfind_shim = shim_bin.join("gfind");
        std::fs::write(&gfind_shim, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&gfind_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let stat_shim = shim_bin.join("stat");
        std::fs::write(
            &stat_shim,
            "#!/bin/sh\nif [ \"$1\" = \"-f\" ] && [ \"$2\" = \"%m %z\" ]; then\n  shift 2\n  for real in /usr/bin/stat /bin/stat; do\n    if [ -x \"$real\" ]; then\n      if \"$real\" -c '%Y %s' \"$1\" >/dev/null 2>&1; then exec \"$real\" -c '%Y %s' \"$@\"; else exec \"$real\" -f '%m %z' \"$@\"; fi\n    fi\n  done\nfi\nfor real in /usr/bin/stat /bin/stat; do [ -x \"$real\" ] && exec \"$real\" \"$@\"; done\nexit 127\n",
        )
        .unwrap();
        std::fs::set_permissions(&stat_shim, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bsd_script = format!("{ENUMERATE_METADATA_FRAGMENT}\n__gc_enumerate_metadata \"$1\"");
        let bsd_recent = Command::new("sh")
            .args(["-c", &bsd_script, "bsd-meta"])
            .arg(&recent_pool)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    shim_bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .unwrap();
        assert!(bsd_recent.status.success(), "{bsd_recent:?}");
        let bsd_tokens: Vec<u64> = String::from_utf8_lossy(&bsd_recent.stdout)
            .split_whitespace()
            .map(|tok| tok.parse::<u64>().unwrap())
            .collect();
        assert_eq!(bsd_tokens.len(), 2);
        assert_eq!(bsd_tokens[0], recent_entry.newest_mtime_unix);
        assert!(bsd_tokens[1] >= 6);
    }

    #[cfg(unix)]
    #[test]
    fn enumerate_metadata_refuses_partial_empty_and_malformed_observations() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        // Rust parser and evaluator refuse zero/epoch timestamps:
        assert!(
            parse_target_entries("RCH_TARGET_ENTRY 0 4096 free free /data/p/.rch-target\n")
                .is_empty()
        );
        let zero_entry = RemoteTargetEntry {
            newest_mtime_unix: 0,
            kb: 4096,
            path: POOL.to_string(),
            open_handles: GateEvidence::Free,
            live_process: GateEvidence::Free,
        };
        assert_eq!(
            evaluate_gc_candidate(&zero_entry, NOW, &policy()),
            GcVerdict::Keep(GcKeepReason::GateUnavailable("mtime"))
        );

        let tmp = tempfile::tempdir().unwrap();
        let pool = tmp.path().join(".rch-target-w1-pool-abc");
        std::fs::create_dir_all(&pool).unwrap();
        std::fs::write(pool.join("artifact.o"), b"xxxx").unwrap();

        let script = format!("{ENUMERATE_METADATA_FRAGMENT}\n__gc_enumerate_metadata \"$1\"");

        // Missing directory fails closed:
        let missing = Command::new("sh")
            .args(["-c", &script, "meta-missing"])
            .arg(tmp.path().join("does-not-exist"))
            .output()
            .unwrap();
        assert!(!missing.status.success());

        // Partial `find` failure (prints one valid row then exits 1) fails closed:
        let shim_bin = tmp.path().join("fail-shims");
        std::fs::create_dir_all(&shim_bin).unwrap();
        let find_shim = shim_bin.join("find");
        std::fs::write(
            &find_shim,
            "#!/bin/sh\nif [ \"$2\" = \"-maxdepth\" ]; then exit 0; fi\nprintf '1800000000 4096\\n'\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&find_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let partial = Command::new("sh")
            .args(["-c", &script, "meta-partial"])
            .arg(&pool)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    shim_bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .unwrap();
        assert!(
            !partial.status.success(),
            "partial find failure must not emit metadata: {partial:?}"
        );
        assert!(partial.stdout.is_empty());
    }
}
