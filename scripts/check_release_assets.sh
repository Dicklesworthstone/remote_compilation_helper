#!/usr/bin/env bash
#
# check_release_assets.sh — release-asset-completeness gate (rch#23 / #25 prevention).
#
# A release is only useful if a user on each supported platform can actually
# install/self-update from it. rch v1.0.43 became uninstallable on linux-x86_64
# because the published assets didn't include an archive the installer/updater
# could resolve for that platform (GitHub issue #23) — and the breakage was found
# by users, not CI. The failure mode is silent: a build/upload can drop a whole
# platform, or a release cut via the dsr fallback can omit one (see the
# "dsr drops linux archives" operational note), and nothing flags it.
#
# Check the bytes of every published candidate. The installer and updater
# can prefer different targets, and neither retries a bad checksum with a
# lower priority archive. Use the installer checksum parser for both modes.
#
# Run it two ways:
#
#   1. Against the staged artifacts directory, BEFORE the GitHub Release is
#      created, so an incomplete release is never published:
#
#          scripts/check_release_assets.sh --dir artifacts --tag v1.2.3
#
#   2. Against the live published release (belt-and-suspenders — also works for
#      dsr-cut releases and catches the upload action dropping a file):
#
#          scripts/check_release_assets.sh --gh-release v1.2.3
#      (needs `gh` + GH_TOKEN/GITHUB_TOKEN; auto-detects the repo, or pass --repo)
#
# A `--self-test` mode fabricates synthetic fixtures and proves the gate fails on
# a fully-absent required platform / a missing checksum, accepts an alias-named
# archive as equivalent to the triple, and tolerates absent optional platforms —
# so it can run in ordinary CI and can never silently degrade into a no-op.
#
# Required core platforms follow packaging/dsr-split-profile.toml. The name sets
# track current_release_targets() in rch/src/update/types.rs — keep them in sync.
# Override with RCH_REQUIRED_PLATFORMS / RCH_OPTIONAL_PLATFORMS (space-separated
# "<label>|<ext>|<name1>,<name2>,..." entries).
#
set -euo pipefail

# --- canonical platform sets -----------------------------------------------------
# Each entry: "<label>|<archive-ext>|<accepted-name-1>,<accepted-name-2>,...".
# Each required platform must publish a tagged core archive.

DEFAULT_REQUIRED_PLATFORMS=(
    "linux-x86_64|tar.gz|x86_64-unknown-linux-gnu,x86_64-unknown-linux-musl,linux-x86_64"
    "linux-aarch64|tar.gz|aarch64-unknown-linux-gnu,linux-aarch64"
    "macos-aarch64|tar.gz|aarch64-apple-darwin,darwin-aarch64"
)
# Best-effort platforms (built when a runner is available; absence → warn, never fail).
DEFAULT_OPTIONAL_PLATFORMS=(
    "macos-x86_64|tar.gz|x86_64-apple-darwin,darwin-x86_64"
    "windows-x86_64|zip|x86_64-pc-windows-msvc,windows-x86_64"
)

read_platforms() {
    # $1 = "1" if the override env var is SET (even to empty); $2 = its value;
    # $3.. = default entries. A set-but-empty override means "no platforms";
    # an unset override falls back to the defaults.
    local is_set="$1" override="$2"; shift 2
    if [[ "$is_set" == "1" ]]; then
        # entries separated by whitespace (newline-friendly via tr)
        tr ' ' '\n' <<<"$override" | while IFS= read -r e; do
            [[ -n "$e" ]] && printf '%s\n' "$e"
        done
    else
        printf '%s\n' "$@"
    fi
}

usage() {
    cat >&2 <<'EOF'
Usage:
  check_release_assets.sh --dir <artifacts-dir> --tag <tag> [--require-rabs]
  check_release_assets.sh --check-rabs-archive <tar.gz> --target <linux-gnu-triple> [--skip-unwind-check]
  check_release_assets.sh --gh-release <tag> [--repo <owner/name>] [--require-rabs]
  check_release_assets.sh --self-test

Checks tagged core coverage and verifies actual archive bytes against the first
available checksum source (.sha256, SHA256SUMS, checksums.txt). Published mode
downloads release archives and checksums to a private temporary directory.
--require-rabs requires the Linux x86_64 GNU pair. Each published RABS archive
needs a matching GNU core. --check-rabs-archive independently checks that a
Linux GNU RABS release archive contains all 9 native ELF64 binaries for the
declared target, with non-zero byte sizes and panic=unwind symbols on wrappers.
Exit 0 = covered/valid; exit 1 = missing/invalid (or bad usage).
EOF
}

# --- RABS Linux GNU archive verification (bead bd-n8qt3.1, pure bash/ELF) -------

RABS_ALL_TOOLS=(
    cargo-rabs
    rabs-wrap
    rabsd
    rabs-wkr
    rabs-cargo-root
    rabs-delivery-cas
    rabs-recover
    rabs-cargo
    rabs-install
)

RABS_WRAPPER_TOOLS=(
    cargo-rabs
    rabs-wrap
    rabs-cargo
    rabs-recover
    rabs-install
)

rabs_target_elf_machine() {
    case "$1" in
        x86_64-unknown-linux-gnu)  printf '3e00' ;;
        aarch64-unknown-linux-gnu) printf 'b700' ;;
        *)
            echo "RCH-GATE-RABS-ARCHIVE: unsupported Linux GNU target: $1" >&2
            return 1
            ;;
    esac
}

# check_rabs_archive <archive.tar.gz> <target-triple> [skip_unwind:0|1]
check_rabs_archive() {
    local archive="$1" target="$2" skip_unwind="${3:-0}"
    local expected_machine
    expected_machine="$(rabs_target_elf_machine "$target")" || return 1

    if [[ ! -f "$archive" || -L "$archive" || ! -s "$archive" ]]; then
        echo "RCH-GATE-RABS-ARCHIVE: missing or empty archive: $archive" >&2
        return 1
    fi

    local names_out list_out
    if ! names_out="$(tar -tzf "$archive" 2>/dev/null)" || ! list_out="$(tar -tzvf "$archive" 2>/dev/null)"; then
        echo "RCH-GATE-RABS-ARCHIVE: failed to list tar.gz archive: $archive" >&2
        return 1
    fi

    # Reject non-regular entries, duplicates, non-flat paths, non-executable
    # RABS binaries, or unexpected member names (matching rabs-install).
    local -a member_names=() member_modes=()
    local line mode name
    while IFS= read -r name; do
        [[ -z "$name" ]] && continue
        member_names+=("$name")
    done <<<"$names_out"
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        mode="${line%% *}"
        if [[ "$mode" != -* ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: non-regular tar entry rejected: $line" >&2
            return 1
        fi
        member_modes+=("$mode")
    done <<<"$list_out"

    if [[ "${#member_names[@]}" -ne "${#member_modes[@]}" ]]; then
        echo "RCH-GATE-RABS-ARCHIVE: tar listing mismatch (names=${#member_names[@]}, entries=${#member_modes[@]})" >&2
        return 1
    fi

    # Names are restricted to the flat allowlist below. Avoid associative
    # arrays so the gate also runs under the macOS system Bash.
    local seen=" "
    local idx
    for (( idx=0; idx < ${#member_names[@]}; idx++ )); do
        name="${member_names[$idx]}"
        mode="${member_modes[$idx]}"
        if [[ "$name" == */* || "$name" == "." || "$name" == ".." || "$name" == *[[:space:]]* ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: non-flat or unsafe tar member path rejected: $name" >&2
            return 1
        fi
        if [[ "$seen" == *" $name "* ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: duplicate tar member rejected: $name" >&2
            return 1
        fi
        case "$name" in
            cargo-rabs|rabs-wrap|rabsd|rabs-wkr|rabs-cargo-root|rabs-delivery-cas|rabs-recover|rabs-cargo|rabs-install)
                if [[ "${mode:1:9}" != *x* ]]; then
                    echo "RCH-GATE-RABS-ARCHIVE: RABS binary is not executable in tar header: $name ($mode)" >&2
                    return 1
                fi
                ;;
            rch-hook)
                if [[ "${mode:1:9}" != *x* ]]; then
                    echo "RCH-GATE-RABS-ARCHIVE: non-executable companion: $name ($mode)" >&2
                    return 1
                fi
                ;;
            rch|rchd|rch-wkr|install-rabs)
                ;;
            *)
                echo "RCH-GATE-RABS-ARCHIVE: unexpected tar member rejected: $name" >&2
                return 1
                ;;
        esac
        seen+="$name "
    done

    local tool
    for tool in "${RABS_ALL_TOOLS[@]}"; do
        if [[ "$seen" != *" $tool "* ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: archive $archive is missing required RABS binary: $tool" >&2
            return 1
        fi
    done

    local unpack_dir
    unpack_dir="$(mktemp -d)" || return 1
    local rc=0
    if ! tar -xzf "$archive" -C "$unpack_dir" "${RABS_ALL_TOOLS[@]}" 2>/dev/null; then
        echo "RCH-GATE-RABS-ARCHIVE: failed to extract RABS binaries from $archive" >&2
        rm -rf "$unpack_dir"
        return 1
    fi

    for tool in "${RABS_ALL_TOOLS[@]}"; do
        local bin="$unpack_dir/$tool"
        if [[ ! -f "$bin" || -L "$bin" ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: extracted member is not a regular file: $tool" >&2
            rc=1; break
        fi
        local size_bytes
        size_bytes="$(wc -c < "$bin" | tr -d '[:space:]')"
        if [[ -z "$size_bytes" || "$size_bytes" -lt 64 ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: binary $tool is empty or truncated (${size_bytes:-0} bytes)" >&2
            rc=1; break
        fi
        # Verify ELF64 little-endian magic (7f 45 4c 46 02 01 01), e_type (ET_EXEC=0200 or ET_DYN=0300),
        # and exact little-endian e_machine (3e00 for x86_64, b700 for aarch64).
        local hdr magic etype emach
        hdr="$(od -An -tx1 -N20 "$bin" | tr -d ' \t\n')"
        magic="${hdr:0:14}"
        etype="${hdr:32:4}"
        emach="${hdr:36:4}"
        if [[ "$magic" != "7f454c46020101" ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: $tool is not a Linux ELF64 little-endian binary (header=$magic)" >&2
            rc=1; break
        fi
        if [[ "$etype" != "0200" && "$etype" != "0300" ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: $tool is not an ELF executable/PIE (e_type=$etype)" >&2
            rc=1; break
        fi
        if [[ "$emach" != "$expected_machine" ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: $tool ELF machine mismatch for $target (got $emach, want $expected_machine)" >&2
            rc=1; break
        fi
    done

    if [[ "$rc" -eq 0 && "$skip_unwind" != "1" ]]; then
        if ! command -v readelf >/dev/null 2>&1; then
            echo "RCH-GATE-RABS-ARCHIVE: readelf is required to verify A021 panic=unwind posture on wrapper binaries" >&2
            rc=1
        else
            for tool in "${RABS_WRAPPER_TOOLS[@]}"; do
                local bin="$unpack_dir/$tool"
                # Drain readelf output so pipefail also checks its real exit status.
                if ! readelf --dyn-syms --syms -W "$bin" 2>/dev/null | grep -E '\b(_Unwind_Resume|_Unwind_RaiseException|rust_eh_personality)(@|[[:space:]]|$)' >/dev/null; then
                    echo "RCH-GATE-RABS-ARCHIVE: wrapper binary $tool lacks panic=unwind symbols (likely built with panic=abort, violating A021/I49)" >&2
                    rc=1; break
                fi
            done
        fi
    fi

    rm -rf "$unpack_dir"
    if [[ "$rc" -eq 0 ]]; then
        echo "check_release_assets: OK — RABS archive ${archive} verified (${#RABS_ALL_TOOLS[@]} ELF64 binaries for ${target})"
    fi
    return "$rc"
}

# --- core check ------------------------------------------------------------------

# Check the same source the clients will use. A broken higher-priority
# sidecar or manifest cannot be rescued by a different checksum source.
verify_asset() {
    local dir="$1" archive="$2" manifest bare=false
    if [[ ! -f "$dir/$archive" || -L "$dir/$archive" || ! -s "$dir/$archive" ]]; then
        echo "RCH-GATE-RELEASE-ASSETS: missing, linked or empty archive: $archive" >&2
        return 1
    fi
    for manifest in "$archive.sha256" SHA256SUMS checksums.txt; do
        [[ -e "$dir/$manifest" || -L "$dir/$manifest" ]] || continue
        if [[ "$manifest" == "$archive.sha256" ]]; then bare=true; fi
        if [[ ! -f "$dir/$manifest" || -L "$dir/$manifest" || ! -s "$dir/$manifest" ]] ||
           ! verify_checksum "$dir/$archive" "$dir/$manifest" "$archive" "$bare" >/dev/null; then
            echo "RCH-GATE-RELEASE-ASSETS: invalid checksum for $archive in $manifest" >&2
            return 1
        fi
        return 0
    done
    echo "RCH-GATE-RELEASE-ASSETS: missing checksum for $archive" >&2
    return 1
}

# Inspect headers without executing release binaries. DSR ships four
# executable, flat core members. GNU tar prints owner/group in one column,
# while bsdtar prints a link count and separate owner and group columns.
check_core_archive() {
    local archive="$1" split="${2:-0}"
    if [[ "$archive" == *.zip ]]; then
        unzip -tqq "$archive" && unzip -Z1 "$archive" | awk '$0 == "rch-wkr.exe" { n++ } END { exit n != 1 }'
        return $?
    fi
    if ! LC_ALL=C tar -tzvf "$archive" | awk -v split_release="$split" '
        {
            name = $NF
            bsd = ($2 ~ /^[0-9]+$/)
            if (NF != (bsd ? 9 : 6)) bad = 1
            size = (bsd ? $5 : $3)
            if ($1 !~ /^-/ || name !~ /^[A-Za-z0-9._-]+$/ || seen[name]++) bad = 1
            # An embedded installer takes precedence over the separate RABS
            # download. Do not certify a sidecar the installer would bypass.
            if (split_release && name == "rabs-install") {
                print "embedded rabs-install shadows the separate RABS archive"
                bad = 1
            }
            if (name ~ /^(rch|rch-hook|rchd|rch-wkr)$/) {
                if ($1 !~ /x/ || size !~ /^[0-9]+$/ || size == 0) bad = 1
                if (name == "rch-hook" && size >= 1500000) bad = 1
                core++
            }
        }
        END { exit bad || core != 4 }
    ' >&2; then
        echo "RCH-GATE-RELEASE-ASSETS: invalid core archive (expected four executable core tools and rch-hook below 1500000 bytes): $archive" >&2
        return 1
    fi
}

platform_covered() {
    local tag="$1" dir="$2" ext="$3" names_csv="$4"
    local name archive tagged=0
    local -a candidates
    IFS=',' read -r -a candidates <<< "$names_csv"
    for name in ${candidates[@]+"${candidates[@]}"}; do
        [[ "$name" =~ ^[A-Za-z0-9._-]+$ && "$ext" =~ ^(tar\.gz|zip)$ ]] || return 1
        for archive in "rch-$tag-$name.$ext" "rch-$name.$ext"; do
            [[ -e "$dir/$archive" || -L "$dir/$archive" ]] || continue
            verify_asset "$dir" "$archive" || return 1
            check_core_archive "$dir/$archive" || return 1
            if [[ "$archive" == "rch-$tag-$name.$ext" ]]; then tagged=1; fi
        done
    done
    # Distinguish missing coverage from a broken archive on optional targets.
    [[ "$tagged" == 1 ]] || return 2
}

# check_platforms <tag> <dir>
#   Prints findings to stderr; returns 1 if any REQUIRED platform is uncovered.
check_platforms() {
    local tag="$1" dir="$2"
    local entry label ext names
    local -a missing=() warned=()

    while IFS= read -r entry; do
        [[ -z "$entry" ]] && continue
        label="${entry%%|*}"; entry="${entry#*|}"
        ext="${entry%%|*}";   names="${entry#*|}"
        if ! platform_covered "$tag" "$dir" "$ext" "$names"; then
            missing+=("${label} (looked for: $(fmt_names "$tag" "$ext" "$names"))")
        fi
    done < <(read_platforms "${RCH_REQUIRED_PLATFORMS+1}" "${RCH_REQUIRED_PLATFORMS:-}" "${DEFAULT_REQUIRED_PLATFORMS[@]}")

    while IFS= read -r entry; do
        [[ -z "$entry" ]] && continue
        label="${entry%%|*}"; entry="${entry#*|}"
        ext="${entry%%|*}";   names="${entry#*|}"
        if platform_covered "$tag" "$dir" "$ext" "$names"; then
            continue
        elif [[ $? == 2 ]]; then
            warned+=("$label")
        else
            echo "RCH-GATE-RELEASE-ASSETS: invalid advertised archive for $label" >&2
            return 1
        fi
    done < <(read_platforms "${RCH_OPTIONAL_PLATFORMS+1}" "${RCH_OPTIONAL_PLATFORMS:-}" "${DEFAULT_OPTIONAL_PLATFORMS[@]}")

    if [[ ${#warned[@]} -gt 0 ]]; then
        echo "check_release_assets: NOTE — optional (best-effort) platform(s) not covered for ${tag}: ${warned[*]}" >&2
    fi

    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "RCH-GATE-RELEASE-ASSETS: incomplete release ${tag} — REQUIRED platform(s) not installable:" >&2
        printf '    - %s\n' "${missing[@]}" >&2
        cat >&2 <<'EOF'

Publish a tagged archive for every required platform. Every candidate must
match its own .sha256 sidecar or an exact SHA256SUMS / checksums.txt entry.
Check the names and archive contents before retrying.
EOF
        return 1
    fi
    return 0
}

# fmt_names <tag> <ext> <names_csv> -> "a.tar.gz|b.tar.gz" (for diagnostics)
fmt_names() {
    local tag="$1" ext="$2" names_csv="$3" out="" name
    local IFS=','
    for name in $names_csv; do
        [[ -z "$name" ]] && continue
        out+="rch-${tag}-${name}.${ext} | "
    done
    printf '%s' "${out% | }"
}

# --- mode: directory -------------------------------------------------------------

run_dir_mode() {
    local dir="$1" tag="$2" require_rabs="${3:-0}" skip_unwind="${4:-0}"
    [[ -d "$dir" ]] || { echo "check_release_assets: artifacts dir not found: $dir" >&2; return 1; }
    check_platforms "$tag" "$dir" || return 1
    local target rabs_archive core
    for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
        rabs_archive="rabs-${tag}-${target}.tar.gz"
        if [[ -e "$dir/$rabs_archive" || -L "$dir/$rabs_archive" ]]; then
            # --with-rabs requests the exact GNU triple, even when a musl
            # archive or short alias satisfies an ordinary core installation.
            core="rch-${tag}-${target}.tar.gz"
            if ! verify_asset "$dir" "$core" || ! check_core_archive "$dir/$core" 1; then
                echo "RCH-GATE-RABS-ARCHIVE: $rabs_archive requires matching core $core" >&2
                return 1
            fi
            verify_asset "$dir" "$rabs_archive" || return 1
            check_rabs_archive "$dir/$rabs_archive" "$target" "$skip_unwind" || return 1
        elif [[ "$require_rabs" == "1" && "$target" == "x86_64-unknown-linux-gnu" ]]; then
            echo "RCH-GATE-RABS-ARCHIVE: required RABS archive missing: ${rabs_archive}" >&2
            return 1
        fi
    done
    echo "check_release_assets: OK — verified release $tag archives and checksums for every required platform"
}

# --- mode: live GitHub release ---------------------------------------------------

run_gh_mode() {
    local tag="$1" repo="$2" require_rabs="$3" stage="$4"
    command -v gh >/dev/null 2>&1 || { echo "check_release_assets: gh CLI not found (needed for --gh-release)" >&2; exit 1; }
    local -a gh_args=(release view "$tag" --json assets -q '.assets[].name')
    [[ -n "$repo" ]] && gh_args+=(--repo "$repo")
    local asset_list
    if ! asset_list="$(gh "${gh_args[@]}" 2>/dev/null)"; then
        echo "RCH-GATE-RELEASE-ASSETS: could not read GitHub release ${tag} (does it exist? is gh authed?)" >&2
        exit 1
    fi
    # Exact, flat patterns only. Never let a release name become an option,
    # glob, or path. Missing advertised files must not change precedence.
    local name
    local -a assets=() download=(release download "$tag" --dir "$stage")
    [[ -z "$repo" ]] || download+=(--repo "$repo")
    while IFS= read -r name; do
        if [[ "$name" =~ ^(rch|rabs)-[a-zA-Z0-9._+-]+\.(tar\.gz|zip)(\.sha256)?$ ||
              "$name" == SHA256SUMS || "$name" == checksums.txt ]]; then
            download+=(--pattern "$name")
            assets+=("$name")
        fi
    done <<< "$asset_list"
    if [[ ${#assets[@]} -eq 0 ]] || ! gh "${download[@]}"; then
        echo "RCH-GATE-RELEASE-ASSETS: no assets or download failed for $tag" >&2
        return 1
    fi
    for name in "${assets[@]}"; do
        if [[ ! -f "$stage/$name" || -L "$stage/$name" ]]; then
            echo "RCH-GATE-RELEASE-ASSETS: missing advertised asset $name" >&2
            return 1
        fi
    done
    run_dir_mode "$stage" "$tag" "$require_rabs"
}

# --- mode: self-test -------------------------------------------------------------

run_self_test() {
    local tmp="$1" tag="v9.9.9-selftest"
    unset RCH_REQUIRED_PLATFORMS RCH_OPTIONAL_PLATFORMS

    local entry names binary digest
    mkdir "$tmp/core" "$tmp/required" "$tmp/all" "$tmp/missing" "$tmp/alias"
    for binary in rch rch-hook rchd rch-wkr; do
        printf 'fixture for %s\n' "$binary" > "$tmp/core/$binary"
        chmod 755 "$tmp/core/$binary"
    done
    tar -czf "$tmp/core.tar.gz" -C "$tmp/core" rch rch-hook rchd rch-wkr
    if command -v sha256sum >/dev/null; then
        digest=$(sha256sum "$tmp/core.tar.gz" | awk '{print $1}')
    else
        digest=$(shasum -a 256 "$tmp/core.tar.gz" | awk '{print $1}')
    fi
    _put() {
        local dir="$1" file="rch-$tag-$2.tar.gz"
        cp "$tmp/core.tar.gz" "$dir/$file"
        printf '%s  %s\n' "$digest" "$file" > "$dir/$file.sha256"
    }

    local fails=0
    # extract required platform[0] fields for targeted mutations
    local r0="${DEFAULT_REQUIRED_PLATFORMS[0]}"
    local r0_names="${r0##*|}"
    local r0_alias="${r0_names##*,}"   # last accepted name (alias)
    for entry in "${DEFAULT_REQUIRED_PLATFORMS[@]}"; do
        names="${entry##*|}"
        _put "$tmp/required" "${names%%,*}"
        if [[ "$entry" != "$r0" ]]; then
            _put "$tmp/missing" "${names%%,*}"
            _put "$tmp/alias" "${names%%,*}"
        fi
    done
    cp "$tmp/required/"* "$tmp/all/"
    _put "$tmp/all" x86_64-apple-darwin
    _put "$tmp/alias" "$r0_alias"

    # 1) full fixture must PASS
    if check_platforms "$tag" "$tmp/all" >/dev/null 2>&1; then
        echo "  self-test[1] full fixture passes ................. OK"
    else
        echo "  self-test[1] full fixture passes ................. FAIL" >&2; fails=1
    fi

    # 2) remove ALL accepted names of a required platform -> FAIL
    if check_platforms "$tag" "$tmp/missing" >/dev/null 2>&1; then
        echo "  self-test[2] uncovered required platform fails ... FAIL" >&2; fails=1
    else
        echo "  self-test[2] uncovered required platform fails ... OK"
    fi

    # 3) cover that platform via a DIFFERENT accepted name (alias) -> PASS (equivalence)
    if check_platforms "$tag" "$tmp/alias" >/dev/null 2>&1; then
        echo "  self-test[3] alias name satisfies platform ...... OK"
    else
        echo "  self-test[3] alias name satisfies platform ...... FAIL" >&2; fails=1
    fi

    # 4) remove just the alias's .sha256 (no consolidated file) -> FAIL
    local alias_file="rch-$tag-$r0_alias.tar.gz"
    cp "$tmp/core.tar.gz" "$tmp/missing/$alias_file"
    if check_platforms "$tag" "$tmp/missing" >/dev/null 2>&1; then
        echo "  self-test[4] archive without checksum fails ..... FAIL" >&2; fails=1
    else
        echo "  self-test[4] archive without checksum fails ..... OK"
    fi

    # 5) add a consolidated SHA256SUMS (alias archive still present, no sidecar) -> PASS
    printf '%s  unrelated.tar.gz\n' "$digest" > "$tmp/missing/SHA256SUMS"
    if check_platforms "$tag" "$tmp/missing" >/dev/null 2>&1; then
        echo "  self-test[5a] unrelated manifest rejected ........ FAIL" >&2; fails=1
    else
        echo "  self-test[5a] unrelated manifest rejected ........ OK"
    fi
    printf '%s *%s\r\n' "$digest" "$alias_file" >> "$tmp/missing/SHA256SUMS"
    if check_platforms "$tag" "$tmp/missing" >/dev/null 2>&1; then
        echo "  self-test[5] consolidated SHA256SUMS covers ..... OK"
    else
        echo "  self-test[5] consolidated SHA256SUMS covers ..... FAIL" >&2; fails=1
    fi
    printf '%064d\n' 0 > "$tmp/missing/$alias_file.sha256"
    if check_platforms "$tag" "$tmp/missing" >/dev/null 2>&1; then
        echo "  self-test[5b] invalid sidecar wins over manifest . FAIL" >&2; fails=1
    else
        echo "  self-test[5b] invalid sidecar wins over manifest . OK"
    fi

    # 6) remove an OPTIONAL platform entirely -> still PASS (warn only)
    if check_platforms "$tag" "$tmp/required" >/dev/null 2>&1; then
        echo "  self-test[6] absent optional platform passes .... OK"
    else
        echo "  self-test[6] absent optional platform passes .... FAIL" >&2; fails=1
    fi

    # 7-11) RABS Linux GNU archive completeness, ELF arch, zero-byte, and panic=abort refusal
    _make_fake_elf() {
        local out="$1" mach_b0="$2" mach_b1="$3"
        # 64-byte minimal ELF64 little-endian PIE header with requested e_machine.
        printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00%b%b' "$mach_b0" "$mach_b1" >"$out"
        dd if=/dev/zero bs=1 count=44 >>"$out" 2>/dev/null
        chmod 755 "$out"
    }
    local rabs_dir="$tmp/rabs-bins"
    mkdir -p "$rabs_dir"
    local t
    for t in "${RABS_ALL_TOOLS[@]}"; do
        _make_fake_elf "$rabs_dir/$t" '\x3e' '\x00'
    done
    tar -czf "$tmp/rabs-complete-x86_64.tar.gz" -C "$rabs_dir" "${RABS_ALL_TOOLS[@]}"

    # 7) complete 9-binary x86_64 ELF64 archive passes (--skip-unwind-check for minimal synthetic headers)
    if check_rabs_archive "$tmp/rabs-complete-x86_64.tar.gz" x86_64-unknown-linux-gnu 1 >/dev/null 2>&1; then
        echo "  self-test[7] complete RABS ELF64 archive passes . OK"
    else
        echo "  self-test[7] complete RABS ELF64 archive passes . FAIL" >&2; fails=1
    fi

    # A combined release can contain the four core tools. The frontend is
    # optional, but a present frontend must be an executable regular file.
    for t in rch rch-hook rchd rch-wkr; do
        _make_fake_elf "$rabs_dir/$t" '\x3e' '\x00'
    done
    tar -czf "$tmp/combined.tar.gz" -C "$rabs_dir" "${RABS_ALL_TOOLS[@]}" rch rch-hook rchd rch-wkr
    if check_rabs_archive "$tmp/combined.tar.gz" x86_64-unknown-linux-gnu 1; then
        echo "  self-test[7a] combined archive with rch-hook ..... OK"
    else
        echo "  self-test[7a] combined archive with rch-hook ..... FAIL" >&2; fails=1
    fi
    chmod 644 "$rabs_dir/rch-hook"
    tar -czf "$tmp/bad-hook.tar.gz" -C "$rabs_dir" "${RABS_ALL_TOOLS[@]}" rch rch-hook rchd rch-wkr
    if check_rabs_archive "$tmp/bad-hook.tar.gz" x86_64-unknown-linux-gnu 1; then
        echo "  self-test[7b] non-executable rch-hook rejected ... FAIL" >&2; fails=1
    else
        echo "  self-test[7b] non-executable rch-hook rejected ... OK"
    fi

    # 8) missing rabs-wrap fails closed
    tar -czf "$tmp/rabs-missing.tar.gz" -C "$rabs_dir" cargo-rabs rabsd rabs-wkr rabs-cargo-root rabs-delivery-cas rabs-recover rabs-cargo rabs-install
    if check_rabs_archive "$tmp/rabs-missing.tar.gz" x86_64-unknown-linux-gnu 1 >/dev/null 2>&1; then
        echo "  self-test[8] missing RABS binary fails .......... FAIL" >&2; fails=1
    else
        echo "  self-test[8] missing RABS binary fails .......... OK"
    fi

    # 9) wrong-arch ELF (aarch64 binary inside x86_64 archive) fails closed
    _make_fake_elf "$rabs_dir/rabs-wrap" '\xb7' '\x00'
    tar -czf "$tmp/rabs-wrong-arch.tar.gz" -C "$rabs_dir" "${RABS_ALL_TOOLS[@]}"
    if check_rabs_archive "$tmp/rabs-wrong-arch.tar.gz" x86_64-unknown-linux-gnu 1 >/dev/null 2>&1; then
        echo "  self-test[9] wrong-arch ELF fails ............... FAIL" >&2; fails=1
    else
        echo "  self-test[9] wrong-arch ELF fails ............... OK"
    fi

    # 10) zero-byte binary fails closed
    : >"$rabs_dir/rabs-wrap"
    chmod 755 "$rabs_dir/rabs-wrap"
    tar -czf "$tmp/rabs-empty-bin.tar.gz" -C "$rabs_dir" "${RABS_ALL_TOOLS[@]}"
    if check_rabs_archive "$tmp/rabs-empty-bin.tar.gz" x86_64-unknown-linux-gnu 1 >/dev/null 2>&1; then
        echo "  self-test[10] zero-byte binary fails ............ FAIL" >&2; fails=1
    else
        echo "  self-test[10] zero-byte binary fails ............ OK"
    fi

    # 11) real host ELF without unwind symbols (simulating panic=abort wrapper) fails closed
    local true_bin=""
    for cand in /usr/bin/true /bin/true; do
        if [[ -f "$cand" ]]; then true_bin="$cand"; break; fi
    done
    local host_triple=""
    case "$(uname -m)" in
        x86_64)  host_triple="x86_64-unknown-linux-gnu" ;;
        aarch64) host_triple="aarch64-unknown-linux-gnu" ;;
    esac
    if [[ -n "$true_bin" && -n "$host_triple" ]] && command -v readelf >/dev/null 2>&1; then
        local abort_dir="$tmp/rabs-abort"
        mkdir -p "$abort_dir"
        for t in "${RABS_ALL_TOOLS[@]}"; do
            cp "$true_bin" "$abort_dir/$t"
            chmod 755 "$abort_dir/$t"
        done
        tar -czf "$tmp/rabs-panic-abort.tar.gz" -C "$abort_dir" "${RABS_ALL_TOOLS[@]}"
        if check_rabs_archive "$tmp/rabs-panic-abort.tar.gz" "$host_triple" 0 >/dev/null 2>&1; then
            echo "  self-test[11] panic=abort wrapper fails ......... FAIL" >&2; fails=1
        else
            echo "  self-test[11] panic=abort wrapper fails ......... OK"
        fi
    fi

    # 12) unexpected extra member alongside the 9 tools fails closed
    _make_fake_elf "$rabs_dir/rabs-wrap" '\x3e' '\x00'
    _make_fake_elf "$rabs_dir/unexpected-extra" '\x3e' '\x00'
    tar -czf "$tmp/rabs-extra.tar.gz" -C "$rabs_dir" "${RABS_ALL_TOOLS[@]}" unexpected-extra
    if check_rabs_archive "$tmp/rabs-extra.tar.gz" x86_64-unknown-linux-gnu 1 >/dev/null 2>&1; then
        echo "  self-test[12] unexpected tar member fails ....... FAIL" >&2; fails=1
    else
        echo "  self-test[12] unexpected tar member fails ....... OK"
    fi

    # 13) non-executable RABS binary in tar header fails closed
    chmod 644 "$rabs_dir/rabs-wrap"
    tar -czf "$tmp/rabs-nonexec.tar.gz" -C "$rabs_dir" "${RABS_ALL_TOOLS[@]}"
    if check_rabs_archive "$tmp/rabs-nonexec.tar.gz" x86_64-unknown-linux-gnu 1 >/dev/null 2>&1; then
        echo "  self-test[13] non-executable RABS binary fails .. FAIL" >&2; fails=1
    else
        echo "  self-test[13] non-executable RABS binary fails .. OK"
    fi

    if [[ "$fails" -ne 0 ]]; then
        echo "check_release_assets --self-test: FAILED" >&2
        exit 1
    fi
    echo "check_release_assets --self-test: OK"
}

# --- arg parsing -----------------------------------------------------------------

main() {
    local mode="" dir="" tag="" repo="" rabs_archive="" target="" require_rabs=0 skip_unwind=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dir|--gh-release|--check-rabs-archive|--self-test)
                [[ -z "$mode" ]] || { echo "Choose one release check mode" >&2; exit 1; }
                ;;
        esac
        case "$1" in
            --dir)                 mode="dir"; dir="${2:-}"; shift 2 ;;
            --tag)                 [[ -z "$tag" ]] || { usage; exit 1; }; tag="${2:-}"; shift 2 ;;
            --gh-release)          [[ -z "$tag" ]] || { usage; exit 1; }; mode="gh"; tag="${2:-}"; shift 2 ;;
            --repo)                repo="${2:-}"; shift 2 ;;
            --check-rabs-archive)  mode="rabs-archive"; rabs_archive="${2:-}"; shift 2 ;;
            --target)              target="${2:-}"; shift 2 ;;
            --require-rabs)        require_rabs=1; shift ;;
            --skip-unwind-check)   skip_unwind=1; shift ;;
            --self-test)           mode="self-test"; shift ;;
            -h|--help)             usage; exit 0 ;;
            *) echo "check_release_assets: unknown argument: $1" >&2; usage; exit 1 ;;
        esac
    done

    if [[ ( "$mode" != "gh" && -n "$repo" ) ||
          ( "$mode" != "rabs-archive" && -n "$target" ) ||
          ( "$mode" != "dir" && "$mode" != "gh" && ( -n "$tag" || "$require_rabs" == 1 ) ) ||
          ( "$mode" != "dir" && "$mode" != "rabs-archive" && "$skip_unwind" == 1 ) ]]; then
        usage
        exit 1
    fi
    if [[ "$mode" == "rabs-archive" ]]; then
        [[ -n "$rabs_archive" && -n "$target" ]] || {
            echo "check_release_assets: --check-rabs-archive requires --target" >&2
            usage; exit 1
        }
        check_rabs_archive "$rabs_archive" "$target" "$skip_unwind"; return
    fi

    # Share the installer's exact filename and SHA-256 checks. The standalone
    # ELF check above also runs independently in the DSR packaging recipe.
    local installer
    installer="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/install.sh"
    # shellcheck source=install.sh
    RCH_INSTALLER_LIB=1 source "$installer"
    if [[ "$mode" == "self-test" || "$mode" == "gh" ]]; then
        gate_stage=$(mktemp -d)
        trap 'rm -rf "$gate_stage"' EXIT
    fi
    if [[ "$mode" == "self-test" ]]; then
        run_self_test "$gate_stage"; return
    fi
    [[ "$tag" =~ ^v[0-9][A-Za-z0-9._+-]*$ ]] || {
        echo "check_release_assets: expected a release tag such as v2.1.44" >&2
        exit 1
    }
    if [[ "$mode" == "gh" ]]; then
        run_gh_mode "$tag" "$repo" "$require_rabs" "$gate_stage"; return
    fi
    [[ -n "$dir" && -n "$tag" ]] || { echo "check_release_assets: --dir and --tag are required" >&2; usage; exit 1; }
    run_dir_mode "$dir" "$tag" "$require_rabs" "$skip_unwind"
}

main "$@"
