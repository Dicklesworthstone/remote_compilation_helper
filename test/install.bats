#!/usr/bin/env bats
# install.bats - Unit tests for RCH installer
#
# Run with: bats test/install.bats
#
# Requires bats-core: https://github.com/bats-core/bats-core
# Install: brew install bats-core OR apt install bats

# Test helper setup
setup() {
    export INSTALL_SCRIPT="$BATS_TEST_DIRNAME/../install.sh"
    export RELEASE_GATE="$BATS_TEST_DIRNAME/../scripts/check_release_assets.sh"
    export TEST_DIR="$BATS_TEST_TMPDIR"
    export HOME="$TEST_DIR/home" TMPDIR="$TEST_DIR"
    export XDG_RUNTIME_DIR="$TEST_DIR/runtime" XDG_CACHE_HOME="$HOME/.cache"
    export XDG_CONFIG_HOME="$HOME/.config" XDG_DATA_HOME="$HOME/.local/share"
    export RCH_RUNTIME_DIR="$XDG_RUNTIME_DIR" RCH_SOCKET_PATH="$TEST_DIR/rch.sock"
    export INSTALL_DIR="$TEST_DIR/bin"
    export CONFIG_DIR="$TEST_DIR/config"

    # Override env vars to use test directories
    export RCH_INSTALL_DIR="$INSTALL_DIR"
    export RCH_CONFIG_DIR="$CONFIG_DIR"
    unset RCH_INSTALLER_LIB RCH_SKIP_FLEET_SYNC RCH_RABS_INSTALL_DIR RCH_OFFLINE_RABS_TARBALL VERSION
    unset RCH_REQUIRED_PLATFORMS RCH_OPTIONAL_PLATFORMS
    unset TEST_CORE_VERSION TEST_RABS_VERSION
    unset TEST_FLEET_LOG TEST_DEPLOY_EXIT TEST_VERIFY_EXIT TEST_PROBE_EXIT RCH_SKIP_DOCTOR
    export RCH_NO_HOOK=1 RCH_NO_RC=1 RCH_SKIP_SKILL=1
    export NO_GUM=1

    mkdir -p "$HOME" "$INSTALL_DIR" "$CONFIG_DIR" "$XDG_RUNTIME_DIR" "$TEST_DIR/tools"
    # Fail on network access even if a fallback hides the failed request.
    printf '%s\n' '#!/bin/sh' 'echo curl >> "$TEST_DIR/network"' 'exit 97' > "$TEST_DIR/tools/curl"
    chmod +x "$TEST_DIR/tools/curl"
    export PATH="$TEST_DIR/tools:$PATH"
}

teardown() {
    [[ ! -e "$TEST_DIR/network" ]]
}

run_installer() {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        LOCK_FILE="$TEST_DIR/install.lock"
        systemctl() { return 0; }
        launchctl() { return 0; }
        resolve_uninstall_socket_paths() { echo "$RCH_SOCKET_PATH"; }
        main "$@"
    ' installer-test "$@"
}

write_core_fixture() {
    local dir="$1" binary
    shift
    mkdir -p "$dir"
    for binary in "$@"; do
        cat > "$dir/$binary" <<'EOF'
#!/bin/sh
echo "RCH installer test fixture: ${0##*/}" >&2
case "$*" in
    --version) echo "${0##*/} ${TEST_CORE_VERSION:-0.1.0-test} (commit abc123)" ;;
    "--color never config get general.role") echo worker ;;
    "fleet deploy --yes --verify"|"fleet verify"|"workers probe --all"|doctor)
        [ -n "${TEST_FLEET_LOG:-}" ] && [ "${0##*/}" = rch ] || exit 97
        echo "$*" >> "$TEST_FLEET_LOG"
        case "$1 $2" in
            "fleet deploy") exit "${TEST_DEPLOY_EXIT:-0}" ;;
            "fleet verify") exit "${TEST_VERIFY_EXIT:-0}" ;;
            "workers probe") exit "${TEST_PROBE_EXIT:-0}" ;;
        esac ;;
    *) exit 97 ;;
esac
EOF
        chmod +x "$dir/$binary"
    done
}

write_rabs_fixture() {
    cat > "$1/rabs-install" <<'EOF'
#!/bin/sh
case "$1" in
    --version) echo "rabs-install ${TEST_RABS_VERSION:-0.1.0-test}" ;;
    --from-archive|--from-build) echo "$2" > "${RELEASE_DIR:-$TEST_DIR}/activated" ;;
    --probe-installed) echo "$3" > "$TEST_DIR/probed" ;;
    *) exit 97 ;;
esac
EOF
    chmod +x "$1/rabs-install"
}

make_rabs_archive() {
    local pkg="$TEST_DIR/pkg"
    write_rabs_fixture "$pkg"
    tar -czf "$TEST_DIR/core.tar.gz" -C "$pkg" rch rchd rch-wkr rch-hook rabs-install
}

run_rabs_archive() {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        MODE=local
        WITH_RABS=true
        install_from_tarball "$TEST_DIR/core.tar.gz"
    '
}

# ============================================================================
# Basic sanity tests
# ============================================================================

@test "install.sh exists and is executable" {
    [[ -f "$INSTALL_SCRIPT" ]]
    [[ -x "$INSTALL_SCRIPT" ]]
}

@test "install.sh --help shows usage" {
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"RCH Installer"* ]]
    [[ "$output" == *"Usage:"* ]]
}

@test "install.sh --help shows --worker option" {
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"--worker"* ]]
}

@test "install.sh --help shows --from-source option" {
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"--from-source"* ]]
}

@test "install.sh --help shows --easy-mode option" {
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"--easy-mode"* ]]
}

@test "install.sh --help shows --offline option" {
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"--offline"* ]]
}

@test "install.sh --help shows --install-service option" {
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"--install-service"* ]]
}

@test "install.sh --help shows environment variables" {
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"RCH_INSTALL_DIR"* ]]
    [[ "$output" == *"HTTP_PROXY"* ]]
    [[ "$output" == *"HTTPS_PROXY"* ]]
}

# ============================================================================
# Unknown option handling
# ============================================================================

@test "install.sh rejects unknown options" {
    run bash "$INSTALL_SCRIPT" --invalid-option
    [[ "$status" -ne 0 ]]
    [[ "$output" == *"Unknown option"* ]]
}

# ============================================================================
# Verify-only mode
# ============================================================================

@test "install.sh --verify-only fails when not installed" {
    run bash "$INSTALL_SCRIPT" --verify-only
    [[ "$status" -ne 0 ]]
}

@test "install.sh --verify-only succeeds when binaries present" {
    write_core_fixture "$INSTALL_DIR" rch rchd rch-wkr rch-hook
    touch "$CONFIG_DIR/daemon.toml"
    run bash "$INSTALL_SCRIPT" --verify-only
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"rch-hook: 0.1.0-test"* ]]
    [[ "$output" == *"Installation verified"* ]]
}

@test "verify-only checks a standalone worker without dispatcher configuration" {
    write_core_fixture "$INSTALL_DIR" rch-wkr
    run bash "$INSTALL_SCRIPT" --worker --verify-only
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"rch-wkr: 0.1.0-test"* ]]
}

@test "a legacy local-only installation can omit the worker only with fleet sync disabled" {
    write_core_fixture "$INSTALL_DIR" rch rchd
    touch "$CONFIG_DIR/daemon.toml"
    run bash "$INSTALL_SCRIPT" --verify-only
    [[ "$status" -ne 0 && "$output" == *"rch-wkr: not found"* ]]
    export RCH_SKIP_FLEET_SYNC=1
    run bash "$INSTALL_SCRIPT" --verify-only
    [[ "$status" -eq 0 && "$output" == *"fleet sync disabled"* ]]
    ln -s "$TEST_DIR/absent" "$INSTALL_DIR/rch-wkr"
    run bash "$INSTALL_SCRIPT" --verify-only
    [[ "$status" -ne 0 && "$output" == *"rch-wkr: not found"* ]]
}

@test "verify-only rejects a plausible version printed by a failing program" {
    write_core_fixture "$INSTALL_DIR" rch rchd rch-wkr
    touch "$CONFIG_DIR/daemon.toml"
    printf 'exit 23\n' >> "$INSTALL_DIR/rchd"
    run bash "$INSTALL_SCRIPT" --verify-only
    [[ "$status" -ne 0 && "$output" == *"rchd: version probe failed"* ]]
    [[ "$output" != *"Installation verified"* ]]
}

@test "verify-only rejects empty, mismatched and multiline worker responses" {
    write_core_fixture "$INSTALL_DIR" rch rchd
    touch "$CONFIG_DIR/daemon.toml"
    local reply
    for reply in '' 'rch 0.1.0-test' 'rch-wkr 0.1.1' 'rch-wkr unknown' $'rch-wkr 0.1.0-test\nextra'; do
        printf '%s\n' '#!/bin/sh' 'echo "$REPLY_TEXT"' > "$INSTALL_DIR/rch-wkr"
        chmod +x "$INSTALL_DIR/rch-wkr"
        export REPLY_TEXT="$reply"
        run bash "$INSTALL_SCRIPT" --verify-only
        [[ "$status" -ne 0 && "$output" == *"rch-wkr:"* ]]
        [[ "$output" != *"Installation verified"* ]]
    done
}

# ============================================================================
# Easy mode fleet outcomes
# ============================================================================

run_easy_fleet() {
    export TEST_FLEET_LOG="$TEST_DIR/fleet-log" RCH_SKIP_DAEMON_RESTART=1
    export VERSION=0.1.0-test
    write_core_fixture "$TEST_DIR/core" rch rchd rch-wkr rch-hook
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        LOCK_FILE="$TEST_DIR/install.lock"
        systemctl() { return 0; }
        launchctl() { return 0; }
        install_binaries() { cp "$TEST_DIR/core/"* "$INSTALL_DIR/"; }
        main --easy-mode --yes --no-service
    '
}

@test "easy mode checks deployment and verification before announcing completion" {
    printf '[[workers]]\nid = "fixture"\n' > "$CONFIG_DIR/workers.toml"
    run_easy_fleet
    [[ "$status" -eq 0 && "$output" == *"Installation Complete!"* ]]
    [[ "$(cat "$TEST_FLEET_LOG")" == $'fleet deploy --yes --verify\nfleet verify\ndoctor' ]]
}

@test "easy mode preserves a deploy failure even when existing workers verify" {
    printf '[[workers]]\nid = "fixture"\n' > "$CONFIG_DIR/workers.toml"
    export TEST_DEPLOY_EXIT=1
    run_easy_fleet
    [[ "$status" -eq 1 && "$output" == *"fleet sync is incomplete"* ]]
    [[ "$output" != *"Installation Complete!"* && "$output" != *"Worker fleet deployed"* ]]
    [[ "$(cat "$TEST_FLEET_LOG")" == $'fleet deploy --yes --verify\nfleet verify\ndoctor' ]]
}

@test "easy mode cannot substitute a successful probe for failed verification" {
    printf '[[workers]]\nid = "fixture"\n' > "$CONFIG_DIR/workers.toml"
    export TEST_VERIFY_EXIT=1
    run_easy_fleet
    [[ "$status" -eq 1 && "$output" == *"fleet sync is incomplete"* ]]
    [[ "$output" != *"Installation Complete!"* && "$output" != *"Worker fleet verified"* ]]
    [[ "$(cat "$TEST_FLEET_LOG")" == $'fleet deploy --yes --verify\nfleet verify\nworkers probe --all\ndoctor' ]]
}

@test "easy mode detects spaced worker headers and keeps diagnostics after multiple failures" {
    printf '  [[ workers ]]\nid = "fixture"\n' > "$CONFIG_DIR/workers.toml"
    export TEST_DEPLOY_EXIT=1 TEST_VERIFY_EXIT=1 TEST_PROBE_EXIT=1
    run_easy_fleet
    [[ "$status" -eq 1 && "$output" == *"fleet sync is incomplete"* ]]
    [[ "$output" == *"Worker probe reported issues"* && "$output" != *"Installation Complete!"* ]]
    [[ "$(cat "$TEST_FLEET_LOG")" == $'fleet deploy --yes --verify\nfleet verify\nworkers probe --all\ndoctor' ]]
}

@test "easy mode leaves fleet sync optional for local-only setup" {
    printf '[[workers]]\nid = "fixture"\n' > "$CONFIG_DIR/workers.toml"
    export RCH_SKIP_FLEET_SYNC=1 TEST_DEPLOY_EXIT=1 TEST_VERIFY_EXIT=1
    run_easy_fleet
    [[ "$status" -eq 0 && "$output" == *"Installation Complete!"* ]]
    [[ "$(cat "$TEST_FLEET_LOG")" == doctor ]]
}

@test "easy mode ignores the commented worker examples on first install" {
    run_easy_fleet
    [[ "$status" -eq 0 && "$output" == *"Installation Complete!"* ]]
    [[ "$(cat "$TEST_FLEET_LOG")" == doctor ]]
}

# ============================================================================
# Offline installation
# ============================================================================

@test "install.sh --offline requires tarball path" {
    run bash "$INSTALL_SCRIPT" --offline
    [[ "$status" -ne 0 ]]
    [[ "$output" == *"requires"* ]]
}

@test "install.sh --offline fails with missing tarball" {
    run_installer --offline "$TEST_DIR/absent.tar.gz" --yes
    [[ "$status" -ne 0 && "$output" == *"Tarball not found"* ]]
}

@test "install.sh --offline installs from valid tarball" {
    local pkg_dir="$TEST_DIR/pkg"
    write_core_fixture "$pkg_dir" rch rchd rch-wkr rch-hook
    tar -czf "$TEST_DIR/backup.tar.gz" -C "$pkg_dir" rch rchd rch-wkr rch-hook

    # Model an installer distributed without the source tree or skill.
    cp "$INSTALL_SCRIPT" "$TEST_DIR/install.sh"
    export INSTALL_SCRIPT="$TEST_DIR/install.sh" RCH_SKIP_DAEMON_RESTART=1
    unset RCH_SKIP_SKILL
    cd "$TEST_DIR"
    run_installer --offline "$TEST_DIR/backup.tar.gz" --easy-mode --yes --no-service
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"Installation verified"* ]]
    [[ "$output" == *"skipping skill download"* ]]
    [[ "$output" == *"skipping fleet sync and doctor"* ]]
    [[ ! -e "$HOME/.claude/skills/rch" && ! -e "$HOME/.codex/skills/rch" ]]
    local binary
    for binary in rch rchd rch-hook rch-wkr; do
        [[ -x "$INSTALL_DIR/$binary" ]]
        cmp "$pkg_dir/$binary" "$INSTALL_DIR/$binary"
    done
}

@test "offline version comes from the archive basename ahead of checkout metadata" {
    printf '%s\n' '# remote_compilation_helper' 'version = "9.9.9"' > "$TEST_DIR/Cargo.toml"
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        cd "$TEST_DIR"
        OFFLINE_TARBALL="rch-v1.2.3/rch-v2.3.4.tar.gz"
        detect_target_version
        [[ "$VERSION" == 2.3.4 ]]
    '
    [[ "$status" -eq 0 ]]
}

@test "late destination directory stops RABS activation and preserves installed binaries" {
    write_core_fixture "$TEST_DIR/pkg" rch rchd rch-wkr rch-hook
    make_rabs_archive
    mkdir "$INSTALL_DIR/rch-hook"
    echo retained > "$INSTALL_DIR/rchd"
    run_rabs_archive
    [[ "$status" -ne 0 && "$output" == *"Unusable binary destination"* ]]
    [[ ! -e "$TEST_DIR/activated" && ! -e "$INSTALL_DIR/rch" ]]
    [[ $(cat "$INSTALL_DIR/rchd") == retained ]]
    [[ -z $(ls -A "$INSTALL_DIR/rch-hook") ]]
}

@test "wrong executable identity stops RABS activation before replacing the core" {
    write_core_fixture "$TEST_DIR/pkg" rch rchd rch-wkr
    printf '%s\n' '#!/bin/sh' 'echo "rch 0.1.0-test"' > "$TEST_DIR/pkg/rch-hook"
    chmod +x "$TEST_DIR/pkg/rch-hook"
    make_rabs_archive
    run_rabs_archive
    [[ "$status" -ne 0 && "$output" == *"rch-hook: unexpected --version response"* ]]
    [[ ! -e "$TEST_DIR/activated" && ! -e "$INSTALL_DIR/rchd" ]]
}

@test "complete archive reaches the RABS installer and publishes all four core binaries" {
    write_core_fixture "$TEST_DIR/pkg" rch rchd rch-wkr rch-hook
    make_rabs_archive
    run_rabs_archive
    [[ "$status" -eq 0 ]]
    [[ -e "$TEST_DIR/activated" ]]
    [[ -x "$INSTALL_DIR/rch" && -x "$INSTALL_DIR/rchd" ]]
    [[ -x "$INSTALL_DIR/rch-wkr" && -x "$INSTALL_DIR/rch-hook" ]]
}

@test "offline and split source installs reject a different RABS version before activation" {
    export TEST_RABS_VERSION=2.1.41
    write_core_fixture "$TEST_DIR/pkg" rch rchd rch-wkr rch-hook
    make_rabs_archive
    echo retained > "$INSTALL_DIR/rch"
    run_rabs_archive
    [[ "$status" -ne 0 && "$output" == *"rabs-install: version 2.1.41 does not match 0.1.0-test"* ]]
    [[ ! -e "$TEST_DIR/activated" && "$(cat "$INSTALL_DIR/rch")" == retained ]]
    write_core_fixture "$TEST_DIR/daemon-release" rchd rch-wkr
    write_core_fixture "$TEST_DIR/wrapper-release" rch
    write_core_fixture "$TEST_DIR/hook-release" rch-hook
    write_rabs_fixture "$TEST_DIR/wrapper-release"
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        MODE=local WITH_RABS=true SOURCE_HAS_HOOK_FRONTEND=true TARGET_DIR="$TEST_DIR"
        validate_split_binaries
        install_rabs_toolset "$TARGET_DIR/wrapper-release/rabs-install" --from-build "$TARGET_DIR"
    '
    [[ "$status" -ne 0 && "$output" == *"rabs-install: version 2.1.41 does not match 0.1.0-test"* ]]
    [[ ! -e "$TEST_DIR/activated" && "$(cat "$INSTALL_DIR/rch")" == retained ]]
}

@test "worker verification checks the separate RABS install directory before probing launchers" {
    export RCH_RABS_INSTALL_DIR="$TEST_DIR/sidecar"
    mkdir "$RCH_RABS_INSTALL_DIR"
    write_core_fixture "$INSTALL_DIR" rch-wkr
    write_rabs_fixture "$RCH_RABS_INSTALL_DIR"
    export TEST_RABS_VERSION=2.1.41
    local probe='
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        MODE=worker WITH_RABS=true
        verify_installation
    '
    run bash -euc "$probe"
    [[ "$status" -ne 0 && "$output" == *"rabs-install: version 2.1.41 does not match"* ]]
    [[ ! -e "$TEST_DIR/probed" ]]
    unset TEST_RABS_VERSION
    run bash -euc "$probe"
    [[ "$status" -eq 0 && "$(cat "$TEST_DIR/probed")" == "$RCH_RABS_INSTALL_DIR" ]]
}

@test "signed split archives require both valid signatures and the correct worker identity" {
    command -v minisign >/dev/null || skip "requires minisign"
    local core=rch-v2.1.43-x86_64-unknown-linux-gnu.tar.gz
    local sidecar=rabs-v2.1.43-x86_64-unknown-linux-gnu.tar.gz
    local scenario asset
    minisign -G -W -p "$TEST_DIR/test.pub" -s "$TEST_DIR/test.key" >/dev/null
    for scenario in wrong-worker wrong-tag wrong-sidecar bad-signature valid; do
        export RELEASE_DIR="$TEST_DIR/$scenario"
        export TEST_CORE_VERSION=2.1.43 TEST_RABS_VERSION=2.1.43
        if [[ "$scenario" == wrong-tag ]]; then
            export TEST_CORE_VERSION=2.1.42 TEST_RABS_VERSION=2.1.42
        elif [[ "$scenario" == wrong-sidecar ]]; then
            export TEST_RABS_VERSION=2.1.42
        fi
        write_core_fixture "$RELEASE_DIR" rch rch-hook rchd
        if [[ "$scenario" == wrong-worker ]]; then
            printf '%s\n' '#!/bin/sh' 'echo "rch 0.1.0-test"' > "$RELEASE_DIR/rch-wkr"
            chmod +x "$RELEASE_DIR/rch-wkr"
        else
            write_core_fixture "$RELEASE_DIR" rch-wkr
        fi
        write_rabs_fixture "$RELEASE_DIR"
        tar -czf "$RELEASE_DIR/$core" -C "$RELEASE_DIR" rch rch-hook rchd rch-wkr
        tar -czf "$RELEASE_DIR/$sidecar" -C "$RELEASE_DIR" rabs-install
        for asset in "$core" "$sidecar"; do
            (
                cd "$RELEASE_DIR"
                if command -v sha256sum >/dev/null; then
                    sha256sum "$asset" > "$asset.sha256"
                else
                    shasum -a 256 "$asset" > "$asset.sha256"
                fi
                if [[ "$asset" == "$sidecar" && "$scenario" == bad-signature ]]; then
                    cp "$core.minisig" "$sidecar.minisig"
                else
                    minisign -Sm "$asset" -s "$TEST_DIR/test.key"
                fi
            )
        done
        run bash -euc '
            export RCH_INSTALLER_LIB=1
            source "$INSTALL_SCRIPT"
            MODE=local WITH_RABS=true REQUIRE_SIGNATURE=true VERSION=2.1.43
            TARGET=linux-x86_64 RELEASE_ARCHIVE_EXT=tar.gz
            RELEASE_TARGETS=(x86_64-unknown-linux-gnu)
            RELEASE_MINISIGN_PUBLIC_KEY=$(tail -1 "$TEST_DIR/test.pub")
            curl() {
                [[ "$1" == -fsSL && "$3" == -o ]] || return 97
                cp "$RELEASE_DIR/${2##*/}" "$4"
            }
            clone_and_build_from_source() { exit 97; }
            download_binaries
        '
        if [[ "$scenario" == valid ]]; then
            [[ "$status" -eq 0 && -x "$INSTALL_DIR/rch-wkr" ]]
            [[ $(cat "$RELEASE_DIR/activated") == */"$sidecar" ]]
        else
            [[ "$status" -ne 0 && ! -e "$RELEASE_DIR/activated" && ! -e "$INSTALL_DIR/rchd" ]]
            if [[ "$scenario" == wrong-worker ]]; then
                [[ "$output" == *"rch-wkr: unexpected --version response"* ]]
            elif [[ "$scenario" == wrong-tag ]]; then
                [[ "$output" == *"rchd: version 2.1.42 does not match 2.1.43"* ]]
            elif [[ "$scenario" == wrong-sidecar ]]; then
                [[ "$output" == *"rabs-install: version 2.1.42 does not match 2.1.43"* ]]
            else
                [[ "$output" == *"Minisign signature verification failed for $sidecar"* ]]
            fi
        fi
    done
}

@test "split build checks the frontend destination and rejects dangling links" {
    write_core_fixture "$TEST_DIR/daemon-release" rchd rch-wkr
    write_core_fixture "$TEST_DIR/wrapper-release" rch
    write_core_fixture "$TEST_DIR/hook-release" rch-hook
    ln -s "$TEST_DIR/absent" "$INSTALL_DIR/rch-hook"
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        MODE=local WITH_RABS=true SOURCE_HAS_HOOK_FRONTEND=true TARGET_DIR="$TEST_DIR"
        validate_split_binaries
    '
    [[ "$status" -ne 0 && "$output" == *"Unusable binary destination"*"/rch-hook"* ]]
    [[ -L "$INSTALL_DIR/rch-hook" && ! -e "$TEST_DIR/absent" ]]
}

@test "a destination created during daemon drain cannot redirect the staged client" {
    write_core_fixture "$TEST_DIR/pkg" rch
    write_core_fixture "$INSTALL_DIR" rch
    unset RCH_SKIP_DAEMON_RESTART
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        MODE=local EASY_MODE=true DAEMON_BINARY_INSTALLED=true
        system_rchd_service_active() { return 1; }
        restart_daemon_if_needed() {
            mv "$INSTALL_DIR/rch" "$TEST_DIR/old"
            mkdir "$INSTALL_DIR/rch"
        }
        install_binary_file "$TEST_DIR/pkg/rch" "$INSTALL_DIR/rch"
    '
    [[ "$status" -ne 0 && "$output" == *"Unusable binary destination"* ]]
    [[ -x "$TEST_DIR/old" && -d "$INSTALL_DIR/rch" ]]
    [[ -z $(ls -A "$INSTALL_DIR/rch") ]]
}

# ============================================================================
# Uninstall
# ============================================================================

@test "install.sh --uninstall removes binaries" {
    # Create mock binaries
    mkdir -p "$INSTALL_DIR"
    touch "$INSTALL_DIR/rch"
    touch "$INSTALL_DIR/rchd"
    touch "$INSTALL_DIR/rch-wkr"

    run_installer --uninstall --yes
    [[ "$status" -eq 0 ]]
    [[ ! -f "$INSTALL_DIR/rch" ]]
    [[ ! -f "$INSTALL_DIR/rchd" ]]
    [[ ! -f "$INSTALL_DIR/rch-wkr" ]]
}

# ============================================================================
# Color and UI detection
# ============================================================================

@test "install.sh respects RCH_NO_COLOR" {
    export RCH_NO_COLOR=1
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
    # Output should not contain ANSI escape codes
    [[ "$output" != *$'\033['* ]]
}

@test "install.sh respects NO_GUM" {
    export NO_GUM=1
    run bash "$INSTALL_SCRIPT" --help
    [[ "$status" -eq 0 ]]
}

# ============================================================================
# Worker mode
# ============================================================================

@test "install.sh --worker mode is recognized" {
    # Just test that the mode is accepted (will fail due to no source/binaries)
    run bash "$INSTALL_SCRIPT" --worker --help
    [[ "$status" -eq 0 ]]
    [[ "$output" == *"--worker"* ]]
}

# ============================================================================
# Proxy configuration
# ============================================================================

@test "install.sh detects HTTPS_PROXY" {
    export HTTPS_PROXY="http://private@proxy.example.com:8080"
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        setup_proxy
        [[ "${PROXY_ARGS[0]}" == --proxy && "${PROXY_ARGS[1]}" == "$HTTPS_PROXY" ]]
    '
    [[ "$status" -eq 0 && "$output" == *"HTTPS proxy"* && "$output" != *"private"* ]]
}

@test "install.sh detects HTTP_PROXY" {
    unset HTTPS_PROXY
    export HTTP_PROXY="http://private@proxy.example.com:8080"
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        setup_proxy
        [[ "${PROXY_ARGS[0]}" == --proxy && "${PROXY_ARGS[1]}" == "$HTTP_PROXY" ]]
    '
    [[ "$status" -eq 0 && "$output" == *"HTTP proxy"* && "$output" != *"private"* ]]
}

# ============================================================================
# Lock file handling
# ============================================================================

@test "lock file prevents concurrent installations" {
    echo "$$" > "$TEST_DIR/install.lock"
    run_installer --offline "$TEST_DIR/absent.tar.gz" --yes
    [[ "$status" -ne 0 && "$output" == *"Another installation is in progress"* ]]
    [[ $(cat "$TEST_DIR/install.lock") == "$$" ]]
}

# ============================================================================
# Directory creation
# ============================================================================

@test "install creates install directory" {
    local new_install_dir="$TEST_DIR/new_install_dir"
    export RCH_INSTALL_DIR="$new_install_dir"

    run bash -euc 'export RCH_INSTALLER_LIB=1; source "$INSTALL_SCRIPT"; create_directories'
    [[ "$status" -eq 0 && -d "$new_install_dir" ]]
}

@test "install creates config directory" {
    local new_config_dir="$TEST_DIR/new_config_dir"
    export RCH_CONFIG_DIR="$new_config_dir"

    run bash -euc 'export RCH_INSTALLER_LIB=1; source "$INSTALL_SCRIPT"; create_directories'
    [[ "$status" -eq 0 && -d "$new_config_dir" ]]
}

# ============================================================================
# Combined option tests
# ============================================================================

@test "install.sh accepts --yes flag" {
    run bash "$INSTALL_SCRIPT" --yes --help
    [[ "$status" -eq 0 ]]
}

@test "install.sh accepts -y as alias for --yes" {
    run bash "$INSTALL_SCRIPT" -y --help
    [[ "$status" -eq 0 ]]
}

@test "install.sh accepts multiple options" {
    run bash "$INSTALL_SCRIPT" --no-gum --yes --help
    [[ "$status" -eq 0 ]]
}

# ============================================================================
# Platform detection (basic)
# ============================================================================

@test "uname commands available for platform detection" {
    command -v uname
}

# ============================================================================
# Release assets
# ============================================================================

make_release_fixture() {
    export RELEASE_DIR="$TEST_DIR/release"
    export CORE_FILE=rch-v2.1.44-x86_64-unknown-linux-gnu.tar.gz
    export RCH_REQUIRED_PLATFORMS='linux-x86_64|tar.gz|x86_64-unknown-linux-gnu,x86_64-unknown-linux-musl,linux-x86_64'
    export RCH_OPTIONAL_PLATFORMS=
    mkdir "$RELEASE_DIR"
    write_core_fixture "$TEST_DIR/core" rch rch-hook rchd rch-wkr
    tar -czf "$RELEASE_DIR/$CORE_FILE" -C "$TEST_DIR/core" rch rch-hook rchd rch-wkr
    if command -v sha256sum >/dev/null; then
        DIGEST=$(sha256sum "$RELEASE_DIR/$CORE_FILE" | awk '{print $1}')
    else
        DIGEST=$(shasum -a 256 "$RELEASE_DIR/$CORE_FILE" | awk '{print $1}')
    fi
}

@test "release gate requires all DSR core targets and checks every candidate" {
    make_release_fixture
    unset RCH_REQUIRED_PLATFORMS
    local mac=rch-v2.1.44-aarch64-apple-darwin.tar.gz
    local arm=rch-v2.1.44-aarch64-unknown-linux-gnu.tar.gz
    local musl=rch-v2.1.44-x86_64-unknown-linux-musl.tar.gz
    # These are shell fixtures for packaging coverage, not native builds.
    cp "$RELEASE_DIR/$CORE_FILE" "$RELEASE_DIR/$mac"
    printf '%s  %s\n' "$DIGEST" "$CORE_FILE" "$DIGEST" "$mac" > "$RELEASE_DIR/SHA256SUMS"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -ne 0 && "$output" == *"linux-aarch64"* ]]
    cp "$RELEASE_DIR/$CORE_FILE" "$RELEASE_DIR/$arm"
    printf '%s *%s\r\n' "$DIGEST" "$arm" >> "$RELEASE_DIR/SHA256SUMS"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -eq 0 ]]
    cp "$RELEASE_DIR/$CORE_FILE" "$RELEASE_DIR/$musl"
    printf '%s\n' "$DIGEST" > "$RELEASE_DIR/$musl.sha256"
    echo changed >> "$RELEASE_DIR/$musl"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -ne 0 && "$output" == *"invalid checksum for $musl"* ]]
}

@test "release gate binds a checksum to one file and never rescues a bad sidecar" {
    make_release_fixture
    printf '%s  rabs.tar.gz\n' "$DIGEST" > "$RELEASE_DIR/checksums.txt"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -ne 0 && "$output" == *"invalid checksum for $CORE_FILE"* ]]
    printf '%s  ./%s\n' "$DIGEST" "$CORE_FILE" >> "$RELEASE_DIR/checksums.txt"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -eq 0 ]]
    printf '%s  %s\n' "$DIGEST" "$CORE_FILE" "$DIGEST" "$CORE_FILE" > "$RELEASE_DIR/SHA256SUMS"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -ne 0 && "$output" == *"ambiguous"* ]]
    printf '%s\n' "$DIGEST" > "$RELEASE_DIR/$CORE_FILE.sha256"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -eq 0 ]]
    echo malformed >> "$RELEASE_DIR/$CORE_FILE.sha256"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -ne 0 && "$output" == *"invalid checksum for $CORE_FILE"* ]]
}

@test "installer downloads short tagged aliases with checksums.txt and stops on a bad preferred manifest" {
    make_release_fixture
    local alias_file=rch-v2.1.44-linux-x86_64.tar.gz
    mkdir "$TEST_DIR/short"
    cp "$RELEASE_DIR/$CORE_FILE" "$TEST_DIR/short/$alias_file"
    export RELEASE_DIR="$TEST_DIR/short"
    printf '%s *%s\n' "$DIGEST" "$alias_file" > "$RELEASE_DIR/checksums.txt"
    local probe='
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        MODE=local WITH_RABS=false VERSION=2.1.44 REQUIRE_SIGNATURE=false
        uname() { if [[ "$1" == -s ]]; then echo Linux; else echo x86_64; fi; }
        detect_platform
        curl() {
            [[ "$1" == -fsSL && "$3" == -o && "$2" == */releases/download/v2.1.44/* ]] || return 97
            echo "${2##*/}" >> "$TEST_DIR/requests"
            cp "$RELEASE_DIR/${2##*/}" "$4"
        }
        clone_and_build_from_source() { exit 97; }
        download_binaries
    '
    run bash -euc "$probe"
    [[ "$status" -eq 0 && -x "$INSTALL_DIR/rch-hook" ]]
    cmp "$TEST_DIR/core/rch" "$INSTALL_DIR/rch"
    printf '%s  unrelated.tar.gz\n' "$DIGEST" > "$RELEASE_DIR/SHA256SUMS"
    run bash -euc "$probe"
    [[ "$status" -ne 0 && "$output" == *"Checksum missing, malformed or ambiguous"* ]]
    [[ "$(grep -cxF checksums.txt "$TEST_DIR/requests")" == 1 ]]
}

@test "a valid digest cannot rescue an incomplete core or pair RABS with musl" {
    make_release_fixture
    local alias_file=rch-v2.1.44-linux-x86_64.tar.gz
    tar -czf "$RELEASE_DIR/$alias_file" -C "$TEST_DIR/core" rch rchd rch-wkr
    (
        cd "$RELEASE_DIR"
        if command -v sha256sum >/dev/null; then
            sha256sum "$alias_file" > "$alias_file.sha256"
        else
            shasum -a 256 "$alias_file" > "$alias_file.sha256"
        fi
    )
    printf '%s\n' "$DIGEST" > "$RELEASE_DIR/$CORE_FILE.sha256"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -ne 0 && "$output" == *"invalid core archive"* ]]
    local musl=rch-v2.1.44-x86_64-unknown-linux-musl.tar.gz
    mkdir "$TEST_DIR/musl"
    cp "$RELEASE_DIR/$CORE_FILE" "$TEST_DIR/musl/$musl"
    printf '%s\n' "$DIGEST" > "$TEST_DIR/musl/$musl.sha256"
    touch "$TEST_DIR/musl/rabs-v2.1.44-x86_64-unknown-linux-gnu.tar.gz"
    run bash "$RELEASE_GATE" --dir "$TEST_DIR/musl" --tag v2.1.44 --require-rabs
    [[ "$status" -ne 0 && "$output" == *"requires matching core $CORE_FILE"* ]]
}

@test "optional targets may be absent but advertised bytes must verify" {
    make_release_fixture
    export RCH_OPTIONAL_PLATFORMS='macos-x86_64|tar.gz|x86_64-apple-darwin'
    printf '%s\n' "$DIGEST" > "$RELEASE_DIR/$CORE_FILE.sha256"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -eq 0 && "$output" == *"macos-x86_64"* ]]
    local mac=rch-v2.1.44-x86_64-apple-darwin.tar.gz
    cp "$RELEASE_DIR/$CORE_FILE" "$RELEASE_DIR/$mac"
    printf '%064d\n' 0 > "$RELEASE_DIR/$mac.sha256"
    run bash "$RELEASE_GATE" --dir "$RELEASE_DIR" --tag v2.1.44
    [[ "$status" -ne 0 && "$output" == *"invalid checksum for $mac"* ]]
}

@test "a split release cannot shadow its verified RABS archive with an embedded installer" {
    make_release_fixture
    mkdir "$TEST_DIR/split"
    cp "$TEST_DIR/core/rch" "$TEST_DIR/core/rabs-install"
    (
        cd "$TEST_DIR/split"
        tar -czf "$CORE_FILE" -C "$TEST_DIR/core" rch rch-hook rchd rch-wkr rabs-install
        if command -v sha256sum >/dev/null; then
            sha256sum "$CORE_FILE" > SHA256SUMS
        else
            shasum -a 256 "$CORE_FILE" > SHA256SUMS
        fi
        touch rabs-v2.1.44-x86_64-unknown-linux-gnu.tar.gz
    )
    run bash "$RELEASE_GATE" --dir "$TEST_DIR/split" --tag v2.1.44 --require-rabs
    [[ "$status" -ne 0 && "$output" == *"embedded rabs-install shadows"* ]]
}

@test "published mode verifies advertised bytes and enforces --require-rabs" {
    make_release_fixture
    printf '%s  %s\n' "$DIGEST" "$CORE_FILE" > "$RELEASE_DIR/SHA256SUMS"
    cat > "$TEST_DIR/tools/gh" <<'EOF'
#!/usr/bin/env bash
set -eu
[[ "$1" == release && "$3" == v2.1.44 && "$*" == *"--repo owner/repo"* ]]
case "$2" in
    view) printf '%s\n' "$CORE_FILE" SHA256SUMS; exit 0 ;;
    download) shift 3 ;;
    *) exit 97 ;;
esac
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir) stage=$2 ;;
        --repo) [[ "$2" == owner/repo ]] ;;
        --pattern)
            if [[ "$2" != "${OMIT:-}" ]]; then cp "$RELEASE_DIR/$2" "$stage/$2"; fi ;;
        *) exit 97 ;;
    esac
    shift 2
done
EOF
    chmod +x "$TEST_DIR/tools/gh"
    run bash "$RELEASE_GATE" --gh-release v2.1.44 --repo owner/repo
    [[ "$status" -eq 0 ]]
    run bash "$RELEASE_GATE" --gh-release v2.1.44 --repo owner/repo --require-rabs
    [[ "$status" -ne 0 && "$output" == *"required RABS archive missing"* ]]
    export OMIT=SHA256SUMS
    run bash "$RELEASE_GATE" --gh-release v2.1.44 --repo owner/repo
    [[ "$status" -ne 0 && "$output" == *"missing advertised asset SHA256SUMS"* ]]
    unset OMIT
    echo changed >> "$RELEASE_DIR/$CORE_FILE"
    run bash "$RELEASE_GATE" --gh-release v2.1.44 --repo owner/repo
    [[ "$status" -ne 0 && "$output" == *"invalid checksum for $CORE_FILE"* ]]
}

# ============================================================================
# Checksum verification (using test data)
# ============================================================================

@test "SHA256 tool is available" {
    command -v sha256sum || command -v shasum
}

@test "checksum verification accepts matching bytes and rejects a changed payload" {
    # Create test file
    local test_file="$TEST_DIR/test_file"
    echo "test content" > "$test_file"

    # Compute checksum
    local checksum
    if command -v sha256sum > /dev/null 2>&1; then
        checksum=$(sha256sum "$test_file" | awk '{print $1}')
    else
        checksum=$(shasum -a 256 "$test_file" | awk '{print $1}')
    fi

    printf '%s  test_file\n' "$checksum" > "$TEST_DIR/manifest"
    local check='export RCH_INSTALLER_LIB=1; source "$INSTALL_SCRIPT"
        verify_checksum "$TEST_DIR/test_file" "$TEST_DIR/manifest" test_file'
    run bash -euc "$check"
    [[ "$status" -eq 0 && "$output" == *"Checksum verified"* ]]
    echo changed >> "$test_file"
    run bash -euc "$check"
    [[ "$status" -ne 0 && "$output" == *"Checksum verification failed"* ]]
}

# ============================================================================
# From-source mode
# ============================================================================

@test "install.sh --from-source requires cargo" {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        FROM_SOURCE=true
        command_exists() { [[ "$1" != cargo && "$1" != rustc ]]; }
        check_prerequisites
    '
    [[ "$status" -ne 0 && "$output" == *"cargo not found (required for source build)"* ]]
}

@test "unverified Rustup bytes never execute or reach the source clone" {
    printf '%s\n' '#!/bin/sh' 'touch "$TEST_DIR/executed"' > "$TEST_DIR/unverified"
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        TARGET=linux-x86_64 VERSION=2.1.44
        command_exists() {
            case "$1" in cargo|rustc|rustup) return 1 ;; *) command -v "$1" >/dev/null ;; esac
        }
        curl() {
            while [[ $# -gt 1 ]]; do
                if [[ "$1" == -o ]]; then cp "$TEST_DIR/unverified" "$2"; return; fi
                shift
            done
            return 97
        }
        git() { touch "$TEST_DIR/cloned"; return 97; }
        clone_and_build_from_source
    '
    [[ "$status" -ne 0 && "$output" == *"Checksum verification failed"* ]]
    [[ ! -e "$TEST_DIR/executed" && ! -e "$TEST_DIR/cloned" ]]
}

@test "unknown Rustup targets stop before download" {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        TARGET=unknown
        download_rustup_init "$TEST_DIR"
    '
    [[ "$status" -ne 0 && "$output" == *"No verified Rustup bootstrap"* ]]
    [[ ! -e "$TEST_DIR/rustup-init" ]]
}

@test "failed nightly provisioning stops before cloning or building" {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        VERSION=2.1.44
        command_exists() { [[ "$1" != cargo ]]; }
        rustup() { echo "$*" > "$TEST_DIR/rustup"; return 23; }
        git() { touch "$TEST_DIR/cloned"; return 97; }
        clone_and_build_from_source
    '
    [[ "$status" -ne 0 && "$output" == *"Failed to install Rust"* ]]
    [[ $(cat "$TEST_DIR/rustup") == "toolchain install nightly" && ! -e "$TEST_DIR/cloned" ]]
}

@test "Rustup success still requires both toolchain commands on PATH" {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        rustup() { [[ "$*" == "toolchain install nightly" ]]; }
        command_exists() { [[ "$1" != rustc ]]; }
        install_rust_toolchain
    '
    [[ "$status" -ne 0 && "$output" == *"cargo and rustc"* ]]
}

# Compiler/activation doubles exercise the real source-build orchestration.
# They do not compile Rust, activate generations, or start an interpreter.
@test "RABS source build includes the native Cargo frontend in the wrapper profile" {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        USE_GUM=false
        USE_COLOR=false
        WITH_RABS=true
        SOURCE_BUILD_TARGET_DIR="$TEST_DIR/custom target"
        SOURCE_BUILD_HOST=x86_64-unknown-linux-gnu
        TARGET_DIR="$SOURCE_BUILD_TARGET_DIR/$SOURCE_BUILD_HOST"
        calls=0
        cargo() {
            calls=$((calls + 1))
            printf "%s\n" "$@" > "$TEST_DIR/cargo-$calls"
        }
        install_rabs_toolset() {
            printf "%s\n" "$@" > "$TEST_DIR/installation"
        }
        build_rabs_toolset "$TEST_DIR/checkout"
        [[ $calls == 2 ]]
    '
    [[ "$status" -eq 0 ]]
    grep -Fx -- 'cargo-rabs' "$TEST_DIR/cargo-1"
    grep -Fx -- 'rabs-cargo' "$TEST_DIR/cargo-1"
    grep -Fx -- 'rabs-recover' "$TEST_DIR/cargo-1"
    grep -Fx -- 'rabs-wrap' "$TEST_DIR/cargo-1"
    grep -Fx -- 'rabs-install' "$TEST_DIR/cargo-1"
    grep -Fx -- 'rabs-cli/installer' "$TEST_DIR/cargo-1"
    grep -Fx -- 'rabsd' "$TEST_DIR/cargo-2"
    grep -Fx -- 'rabs-wkr' "$TEST_DIR/cargo-2"
    grep -Fx -- 'rabs-cargo-root' "$TEST_DIR/cargo-2"
    grep -Fx -- 'rabs-delivery-cas' "$TEST_DIR/cargo-2"
    grep -Fx -- 'wrapper-release' "$TEST_DIR/cargo-1"
    grep -Fx -- 'daemon-release' "$TEST_DIR/cargo-2"
    grep -Fx -- "$TEST_DIR/custom target" "$TEST_DIR/cargo-1"
    grep -Fx -- "$TEST_DIR/custom target" "$TEST_DIR/cargo-2"
    grep -Fx -- 'x86_64-unknown-linux-gnu' "$TEST_DIR/cargo-1"
    grep -Fx -- 'x86_64-unknown-linux-gnu' "$TEST_DIR/cargo-2"
    grep -Fx -- "$TEST_DIR/custom target/x86_64-unknown-linux-gnu/wrapper-release/rabs-install" "$TEST_DIR/installation"
    grep -Fx -- '--from-build' "$TEST_DIR/installation"
    grep -Fx -- "$TEST_DIR/custom target/x86_64-unknown-linux-gnu" "$TEST_DIR/installation"
}

@test "RABS source build refuses activation when the Cargo subcommand fails to build" {
    run bash -euc '
        export RCH_INSTALLER_LIB=1
        source "$INSTALL_SCRIPT"
        USE_GUM=false
        USE_COLOR=false
        WITH_RABS=true
        SOURCE_BUILD_TARGET_DIR="$TEST_DIR/custom target"
        SOURCE_BUILD_HOST=x86_64-unknown-linux-gnu
        TARGET_DIR="$SOURCE_BUILD_TARGET_DIR/$SOURCE_BUILD_HOST"
        calls=0
        cargo() {
            calls=$((calls + 1))
            printf "%s\n" "$@" > "$TEST_DIR/cargo-$calls"
            for argument in "$@"; do
                if [[ $argument == cargo-rabs ]]; then return 23; fi
            done
        }
        install_rabs_toolset() {
            printf "%s\n" "$@" > "$TEST_DIR/installation"
        }
        build_rabs_toolset "$TEST_DIR/checkout"
    '
    [[ "$status" -ne 0 ]]
    [[ "$output" == *"RABS wrapper/operator build failed"* ]]
    [[ -f "$TEST_DIR/cargo-1" ]]
    [[ ! -e "$TEST_DIR/cargo-2" ]]
    [[ ! -e "$TEST_DIR/installation" ]]
}

# ============================================================================
# Service installation flags
# ============================================================================

@test "install.sh --install-service flag accepted" {
    run bash "$INSTALL_SCRIPT" --install-service --help
    [[ "$status" -eq 0 ]]
}
