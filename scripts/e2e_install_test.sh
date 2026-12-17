#!/usr/bin/env bash
# e2e_install_test.sh - End-to-end tests for RCH installer
#
# Tests the full installation flow in an isolated environment.
# Run from project root: ./scripts/e2e_install_test.sh
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
export PROJECT_ROOT
TEST_DIR=$(mktemp -d)
LOG_FILE="$TEST_DIR/e2e_install.log"

# Structured JSONL logging
# shellcheck disable=SC1091
source "$SCRIPT_DIR/test_lib.sh"
init_test_log "$(basename "${BASH_SOURCE[0]}" .sh)"

# Test counters
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

# ============================================================================
# Utilities
# ============================================================================

log() {
    echo "[$(date -Iseconds)] $*" | tee -a "$LOG_FILE"
    log_json execute "$*"
}

pass() {
    TESTS_PASSED=$((TESTS_PASSED + 1))
    log "PASS: $1"
}

fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    log "FAIL: $1"
}

start_test() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Test $TESTS_RUN: $1"
}

cleanup() {
    log "Cleaning up test directory: $TEST_DIR"
    rm -rf "$TEST_DIR"
}

trap '_test_lib_cleanup; cleanup' EXIT

# ============================================================================
# Setup
# ============================================================================

log "=== RCH Installer E2E Test Suite ==="
log "Project root: $PROJECT_ROOT"
log "Test directory: $TEST_DIR"
log "Log file: $LOG_FILE"
echo ""

# Verify install.sh exists
if [[ ! -f "$PROJECT_ROOT/install.sh" ]]; then
    log "ERROR: install.sh not found at $PROJECT_ROOT/install.sh"
    test_fail "install.sh missing"
fi

# Stub systemd tools to avoid touching real services during tests.
create_systemd_stubs() {
    local bin_dir="$1"
    mkdir -p "$bin_dir"

    cat > "$bin_dir/systemctl" << 'EOF'
#!/usr/bin/env bash
if [[ -n "${SYSTEMCTL_LOG:-}" ]]; then
    echo "systemctl $*" >> "$SYSTEMCTL_LOG"
fi
if [[ "${SYSTEMCTL_MODE:-ok}" == "missing" ]]; then
    exit 1
fi
if [[ "${1:-}" == "is-active" ]] && [[ "${2:-}" == "--quiet" ]] && [[ "${3:-}" == "rchd.service" ]]; then
    if [[ "${SYSTEM_RCHD_ACTIVE:-0}" == "1" ]]; then
        exit 0
    fi
    exit 3
fi
exit 0
EOF
    chmod +x "$bin_dir/systemctl"

    cat > "$bin_dir/loginctl" << 'EOF'
#!/usr/bin/env bash
if [[ -n "${SYSTEMCTL_LOG:-}" ]]; then
    echo "loginctl $*" >> "$SYSTEMCTL_LOG"
fi
if [[ "$1" == "show-user" ]]; then
    echo "Linger=yes"
fi
exit 0
EOF
    chmod +x "$bin_dir/loginctl"
}

create_launchd_stubs() {
    local bin_dir="$1"
    mkdir -p "$bin_dir"

    cat > "$bin_dir/launchctl" << 'EOF'
#!/usr/bin/env bash
#
# Minimal launchctl stub for installer tests.
# - Logs calls to $LAUNCHCTL_LOG
# - Supports `launchctl list` output via $LAUNCHCTL_LIST_OUTPUT
if [[ -n "${LAUNCHCTL_LOG:-}" ]]; then
    echo "launchctl $*" >> "$LAUNCHCTL_LOG"
fi

if [[ "${1:-}" == "list" ]]; then
    if [[ -n "${LAUNCHCTL_LIST_OUTPUT:-}" ]]; then
        echo "${LAUNCHCTL_LIST_OUTPUT}"
    fi
    exit 0
fi
exit 0
EOF
    chmod +x "$bin_dir/launchctl"
}

create_prompt_tarball() {
    local name="$1"
    local pkg_dir="$TEST_DIR/${name}_pkg"
    local tarball="$TEST_DIR/${name}.tar.gz"

    mkdir -p "$pkg_dir"

    # STUB CONTRACT: these fixtures must never be mistakable for the real
    # binaries. Every invocation announces itself on stderr, and anything
    # other than --version and the exact role query FAILS with exit 97. `doctor` must
    # never fake success: a stub that answered "All checks passed" while
    # silently no-oping real commands masked a broken PATH for five days
    # (2026-07-11..16 incident).
    cat > "$pkg_dir/rch" << 'EOF'
#!/bin/bash
echo "rch TEST STUB (e2e_install_test.sh fixture) — NOT the real rch" >&2
case "$*" in
    --version) echo "rch 0.1.0-test" ;;
    "--color never config get general.role") echo worker ;;
    *)
        echo "rch TEST STUB: refusing to fake '$*'" >&2
        exit 97
        ;;
esac
EOF
    chmod +x "$pkg_dir/rch"

    cat > "$pkg_dir/rchd" << 'EOF'
#!/bin/bash
echo "rchd TEST STUB (e2e_install_test.sh fixture) — NOT the real rchd" >&2
case "$1" in
    --version) echo "rchd 0.1.0-test" ;;
    *)
        echo "rchd TEST STUB: refusing to fake '$*'" >&2
        exit 97
        ;;
esac
EOF
    chmod +x "$pkg_dir/rchd"

    cat > "$pkg_dir/rch-wkr" << 'EOF'
#!/bin/bash
echo "rch-wkr TEST STUB (e2e_install_test.sh fixture) — NOT the real rch-wkr" >&2
case "$1" in
    --version) echo "rch-wkr 0.1.0-test" ;;
    *)
        echo "rch-wkr TEST STUB: refusing to fake '$*'" >&2
        exit 97
        ;;
esac
EOF
    chmod +x "$pkg_dir/rch-wkr"

    tar -czf "$tarball" -C "$pkg_dir" rch rchd rch-wkr
    echo "$tarball"
}

# Keep installer locks, services and legacy socket cleanup away from the host.
# Service-manager tests below use their own recording stubs.
run_local_installer() {
    local root="$1"
    shift
    mkdir -p "$root/home" "$root/tmp" "$root/runtime"
    HOME="$root/home" TMPDIR="$root/tmp" XDG_RUNTIME_DIR="$root/runtime" \
    XDG_CONFIG_HOME="$root/home/.config" XDG_CACHE_HOME="$root/home/.cache" \
    RCH_INSTALL_DIR="$root/bin" RCH_RABS_INSTALL_DIR="$root/bin" RCH_CONFIG_DIR="$root/config" \
    RCH_SOCKET_PATH="$root/runtime/rch.sock" RCH_RUNTIME_DIR="$root/runtime" \
    RCH_NO_HOOK=1 RCH_NO_RC=1 NO_GUM=1 RCH_SKIP_SKILL=1 \
    RCH_SKIP_DAEMON_RESTART=1 RCH_INSTALLER_LIB=1 bash -euc '
        source "$PROJECT_ROOT/install.sh"
        LOCK_FILE="$HOME/install.lock"
        systemctl() { return 1; }
        launchctl() { return 1; }
        resolve_uninstall_socket_paths() { echo "$RCH_SOCKET_PATH"; }
        main "$@"
    ' installer-test "$@"
}

run_install_case() (
    local install_dir="$1"
    local config_dir="$2"
    local tarball="$3"
    local extra_args="$4"
    local input_data="$5"
    local use_script="$6"
    local stub_bin="$7"
    local systemctl_log="$8"
    local systemctl_mode="$9"
    local home_dir="${10:-}"

    # SAFETY: the installer must NEVER see the tester's real HOME. Running
    # install.sh with the real HOME let its "Add to PATH?" step append the
    # test fixture's bin dir (containing stub rch binaries) to the real
    # ~/.zshrc — silently shadowing the production rch for every shell
    # (2026-07-11..16 incident). Every case gets a sandbox HOME, and
    # RCH_NO_RC=1 is exported as a second, independent layer.
    if [[ -z "$home_dir" ]]; then
        home_dir="$TEST_DIR/sandbox_home_${TEST_COUNT:-0}_$RANDOM"
    fi
    mkdir -p "$home_dir" "$home_dir/tmp" "$home_dir/runtime"
    export HOME="$home_dir" TMPDIR="$home_dir/tmp" XDG_RUNTIME_DIR="$home_dir/runtime"
    export XDG_CONFIG_HOME="$HOME/.config" XDG_CACHE_HOME="$HOME/.cache"
    export RCH_RUNTIME_DIR="$XDG_RUNTIME_DIR" RCH_SOCKET_PATH="$XDG_RUNTIME_DIR/rch.sock"
    export PATH="$stub_bin:$PATH" SYSTEMCTL_LOG="$systemctl_log" SYSTEMCTL_MODE="$systemctl_mode"
    export RCH_INSTALL_DIR="$install_dir" RCH_CONFIG_DIR="$config_dir" RCH_SKIP_DOCTOR=1
    export RCH_NO_HOOK=1 RCH_NO_RC=1 NO_GUM=1 RCH_SKIP_SKILL=1 RCH_INSTALLER_LIB=1
    unset RCH_SKIP_DAEMON_RESTART
    local -a options=() runner
    read -r -a options <<< "$extra_args"
    runner=(bash -euc "source \"\$PROJECT_ROOT/install.sh\"; LOCK_FILE=\"\$HOME/install.lock\"; main \"\$@\""
        installer-test --offline "$tarball" ${options[@]+"${options[@]}"})

    if [[ "$use_script" == "true" ]]; then
        if command -v script >/dev/null 2>&1; then
            if [[ "$(uname -s)" == Darwin ]]; then
                printf '%s' "$input_data" | script -q /dev/null "${runner[@]}" 2>&1
            else
                local cmd
                printf -v cmd '%q ' "${runner[@]}"
                printf '%s' "$input_data" | SHELL=/bin/bash script -qe /dev/null -c "$cmd" 2>&1
            fi
        else
            log "SKIP: script command not available for interactive prompt test"
            return 2
        fi
    else
        printf '%s' "$input_data" | "${runner[@]}" 2>&1
    fi
)

# ============================================================================
# Test 1: Help output
# ============================================================================

test_help() {
    start_test "Help output"

    local output
    output=$("$PROJECT_ROOT/install.sh" --help 2>&1) || true

    if [[ "$output" == *"RCH Installer"* ]]; then
        pass "Help shows installer name"
    else
        fail "Help should show 'RCH Installer'"
    fi

    if [[ "$output" == *"--worker"* ]]; then
        pass "Help mentions --worker option"
    else
        fail "Help should mention --worker option"
    fi

    if [[ "$output" == *"--easy-mode"* ]]; then
        pass "Help mentions --easy-mode option"
    else
        fail "Help should mention --easy-mode option"
    fi

    if [[ "$output" == *"--install-service"* ]]; then
        pass "Help mentions --install-service option"
    else
        fail "Help should mention --install-service option"
    fi

    if [[ "$output" == *"RCH_INSTALL_DIR"* ]]; then
        pass "Help documents environment variables"
    else
        fail "Help should document environment variables"
    fi
}

# ============================================================================
# Test 2: Verify-only on fresh system
# ============================================================================

test_verify_only() {
    start_test "Verify-only fails when not installed"

    local test_install_dir="$TEST_DIR/verify_test/bin"
    mkdir -p "$test_install_dir"

    local verify_home="$TEST_DIR/verify_test/home"
    mkdir -p "$verify_home"
    local output
    local status=0
    output=$(HOME="$verify_home" \
             RCH_INSTALL_DIR="$test_install_dir" \
             RCH_CONFIG_DIR="$TEST_DIR/verify_test/config" \
             RCH_NO_HOOK=1 \
             RCH_NO_RC=1 \
             NO_GUM=1 \
             "$PROJECT_ROOT/install.sh" --verify-only 2>&1) || status=$?

    if [[ $status -ne 0 ]]; then
        pass "Verify-only fails correctly when not installed"
    else
        fail "Verify-only should fail when binaries not present"
    fi
}

# ============================================================================
# Test 3: Offline install from tarball
# ============================================================================

test_offline_install() {
    start_test "Offline install from tarball"

    local install_dir="$TEST_DIR/offline_install/bin"
    local tarball output
    tarball=$(create_prompt_tarball offline)
    if ! output=$(run_local_installer "$TEST_DIR/offline_install" --offline "$tarball" --skip-daemon --yes 2>&1); then
        fail "Offline install failed: $output"
        return
    fi
    if [[ "$output" == *"Installation verified"* && -x "$install_dir/rch-wkr" ]]; then
        pass "Offline install verified the complete legacy toolset"
    else
        fail "Offline install did not verify the worker"
    fi

    if [[ -x "$install_dir/rch" ]]; then
        pass "rch binary installed from tarball"
    else
        fail "rch binary not installed from tarball"
    fi

    if [[ -x "$install_dir/rchd" ]]; then
        pass "rchd binary installed from tarball"
    else
        fail "rchd binary not installed from tarball"
    fi

    # Verify binaries work
    if "$install_dir/rch" --version | grep -q "0.1.0-test"; then
        pass "Installed rch binary is functional"
    else
        fail "Installed rch binary not functional"
    fi
}

# ============================================================================
# Optional Linux GNU release check. Supply authenticated archives explicitly.
# Probe a second time in a fresh process so an extracted helper cannot mask a
# missing or broken installed launcher.
# ============================================================================

test_native_rabs_install() {
    start_test "Native RABS archive activation and verification"
    local root="$TEST_DIR/native" archive="${RCH_INSTALL_E2E_ARCHIVE:-}"
    local output generation binary
    if [[ -z "$archive" || ! -f "$archive" ]]; then
        fail "Set RCH_INSTALL_E2E_ARCHIVE to an authenticated core release archive"
        return
    fi
    mkdir -p "$root/bin"
    chmod 755 "$root/bin"
    if ! output=$(SHELL=/bin/sh run_local_installer "$root" --offline "$archive" --with-rabs --skip-daemon --yes 2>&1); then
        printf '%s\n' "$output" >&2
        fail "Native RABS activation failed"
        return
    fi
    if ! generation=$(readlink "$root/bin/.rabs-current") || [[ "$generation" != .rabs-versions/gen-* ]]; then
        fail "Native installer did not publish a generation"
        return
    fi
    for binary in rch rch-hook rchd rch-wkr; do
        if [[ ! -x "$root/bin/$binary" || -L "$root/bin/$binary" ]]; then
            fail "Missing regular core executable $binary"
            return
        fi
    done
    for binary in rabs-install cargo-rabs rabs-cargo rabs-recover rabs-wrap rabsd rabs-wkr rabs-cargo-root rabs-delivery-cas; do
        if [[ ! -x "$root/bin/$binary" || $(readlink "$root/bin/$binary") != ".rabs-current/$binary" ]]; then
            fail "$binary does not point to the active generation"
            return
        fi
    done
    pass "Found four core executables and nine RABS launchers"
    if output=$(run_local_installer "$root" --verify-only --with-rabs 2>&1) &&
       [[ "$output" == *"RABS toolset launch checks passed"* && "$output" == *"Installation verified"* &&
          $(readlink "$root/bin/.rabs-current") == "$generation" ]]; then
        pass "Installed native helper probed $generation without switching generations"
    else
        printf '%s\n' "$output" >&2
        fail "Independent RABS verification failed"
    fi
}

# ============================================================================
# Test 4: Uninstall
# ============================================================================

test_uninstall() {
    start_test "Uninstall"

    local install_dir="$TEST_DIR/uninstall_test/bin"
    local config_dir="$TEST_DIR/uninstall_test/config"

    mkdir -p "$install_dir" "$config_dir"

    # Create mock binaries
    touch "$install_dir/rch"
    touch "$install_dir/rchd"
    touch "$install_dir/rch-wkr"
    chmod +x "$install_dir/rch" "$install_dir/rchd" "$install_dir/rch-wkr"

    # Create mock config
    echo "test config" > "$config_dir/daemon.toml"

    local output
    if ! output=$(run_local_installer "$TEST_DIR/uninstall_test" --uninstall --yes 2>&1); then
        fail "Uninstall failed: $output"
        return
    fi

    if [[ ! -f "$install_dir/rch" ]]; then
        pass "rch binary removed"
    else
        fail "rch binary should be removed"
    fi

    if [[ ! -f "$install_dir/rchd" ]]; then
        pass "rchd binary removed"
    else
        fail "rchd binary should be removed"
    fi

    if [[ ! -f "$install_dir/rch-wkr" ]]; then
        pass "rch-wkr binary removed"
    else
        fail "rch-wkr binary should be removed"
    fi

    # Config should be preserved (user must explicitly remove)
    if [[ -f "$config_dir/daemon.toml" ]]; then
        pass "Config preserved after uninstall"
    else
        fail "Config should be preserved after uninstall"
    fi
}

# ============================================================================
# Test 5: Worker mode toolchain verification
# ============================================================================

test_worker_mode() {
    start_test "Worker-only verification"
    local root="$TEST_DIR/worker_test" output tarball
    mkdir -p "$root/bin"
    if output=$(run_local_installer "$root" --worker --verify-only 2>&1); then
        fail "Worker verification accepted an empty installation"
        return
    fi
    tarball=$(create_prompt_tarball worker)
    tar -xzf "$tarball" -C "$root/bin" rch-wkr
    if output=$(run_local_installer "$root" --worker --verify-only 2>&1) &&
       [[ "$output" == *"rch-wkr: 0.1.0-test"* ]]; then
        pass "Verified the worker independently of the dispatcher"
    else
        fail "Worker-only verification failed: $output"
    fi
}

# ============================================================================
# Test 6: Service installation flag
# ============================================================================

test_service_install() {
    start_test "Service installation option"

    local output
    output=$("$PROJECT_ROOT/install.sh" --help 2>&1) || true

    if [[ "$output" == *"--install-service"* ]]; then
        pass "Service installation option documented"
    else
        fail "Service installation option should be documented"
    fi
}

# ============================================================================
# Test 7: Offline easy mode keeps agent discovery local
# ============================================================================

test_easy_mode() {
    start_test "Offline easy mode"
    local tarball output
    tarball=$(create_prompt_tarball easymode)
    if output=$(run_local_installer "$TEST_DIR/easymode_install" --offline "$tarball" --easy-mode --no-service --yes 2>&1) &&
       [[ "$output" == *"Detecting AI coding agents"* && "$output" == *"skipping fleet sync and doctor"* &&
          "$output" != *"Running post-install diagnostics"* && "$output" != *"Upgrading worker fleet"* ]]; then
        pass "Offline easy mode detects agents and skips network operations"
    else
        fail "Offline easy mode failed: $output"
    fi
}

# ============================================================================
# Test 8: Color and Gum detection
# ============================================================================

test_ui_detection() {
    start_test "UI detection (color, Gum)"

    # Test with color disabled
    local output
    local status=0
    output=$(RCH_NO_COLOR=1 NO_GUM=1 "$PROJECT_ROOT/install.sh" --help 2>&1) || status=$?

    if [[ $status -eq 0 ]]; then
        pass "Works with color disabled"
    else
        fail "Should work with color disabled"
    fi

    # Test with Gum disabled
    output=$(NO_GUM=1 "$PROJECT_ROOT/install.sh" --help 2>&1) || status=$?

    if [[ $status -eq 0 ]]; then
        pass "Works with Gum disabled"
    else
        fail "Should work with Gum disabled"
    fi
}

# ============================================================================
# Test 9: WSL detection
# ============================================================================

test_wsl_detection() {
    start_test "WSL detection code path"

    # Simulate the kernel marker without depending on the test host.
    local output
    if output=$(RCH_INSTALLER_LIB=1 bash -euc '
        source "$PROJECT_ROOT/install.sh"
        uname() { if [[ "$1" == -s ]]; then echo Linux; else echo x86_64; fi; }
        grep() { [[ "$*" == "-qi microsoft /proc/version" ]]; }
        detect_platform
    ' 2>&1) && [[ "$output" == *"WSL detected"* && "$output" == *"linux-x86_64"* ]]; then
        pass "Linux platform detection reports the WSL warning"
    else
        fail "WSL detection failed: $output"
    fi
}

# ============================================================================
# Test 10: Proxy configuration
# ============================================================================

test_proxy_config() {
    start_test "Proxy configuration"

    local output
    output=$("$PROJECT_ROOT/install.sh" --help 2>&1) || true

    if [[ "$output" == *"HTTPS_PROXY"* ]]; then
        pass "HTTPS_PROXY documented"
    else
        fail "HTTPS_PROXY should be documented"
    fi

    if [[ "$output" == *"HTTP_PROXY"* ]]; then
        pass "HTTP_PROXY documented"
    else
        fail "HTTP_PROXY should be documented"
    fi

    if [[ "$output" == *"NO_PROXY"* ]]; then
        pass "NO_PROXY documented"
    else
        fail "NO_PROXY should be documented"
    fi
}

# ============================================================================
# Test 11: Lock file
# ============================================================================

test_lock_file() {
    start_test "Live installer lock"
    local root="$TEST_DIR/locked" output
    mkdir -p "$root/home"
    echo "$$" > "$root/home/install.lock"
    if ! output=$(run_local_installer "$root" --offline "$root/missing.tar.gz" --yes 2>&1) &&
       [[ "$output" == *"Another installation is in progress"* && $(cat "$root/home/install.lock") == "$$" ]]; then
        pass "Refused a concurrent install and preserved its lock"
    else
        fail "Concurrent installation was not stopped at the lock: $output"
    fi
}

# ============================================================================
# Test 12: Config generation
# ============================================================================

test_config_generation() {
    start_test "Config file generation"

    local config_dir="$TEST_DIR/config_install/config"
    local tarball output
    tarball=$(create_prompt_tarball config)
    if ! output=$(run_local_installer "$TEST_DIR/config_install" --offline "$tarball" --skip-daemon --yes 2>&1); then
        fail "Config installation failed: $output"
        return
    fi

    if [[ -f "$config_dir/daemon.toml" ]]; then
        pass "daemon.toml generated"
    else
        fail "daemon.toml should be generated"
    fi

    if [[ -f "$config_dir/workers.toml" ]]; then
        pass "workers.toml generated"
    else
        fail "workers.toml should be generated"
    fi

    # Verify config content
    if grep -q '^health_check_interval_secs = 30$' "$config_dir/daemon.toml" &&
       ! grep -q '^socket_path' "$config_dir/daemon.toml"; then
        pass "Generated daemon settings use the shared socket resolver"
    else
        fail "Unexpected generated daemon settings"
    fi
}

# ============================================================================
# Test 13: Service prompt behavior
# ============================================================================

test_service_prompt_behavior() {
    start_test "Service prompt behavior matrix"

    local tarball
    tarball=$(create_prompt_tarball "prompt")

    local stub_bin="$TEST_DIR/prompt_stub_bin"
    create_systemd_stubs "$stub_bin"

    # Case 1: --no-service skips prompt and service setup
    local case_dir="$TEST_DIR/prompt_no_service"
    local systemctl_log="$case_dir/systemctl.log"
    mkdir -p "$case_dir/bin" "$case_dir/config"
    local output
    output=$(run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "--no-service --yes" "" "false" "$stub_bin" "$systemctl_log" "ok") || true
    if [[ "$output" == *"Skipping systemd service setup (--no-service)"* ]]; then
        pass "No-service flag skips systemd setup"
    else
        fail "No-service flag should skip systemd setup"
    fi
    if [[ ! -f "$systemctl_log" ]] || ! grep -q "enable" "$systemctl_log"; then
        pass "No-service flag avoids systemctl enable"
    else
        fail "No-service flag should not call systemctl enable"
    fi

    # Case 2: --yes auto-accepts and attempts service setup
    case_dir="$TEST_DIR/prompt_yes"
    systemctl_log="$case_dir/systemctl.log"
    mkdir -p "$case_dir/bin" "$case_dir/config"
    output=$(run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "--yes" "" "false" "$stub_bin" "$systemctl_log" "ok") || true
    if [[ -f "$systemctl_log" ]] && grep -q "enable" "$systemctl_log"; then
        pass "Yes flag enables systemd service"
    else
        fail "Yes flag should enable systemd service"
    fi

    # Case 3: --install-service opt-in works in non-interactive mode
    case_dir="$TEST_DIR/prompt_install_service"
    systemctl_log="$case_dir/systemctl.log"
    mkdir -p "$case_dir/bin" "$case_dir/config"
    output=$(run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "--install-service" "" "false" "$stub_bin" "$systemctl_log" "ok") || true
    if [[ -f "$systemctl_log" ]] && grep -q "enable" "$systemctl_log"; then
        pass "Install-service opt-in enables systemd service"
    else
        fail "Install-service opt-in should enable systemd service"
    fi

    # Case 4: interactive decline via piped 'n'
    case_dir="$TEST_DIR/prompt_decline"
    systemctl_log="$case_dir/systemctl.log"
    mkdir -p "$case_dir/bin" "$case_dir/config"
    if ! command -v script >/dev/null 2>&1; then
        log "SKIP: Interactive decline requires script"
    elif output=$(run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "" $'n\n' "true" "$stub_bin" "$systemctl_log" "ok") &&
         [[ "$output" == *"Skipping background daemon setup"* ]] &&
         ! grep -q -- "--user enable" "$systemctl_log"; then
        pass "Interactive decline skips background service"
    else
        fail "Interactive decline failed: $output"
    fi

    # Case 5: non-interactive stdin defaults to no service
    case_dir="$TEST_DIR/prompt_non_interactive"
    systemctl_log="$case_dir/systemctl.log"
    mkdir -p "$case_dir/bin" "$case_dir/config"
    output=$(run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "" "" "false" "$stub_bin" "$systemctl_log" "ok") || true
    if [[ "$output" == *"Non-interactive install without opt-in"* ]]; then
        pass "Non-interactive default skips background service"
    else
        fail "Non-interactive default should skip background service"
    fi

    # Case 6: service manager missing skips prompt and logs message
    case_dir="$TEST_DIR/prompt_no_service_manager"
    systemctl_log="$case_dir/systemctl.log"
    mkdir -p "$case_dir/bin" "$case_dir/config"
    output=$(run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "" "" "false" "$stub_bin" "$systemctl_log" "missing") || true
    if [[ "$output" == *"No supported service manager detected"* ]]; then
        pass "Missing service manager logs skip message"
    else
        fail "Missing service manager should log skip message"
    fi

    # Case 7: missing service manager but explicit opt-in logs warning
    case_dir="$TEST_DIR/prompt_no_service_manager_opt_in"
    systemctl_log="$case_dir/systemctl.log"
    mkdir -p "$case_dir/bin" "$case_dir/config"
    output=$(run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "--install-service" "" "false" "$stub_bin" "$systemctl_log" "missing") || true
    if [[ "$output" == *"Background service requested but no supported service manager detected"* ]]; then
        pass "Missing service manager warns on opt-in"
    else
        fail "Missing service manager should warn on opt-in"
    fi

    # Case 8: active system-level rchd marks a pure-worker host and suppresses
    # both user-service installation and the easy-mode user-daemon restart.
    case_dir="$TEST_DIR/prompt_system_daemon"
    systemctl_log="$case_dir/systemctl.log"
    local home_dir="$case_dir/home"
    local unit_file="$home_dir/.config/systemd/user/rchd.service"
    mkdir -p "$case_dir/bin" "$case_dir/config" "$home_dir"
    output=$(SYSTEM_RCHD_ACTIVE=1 run_install_case "$case_dir/bin" "$case_dir/config" "$tarball" "--easy-mode --yes" "" "false" "$stub_bin" "$systemctl_log" "ok" "$home_dir") || true
    if [[ "$output" == *"System-level rchd.service is active; skipping duplicate user daemon setup."* ]] && \
       [[ "$output" == *"System-level rchd.service is active; skipping user-daemon restart."* ]]; then
        pass "System daemon suppresses easy-mode user daemon paths"
    else
        fail "System daemon should suppress easy-mode user daemon paths"
    fi
    if [[ ! -e "$unit_file" ]] && ! grep -q -- "--user enable" "$systemctl_log"; then
        pass "System daemon avoids user unit installation"
    else
        fail "System daemon should avoid user unit installation"
    fi
}

# ============================================================================
# Test 14: Systemd unit generation
# ============================================================================

test_systemd_unit_generation() {
    start_test "Systemd unit generation"

    local tarball
    tarball=$(create_prompt_tarball "systemd")

    local stub_bin="$TEST_DIR/systemd_stub_bin"
    create_systemd_stubs "$stub_bin"

    local home_dir="$TEST_DIR/systemd_home"
    local install_dir="$TEST_DIR/systemd_install/bin"
    local config_dir="$home_dir/.config/rch"
    local unit_file="$home_dir/.config/systemd/user/rchd.service"
    local systemctl_log="$TEST_DIR/systemd_systemctl.log"

    mkdir -p "$install_dir" "$config_dir"

    local output
    output=$(run_install_case "$install_dir" "$config_dir" "$tarball" "--install-service" "" "false" "$stub_bin" "$systemctl_log" "ok" "$home_dir") || true

    if [[ -f "$unit_file" ]]; then
        pass "Systemd unit file created"
    else
        fail "Systemd unit file missing"
        return
    fi

    if grep -q "After=network.target network-online.target" "$unit_file"; then
        pass "Unit has network-online After"
    else
        fail "Unit missing network-online After"
    fi

    if grep -q "Wants=network-online.target" "$unit_file"; then
        pass "Unit has network-online Wants"
    else
        fail "Unit missing network-online Wants"
    fi

    if grep -q "ExecStart=$install_dir/rchd --foreground --workers-config $config_dir/workers.toml" "$unit_file"; then
        pass "Unit ExecStart includes foreground + workers config"
    else
        fail "Unit ExecStart missing expected args"
    fi

    if [[ -f "$systemctl_log" ]] && grep -q "enable" "$systemctl_log"; then
        pass "Systemctl enable invoked"
    else
        fail "Systemctl enable not invoked"
    fi

    # Negative path: --no-service should not create unit or call systemctl
    local no_service_home="$TEST_DIR/systemd_no_service_home"
    local no_service_install="$TEST_DIR/systemd_no_service_install/bin"
    local no_service_config="$no_service_home/.config/rch"
    local no_service_unit="$no_service_home/.config/systemd/user/rchd.service"
    local no_service_log="$TEST_DIR/systemd_no_service.log"

    mkdir -p "$no_service_install" "$no_service_config"
    output=$(run_install_case "$no_service_install" "$no_service_config" "$tarball" "--no-service --yes" "" "false" "$stub_bin" "$no_service_log" "ok" "$no_service_home") || true

    if [[ ! -f "$no_service_unit" ]]; then
        pass "No-service flag skips unit creation"
    else
        fail "No-service should not create unit file"
    fi

    if [[ ! -f "$no_service_log" ]] || ! grep -q "enable" "$no_service_log"; then
        pass "No-service avoids systemctl enable"
    else
        fail "No-service should not call systemctl enable"
    fi
}

# ============================================================================
# Test 15: Launchd unit generation
# ============================================================================

test_launchd_unit_generation() {
    start_test "Launchd unit generation"

    if [[ "$(uname -s)" != "Darwin" ]]; then
        log "  SKIP: launchd tests require macOS"
        pass "Launchd test skipped on non-macOS"
        return
    fi

    local tarball
    tarball=$(create_prompt_tarball "launchd")

    local stub_bin="$TEST_DIR/launchd_stub_bin"
    create_launchd_stubs "$stub_bin"

    local home_dir="$TEST_DIR/launchd_home"
    local install_dir="$TEST_DIR/launchd_install/bin"
    local config_dir="$home_dir/.config/rch"
    local plist_file="$home_dir/Library/LaunchAgents/com.rch.daemon.plist"
    local launchctl_log="$TEST_DIR/launchctl_install.log"

    mkdir -p "$install_dir" "$config_dir"

    local output
    output=$(LAUNCHCTL_LOG="$launchctl_log" LAUNCHCTL_LIST_OUTPUT="com.rch.daemon" run_install_case "$install_dir" "$config_dir" "$tarball" "--install-service" "" "false" "$stub_bin" "" "ok" "$home_dir") || true

    if [[ -f "$plist_file" ]]; then
        pass "Launchd plist created"
    else
        fail "Launchd plist missing"
        return
    fi

    if grep -q "<key>RunAtLoad</key>" "$plist_file"; then
        pass "Plist includes RunAtLoad"
    else
        fail "Plist missing RunAtLoad"
    fi

    if grep -q "<key>KeepAlive</key>" "$plist_file"; then
        pass "Plist includes KeepAlive"
    else
        fail "Plist missing KeepAlive"
    fi

    if grep -q "$install_dir/rchd" "$plist_file"; then
        pass "Plist includes rchd path"
    else
        fail "Plist missing rchd path"
    fi

    if grep -q "<string>--foreground</string>" "$plist_file"; then
        pass "Plist includes --foreground"
    else
        fail "Plist missing --foreground"
    fi

    if grep -q "<string>--workers-config</string>" "$plist_file"; then
        pass "Plist includes --workers-config"
    else
        fail "Plist missing --workers-config"
    fi

    if grep -q "$config_dir/workers.toml" "$plist_file"; then
        pass "Plist includes workers.toml path"
    else
        fail "Plist missing workers.toml path"
    fi

    if grep -q "$config_dir/logs/daemon.log" "$plist_file"; then
        pass "Plist includes daemon stdout log path"
    else
        fail "Plist missing daemon stdout log path"
    fi

    if grep -q "$config_dir/logs/daemon.err" "$plist_file"; then
        pass "Plist includes daemon stderr log path"
    else
        fail "Plist missing daemon stderr log path"
    fi

    if [[ -f "$launchctl_log" ]] && grep -q "launchctl load" "$launchctl_log"; then
        pass "launchctl load called"
    else
        log "  launchctl log:"
        [[ -f "$launchctl_log" ]] && sed -n '1,200p' "$launchctl_log" || true
        fail "Expected launchctl load call"
    fi

    if [[ -f "$launchctl_log" ]] && grep -q "launchctl unload" "$launchctl_log"; then
        pass "launchctl unload called when existing service present"
    else
        log "  launchctl log:"
        [[ -f "$launchctl_log" ]] && sed -n '1,200p' "$launchctl_log" || true
        fail "Expected launchctl unload call (existing service simulated)"
    fi

    # Negative path: --no-service should not create plist
    local no_service_home="$TEST_DIR/launchd_no_service_home"
    local no_service_install="$TEST_DIR/launchd_no_service_install/bin"
    local no_service_config="$no_service_home/.config/rch"
    local no_service_plist="$no_service_home/Library/LaunchAgents/com.rch.daemon.plist"
    local no_service_launchctl_log="$TEST_DIR/launchctl_no_service.log"

    mkdir -p "$no_service_install" "$no_service_config"
    output=$(LAUNCHCTL_LOG="$no_service_launchctl_log" run_install_case "$no_service_install" "$no_service_config" "$tarball" "--no-service --yes" "" "false" "$stub_bin" "" "ok" "$no_service_home") || true

    if [[ ! -f "$no_service_plist" ]]; then
        pass "No-service flag skips plist creation"
    else
        log "  Plist content:"
        sed -n '1,200p' "$no_service_plist" || true
        fail "No-service should not create plist"
    fi

    if [[ -f "$no_service_launchctl_log" ]]; then
        log "  launchctl log:"
        sed -n '1,200p' "$no_service_launchctl_log" || true
        fail "No-service should not call launchctl"
    else
        pass "No-service avoids launchctl calls"
    fi

    # Negative path: user declines service prompt (interactive)
    if command -v script >/dev/null 2>&1; then
        local decline_home="$TEST_DIR/launchd_decline_home"
        local decline_install="$TEST_DIR/launchd_decline_install/bin"
        local decline_config="$decline_home/.config/rch"
        local decline_plist="$decline_home/Library/LaunchAgents/com.rch.daemon.plist"
        local decline_launchctl_log="$TEST_DIR/launchctl_decline.log"

        mkdir -p "$decline_install" "$decline_config"
        output=$(LAUNCHCTL_LOG="$decline_launchctl_log" run_install_case "$decline_install" "$decline_config" "$tarball" "" $'n\n' "true" "$stub_bin" "" "ok" "$decline_home") || true

        if [[ ! -f "$decline_plist" ]]; then
            pass "Declining prompt skips plist creation"
        else
            log "  Plist content:"
            sed -n '1,200p' "$decline_plist" || true
            fail "Declining prompt should not create plist"
        fi

        if [[ -f "$decline_launchctl_log" ]]; then
            log "  launchctl log:"
            sed -n '1,200p' "$decline_launchctl_log" || true
            fail "Declining prompt should not call launchctl"
        else
            pass "Declining prompt avoids launchctl calls"
        fi
    else
        log "  SKIP: script command not available for interactive decline test"
        pass "Decline prompt test skipped (script missing)"
    fi
}

# ============================================================================
# Run all tests
# ============================================================================

log ""
log "Running E2E tests..."
log ""

if [[ "${RCH_INSTALL_E2E_ONLY:-}" == "native-rabs" ]]; then
    test_native_rabs_install
elif [[ "${RCH_INSTALL_E2E_ONLY:-}" == "service-prompt" ]]; then
    test_service_prompt_behavior
    test_systemd_unit_generation
elif [[ "${RCH_INSTALL_E2E_ONLY:-}" == "offline" ]]; then
    test_verify_only
    test_offline_install
    test_worker_mode
    test_easy_mode
    test_wsl_detection
    test_lock_file
    test_config_generation
else
    test_help
    test_verify_only
    test_offline_install
    test_uninstall
    test_worker_mode
    test_service_install
    test_easy_mode
    test_ui_detection
    test_wsl_detection
    test_proxy_config
    test_lock_file
    test_config_generation
    test_service_prompt_behavior
    test_systemd_unit_generation
    test_launchd_unit_generation
fi

# ============================================================================
# Summary
# ============================================================================

log ""
log "=== Test Summary ==="
log "Scenarios: $TESTS_RUN"
log "Passed checks: $TESTS_PASSED"
log "Failed checks: $TESTS_FAILED"
log ""
log "Full log at: $LOG_FILE"

if [[ $TESTS_FAILED -gt 0 ]]; then
    log "SOME TESTS FAILED"
    test_fail "One or more installer E2E tests failed"
else
    log "ALL TESTS PASSED"
    test_pass
fi
