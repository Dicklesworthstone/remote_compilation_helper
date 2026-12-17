#!/usr/bin/env bash
# install.sh - Remote Compilation Helper Installer
#
# A modern, polished installer with Gum UI (with ANSI fallback), checksum
# verification, proxy support, offline mode, and comprehensive toolchain verification.
#
# Installation modes:
#   1. Local:       Install rch + rchd on current machine (default)
#   2. Worker:      Install just rch-wkr on current machine
#
# Usage:
#   bash install.sh                      # Install + optionally enable background service
#   bash install.sh --local              # Same as above (default mode)
#   bash install.sh --worker             # Worker-only install (no daemon)
#   bash install.sh --from-source        # Build from source
#   bash install.sh --with-rabs          # Also install the complete opt-in RABS toolset (Linux GNU)
#   bash install.sh --easy-mode          # Configure PATH + detect agents + run doctor
#   bash install.sh --no-service         # Install without system service
#   bash install.sh --offline <tarball>  # Install from local tarball
#   bash install.sh --uninstall          # Remove RCH
#
# Environment:
#   RCH_INSTALL_DIR     Where to install binaries (default: ~/.local/bin)
#   RCH_RABS_INSTALL_DIR Optional separate RABS bin directory (default: RCH_INSTALL_DIR)
#   RCH_CONFIG_DIR      Where to store config (default: ~/.config/rch)
#   RCH_NO_HOOK         Skip Claude Code hook setup if set
#   RCH_SKIP_FLEET_SYNC Skip worker deploy/health checks after install
#   RCH_SKIP_DAEMON_RESTART Skip rchd restart after install
#   RCH_NO_COLOR        Disable colored output
#   RCH_SKIP_DOCTOR     Skip post-install doctor check
#   RCH_SKIP_SKILL      Set to 1 to leave the Claude/Codex rch skill untouched
#   HTTP_PROXY          HTTP proxy URL
#   HTTPS_PROXY         HTTPS proxy URL
#   NO_PROXY            Comma-separated list of hosts to bypass proxy

set -euo pipefail

# ============================================================================
# Configuration
# ============================================================================

# Last-resort floor used only when every release-discovery path fails. Keep it in
# step with the newest published release; enforce_no_downgrade() stops a stale
# value here from clobbering a newer install.
INSTALLER_VERSION="2.1.44"
VERSION="${VERSION:-}"  # Set dynamically based on install mode
# Records whether the caller pinned a version (VERSION=... or --version), which
# suppresses the no-downgrade guard so deliberate rollbacks still work.
VERSION_EXPLICIT=false
SKIP_INSTALL_NO_DOWNGRADE=false
REPO_URL="https://github.com/Dicklesworthstone/remote_compilation_helper"
GITHUB_REPO="Dicklesworthstone/remote_compilation_helper"
GITHUB_API="https://api.github.com/repos/${GITHUB_REPO}"
# Pinned minisign release trust root (matches .github/rch-minisign.pub and rch/src/update/verify.rs)
RELEASE_MINISIGN_KEY_ID="69B3955C8D2E62A8"
RELEASE_MINISIGN_PUBLIC_KEY="RWSoYi6NXJWzaRs1mJmOwwXrZfPWcq6MXnQlNMLBYKzlIQTLwuVQG6uO"
REQUIRE_SIGNATURE="${RCH_REQUIRE_SIGNATURE:-false}"

resolve_default_socket_path() {
    if [[ -n "${RCH_SOCKET_PATH:-}" ]]; then
        printf '%s\n' "$RCH_SOCKET_PATH"
    elif [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
        printf '%s/rch.sock\n' "$XDG_RUNTIME_DIR"
    elif [[ "$(uname -s 2>/dev/null || echo "")" == "Darwin" ]]; then
        printf '%s/Library/Caches/rch/rch.sock\n' "$HOME"
    else
        printf '%s/rch/rch.sock\n' "${XDG_CACHE_HOME:-$HOME/.cache}"
    fi
}

resolve_uninstall_socket_paths() {
    local candidates=()
    if [[ -n "${RCH_SOCKET_PATH:-}" ]]; then
        candidates+=("$RCH_SOCKET_PATH")
    fi
    if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
        candidates+=("$XDG_RUNTIME_DIR/rch.sock")
    fi
    candidates+=("${XDG_CACHE_HOME:-$HOME/.cache}/rch/rch.sock")
    if [[ "$(uname -s 2>/dev/null || echo "")" == "Darwin" ]]; then
        candidates+=("$HOME/Library/Caches/rch/rch.sock")
    fi
    candidates+=("/tmp/rch.sock")

    local seen=""
    local path
    for path in ${candidates[@]+"${candidates[@]}"}; do
        [[ -n "$path" ]] || continue
        case ":$seen:" in
            *":$path:"*) continue ;;
        esac
        seen="${seen}:$path"
        printf '%s\n' "$path"
    done
}

INSTALL_DIR="${RCH_INSTALL_DIR:-$HOME/.local/bin}"
CONFIG_DIR="${RCH_CONFIG_DIR:-$HOME/.config/rch}"
SOCKET_PATH="$(resolve_default_socket_path)"
LOCK_FILE="/tmp/rch-install.lock"
LOCK_ACQUIRED=false
RUNTIME_DIR="${RCH_RUNTIME_DIR:-}"

# Binaries
HOOK_BIN="rch"
HOOK_FRONTEND_BIN="rch-hook"
DAEMON_BIN="rchd"
WORKER_BIN="rch-wkr"

# State variables
USE_COLOR=true
USE_GUM=false
TEMP_DIR=""
# An upgrading client must not restart its daemon until the new sibling daemon
# has been installed. The old client remains in place until that drain succeeds.
DAEMON_BINARY_INSTALLED=false
SOURCE_HAS_HOOK_FRONTEND=false
# A source installation keeps its freshly built native installer through the
# final launch checks. Release archives still select their bundled installer.
RABS_NATIVE_INSTALLER=""
# Filled only after all selected core executables agree on their version.
RABS_CORE_VERSION=""
# Expand arrays that may be empty as ${a[@]+"${a[@]}"}: under `set -u`, macOS's
# /bin/bash 3.2 treats an empty "${a[@]}" as an unbound variable and exits.
PROXY_ARGS=()

# Default color values (set properly by setup_ui)
RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' DIM='' NC=''

# ============================================================================
# Terminal Detection and UI Setup
# ============================================================================

setup_ui() {
    # Detect terminal capabilities
    if [[ -t 1 ]] && [[ -z "${RCH_NO_COLOR:-}" ]] && [[ "${TERM:-dumb}" != "dumb" ]]; then
        USE_COLOR=true
    else
        USE_COLOR=false
    fi

    # Check for Gum
    if command -v gum >/dev/null 2>&1 && [[ -z "${NO_GUM:-}" ]]; then
        USE_GUM=true
    else
        USE_GUM=false
    fi

    # ANSI color codes (fallback)
    if $USE_COLOR; then
        RED='\033[0;31m'
        GREEN='\033[0;32m'
        YELLOW='\033[1;33m'
        BLUE='\033[0;34m'
        CYAN='\033[0;36m'
        BOLD='\033[1m'
        DIM='\033[2m'
        NC='\033[0m' # No Color
    else
        RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' DIM='' NC=''
    fi
}

# ============================================================================
# Output Functions (with Gum support)
# ============================================================================

info() {
    if $USE_GUM; then
        gum style --foreground 212 "→ $*"
    else
        echo -e "${BLUE}→${NC} $*"
    fi
}

success() {
    if $USE_GUM; then
        gum style --foreground 82 "✓ $*"
    else
        echo -e "${GREEN}✓${NC} $*"
    fi
}

warn() {
    if $USE_GUM; then
        gum style --foreground 208 "⚠ $*"
    else
        echo -e "${YELLOW}⚠${NC} $*" >&2
    fi
}

error() {
    if $USE_GUM; then
        gum style --foreground 196 "✗ $*"
    else
        echo -e "${RED}✗${NC} $*" >&2
    fi
}

die() {
    error "$@"
    cleanup_lock
    exit 1
}

# Spinner wrapper for long-running operations
spin() {
    local title="$1"
    shift
    if $USE_GUM; then
        gum spin --spinner dot --title "$title" -- "$@"
    else
        info "$title"
        "$@"
    fi
}

# Confirmation prompt
confirm() {
    local prompt="$1"
    if [[ "${YES:-}" == "true" ]]; then
        return 0
    fi
    if $USE_GUM; then
        gum confirm "$prompt"
    else
        read -rp "$prompt [y/N] " response
        [[ "$response" =~ ^[Yy] ]]
    fi
}

# Return a width estimate for a line that won't undercount emoji/wide chars.
# We intentionally count bytes (C locale) to avoid too-narrow boxes.
line_width() {
    local line="$1"
    LC_ALL=C printf '%s' "$line" | wc -c | tr -d ' '
}

# Draw a Unicode box with auto-calculated width (DCG-style)
# Usage: draw_box "color_code" "line1" "line2" ...
draw_box() {
    local color="$1"
    shift
    local lines=("$@")
    local max_len=0

    # Calculate maximum line length
    for line in "${lines[@]}"; do
        local len
        len=$(line_width "$line")
        [[ $len -gt $max_len ]] && max_len=$len
    done

    # Add padding
    local width=$((max_len + 4))
    local inner_width=$((width - 2))

    # Box characters
    local tl="╭" tr="╮" bl="╰" br="╯" h="─" v="│"

    # Top border
    local top_border="${tl}"
    for ((i=0; i<inner_width; i++)); do top_border+="${h}"; done
    top_border+="${tr}"

    # Bottom border
    local bottom_border="${bl}"
    for ((i=0; i<inner_width; i++)); do bottom_border+="${h}"; done
    bottom_border+="${br}"

    # Print box
    echo ""
    if $USE_COLOR; then
        echo -e "\033[${color}m${top_border}\033[0m"
        for line in "${lines[@]}"; do
            local padding=$((inner_width - $(line_width "$line") - 2))
            local pad_str=""
            for ((i=0; i<padding; i++)); do pad_str+=" "; done
            echo -e "\033[${color}m${v}\033[0m ${line}${pad_str} \033[${color}m${v}\033[0m"
        done
        echo -e "\033[${color}m${bottom_border}\033[0m"
    else
        echo "${top_border}"
        for line in "${lines[@]}"; do
            local padding=$((inner_width - $(line_width "$line") - 2))
            local pad_str=""
            for ((i=0; i<padding; i++)); do pad_str+=" "; done
            echo "${v} ${line}${pad_str} ${v}"
        done
        echo "${bottom_border}"
    fi
    echo ""
}

# Draw a Unicode double-line box with auto-calculated width
# Usage: draw_double_box "color_code" "line1" "line2" ...
draw_double_box() {
    local color="$1"
    shift
    local lines=("$@")
    local max_len=0

    for line in "${lines[@]}"; do
        local len
        len=$(line_width "$line")
        [[ $len -gt $max_len ]] && max_len=$len
    done

    local width=$((max_len + 4))
    local inner_width=$((width - 2))

    local tl="╔" tr="╗" bl="╚" br="╝" h="═" v="║"

    local top_border="${tl}"
    for ((i=0; i<inner_width; i++)); do top_border+="${h}"; done
    top_border+="${tr}"

    local bottom_border="${bl}"
    for ((i=0; i<inner_width; i++)); do bottom_border+="${h}"; done
    bottom_border+="${br}"

    if $USE_COLOR; then
        echo -e "\033[${color}m${top_border}\033[0m"
        for line in "${lines[@]}"; do
            local padding=$((inner_width - $(line_width "$line") - 2))
            local pad_str=""
            for ((i=0; i<padding; i++)); do pad_str+=" "; done
            echo -e "\033[${color}m${v}\033[0m ${line}${pad_str} \033[${color}m${v}\033[0m"
        done
        echo -e "\033[${color}m${bottom_border}\033[0m"
    else
        echo "${top_border}"
        for line in "${lines[@]}"; do
            local padding=$((inner_width - $(line_width "$line") - 2))
            local pad_str=""
            for ((i=0; i<padding; i++)); do pad_str+=" "; done
            echo "${v} ${line}${pad_str} ${v}"
        done
        echo "${bottom_border}"
    fi
}

# Header display with full branding
show_header() {
    echo ""
    if $USE_GUM; then
        gum style \
            --border double \
            --border-foreground 212 \
            --padding "1 3" \
            --align center \
            "⚡ RCH Installer v$VERSION" \
            "" \
            "Remote Compilation Helper" \
            "Transparent compilation offloading for AI agents"
    else
        local header_color="1;35"  # Bold magenta
        echo -e "\033[${header_color}m"
        cat << 'BANNER'
    ██████╗  ██████╗██╗  ██╗
    ██╔══██╗██╔════╝██║  ██║
    ██████╔╝██║     ███████║
    ██╔══██╗██║     ██╔══██║
    ██║  ██║╚██████╗██║  ██║
    ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝
BANNER
        echo -e "\033[0m"
        draw_box "1;35" \
            "RCH Installer v$VERSION" \
            "Remote Compilation Helper" \
            "Transparent compilation offloading for AI agents"
    fi
}

command_exists() {
    command -v "$1" &> /dev/null
}

is_interactive() {
    [[ -t 0 ]]
}

systemd_user_available() {
    if ! command_exists systemctl; then
        return 1
    fi
    if systemctl --user show-environment >/dev/null 2>&1; then
        return 0
    fi
    if systemctl --user is-system-running >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

system_rchd_service_active() {
    if ! command_exists systemctl; then
        return 1
    fi

    systemctl is-active --quiet rchd.service >/dev/null 2>&1
}

detect_service_manager() {
    local os
    os="$(uname -s)"
    case "$os" in
        Linux*)
            if systemd_user_available; then
                echo "systemd"
                return 0
            fi
            ;;
        Darwin*)
            if command_exists launchctl; then
                echo "launchd"
                return 0
            fi
            ;;
        *)
            ;;
    esac
    return 1
}

ensure_command() {
    if ! command_exists "$1"; then
        die "Required command not found: $1. Please install it first."
    fi
}

# ============================================================================
# Lock File Management
# ============================================================================

acquire_lock() {
    if [[ -f "$LOCK_FILE" ]]; then
        local pid
        pid=$(cat "$LOCK_FILE" 2>/dev/null || echo "")
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            die "Another installation is in progress (PID: $pid). If this is incorrect, remove $LOCK_FILE"
        fi
        # Stale lock file, remove it
        rm -f "$LOCK_FILE"
    fi
    echo $$ > "$LOCK_FILE"
    LOCK_ACQUIRED=true
    trap cleanup_lock EXIT
}

cleanup_lock() {
    if [[ "$LOCK_ACQUIRED" == true && -f "$LOCK_FILE" && "$(cat "$LOCK_FILE")" == "$$" ]]; then
        rm -f "$LOCK_FILE"
        LOCK_ACQUIRED=false
    fi
}

# ============================================================================
# Platform Detection
# ============================================================================

detect_platform() {
    info "Detecting platform..."

    local os arch

    case "$(uname -s)" in
        Linux*)  os="linux" ;;
        Darwin*) os="darwin" ;;
        MINGW*|MSYS*|CYGWIN*) os="windows" ;;
        *)       die "Unsupported OS: $(uname -s)" ;;
    esac

    case "$(uname -m)" in
        x86_64|amd64)  arch="x86_64" ;;
        aarch64|arm64) arch="aarch64" ;;
        *)             die "Unsupported architecture: $(uname -m)" ;;
    esac

    # WSL detection
    if [[ "$os" == "linux" ]] && grep -qi microsoft /proc/version 2>/dev/null; then
        warn "WSL detected. Some features may require additional configuration:"
        echo "  - SSH agent forwarding may need special setup"
        echo "  - File permissions between Windows/Linux may cause issues"
        echo "  - Consider using native Linux for best performance"
    fi

    TARGET="${os}-${arch}"

    # Map to release target triples used by DSR.
    # RELEASE_TARGETS is an ordered candidate list: the download step tries each
    # in turn and uses the first asset that actually exists in the release. This
    # matters for linux-x86_64, where the preferred fully-static -musl asset is
    # not always published (e.g. a dsr fallback release that cut only -gnu);
    # falling back to -gnu keeps install working whenever either asset exists
    # (rch#23).
    RELEASE_ARCHIVE_EXT="tar.gz"
    RELEASE_TARGETS=()
    case "${os}-${arch}" in
        linux-x86_64)   RELEASE_TARGETS=("x86_64-unknown-linux-musl" "x86_64-unknown-linux-gnu") ;;
        linux-aarch64)  RELEASE_TARGETS=("aarch64-unknown-linux-gnu") ;;
        darwin-x86_64)  RELEASE_TARGETS=("x86_64-apple-darwin") ;;
        darwin-aarch64) RELEASE_TARGETS=("aarch64-apple-darwin") ;;
        windows-x86_64)
            [[ "$MODE" == "worker" ]] || die "Windows supports only the rch-wkr worker. Use --worker or install the dispatcher on Linux or macOS."
            WORKER_BIN=rch-wkr.exe
            RELEASE_TARGETS=("x86_64-pc-windows-msvc")
            RELEASE_ARCHIVE_EXT="zip"
            ;;
        windows-*) die "Windows workers require x86_64" ;;
    esac
    if [[ ${#RELEASE_TARGETS[@]} -eq 0 ]]; then
        RELEASE_TARGETS=("$TARGET")
    fi

    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        # RABS is published only in the Linux GNU archives. Selecting the
        # preferred core-only musl archive would otherwise silently omit it.
        case "$TARGET" in
            linux-x86_64) RELEASE_TARGETS=("x86_64-unknown-linux-gnu") ;;
            linux-aarch64) RELEASE_TARGETS=("aarch64-unknown-linux-gnu") ;;
            *) die "--with-rabs supports Linux GNU x86_64 and aarch64 only ($TARGET is unsupported)" ;;
        esac
        if ! getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
            die "--with-rabs requires a GNU libc host; musl RABS releases are not available"
        fi
    elif [[ "${RELEASE_TARGETS[0]}" != "$TARGET" ]]; then
        # Older releases sometimes use the short platform alias. Keep it
        # last for both versioned and unversioned core archive names.
        RELEASE_TARGETS+=("$TARGET")
    fi

    success "Platform: $TARGET"
}

# ============================================================================
# Proxy Setup
# ============================================================================

setup_proxy() {
    PROXY_ARGS=()
    if [[ -n "${HTTPS_PROXY:-}" ]]; then
        PROXY_ARGS=(--proxy "$HTTPS_PROXY")
        info "Using HTTPS proxy"
    elif [[ -n "${HTTP_PROXY:-}" ]]; then
        PROXY_ARGS=(--proxy "$HTTP_PROXY")
        info "Using HTTP proxy"
    fi
}

# ============================================================================
# Prerequisite Checks
# ============================================================================

check_prerequisites() {
    info "Checking prerequisites..."

    local errors=0

    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        if [[ "${RCH_RABS_INSTALL_DIR:-$INSTALL_DIR}" != /* ]]; then
            die "The RABS installation directory must be absolute (RCH_RABS_INSTALL_DIR or RCH_INSTALL_DIR)"
        fi
    fi

    # Required for building from source
    if [[ "${FROM_SOURCE:-false}" == "true" ]]; then
        if command_exists cargo; then
            success "cargo: $(cargo --version)"
        else
            error "cargo not found (required for source build)"
            errors=$((errors + 1))
        fi

        if command_exists rustc; then
            local rustc_version
            rustc_version=$(rustc --version)
            if echo "$rustc_version" | grep -q nightly; then
                success "rustc: $rustc_version"
            else
                warn "rustc: $rustc_version (nightly recommended)"
            fi
        else
            error "rustc not found (required for source build)"
            errors=$((errors + 1))
        fi
    fi

    # Required for operation
    if command_exists rsync; then
        success "rsync: available"
    else
        error "rsync not found"
        echo "  Install with: apt install rsync / brew install rsync"
        errors=$((errors + 1))
    fi

    if command_exists ssh; then
        success "ssh: available"
    else
        error "ssh not found"
        errors=$((errors + 1))
    fi

    # Optional but recommended
    if command_exists zstd; then
        success "zstd: available"
    else
        warn "zstd not found - compression will be slower"
    fi

    if [[ $errors -gt 0 ]]; then
        die "Prerequisites check failed with $errors errors"
    fi

    success "Prerequisites check passed"
}

# ============================================================================
# Worker Mode - Toolchain Verification
# ============================================================================

verify_worker_toolchain() {
    info "Verifying worker toolchain requirements..."

    local errors=0

    # Check rustup
    if command_exists rustup; then
        local rustup_version
        rustup_version=$(rustup --version 2>/dev/null | head -1)
        success "rustup: $rustup_version"
    else
        error "rustup: not found"
        echo "  Install Rustup from https://rustup.rs before configuring a worker"
        errors=$((errors + 1))
    fi

    # Check for Rust nightly
    if command_exists rustup && rustup toolchain list 2>/dev/null | grep -q "nightly"; then
        local nightly_version
        nightly_version=$(rustup run nightly rustc --version 2>/dev/null || echo "unknown")
        success "rust nightly: $nightly_version"
    else
        warn "rust nightly: not installed (recommended for full compatibility)"
        echo "  Install with: rustup toolchain install nightly"
    fi

    # Check GCC/Clang
    if command_exists gcc; then
        success "gcc: $(gcc --version | head -1)"
    elif command_exists clang; then
        success "clang: $(clang --version | head -1)"
    else
        error "No C compiler found (gcc or clang required)"
        errors=$((errors + 1))
    fi

    # Check rsync
    if command_exists rsync; then
        success "rsync: $(rsync --version | head -1)"
    else
        error "rsync: not found"
        echo "  Install with: apt install rsync / brew install rsync"
        errors=$((errors + 1))
    fi

    # Check zstd
    if command_exists zstd; then
        success "zstd: $(zstd --version 2>&1 | head -1)"
    else
        error "zstd: not found"
        echo "  Install with: apt install zstd / brew install zstd"
        errors=$((errors + 1))
    fi

    # Check SSH server (for incoming connections)
    if [[ -f /etc/ssh/sshd_config ]] || command_exists sshd; then
        success "sshd: available"
    else
        warn "sshd: not detected (required for receiving remote builds)"
    fi

    if [[ $errors -gt 0 ]]; then
        error "Worker toolchain verification failed with $errors errors"
        return 1
    fi

    success "Worker toolchain verification passed"
}

# ============================================================================
# Installation Functions
# ============================================================================

create_directories() {
    info "Creating directories..."

    if [[ ! -d "$INSTALL_DIR" ]]; then
        mkdir -p "$(dirname "$INSTALL_DIR")" || return 1
        mkdir -m 0755 "$INSTALL_DIR" || return 1
    fi
    mkdir -p "$CONFIG_DIR"

    local runtime_dir="${RUNTIME_DIR:-${RCH_RUNTIME_DIR:-${TMPDIR:-/tmp}/rch}}"
    if [[ -e "$runtime_dir" && ! -d "$runtime_dir" ]]; then
        if [[ -n "${RCH_RUNTIME_DIR:-}" || -n "${RUNTIME_DIR:-}" ]]; then
            die "RCH runtime path exists but is not a directory: $runtime_dir"
        fi
        warn "Default runtime path $runtime_dir is occupied; using a private runtime directory"
        runtime_dir="$(mktemp -d "${TMPDIR:-/tmp}/rch-runtime.XXXXXX")"
    else
        mkdir -p "$runtime_dir"
    fi
    RUNTIME_DIR="$runtime_dir"

    success "Directories created"
}

validate_binary_source() {
    local source_path="$1"
    if [[ ! -f "$source_path" || -L "$source_path" || ! -s "$source_path" ||
          ! -r "$source_path" || ! -x "$source_path" ]]; then
        error "Unusable binary $source_path: expected a nonempty, readable executable regular file, not a symlink"
        return 1
    fi
}

# A directory operand makes mv put the staged file *inside* the destination.
# Check the whole selection before publishing anything, then again at rename.
validate_binary_destination() {
    local dest_path="$1"
    if [[ ! -d "$INSTALL_DIR" || ! -w "$INSTALL_DIR" || ! -x "$INSTALL_DIR" ||
          -L "$dest_path" || ( -e "$dest_path" && ! -f "$dest_path" ) ]]; then
        error "Unusable binary destination $dest_path (expected a regular file or a free name in a writable directory)"
        return 1
    fi
    if [[ "${WITH_RABS:-false}" == "true" && "${RCH_RABS_INSTALL_DIR:-$INSTALL_DIR}/" == "$dest_path/"* ]]; then
        error "RABS installation directory conflicts with core binary $dest_path"
        return 1
    fi
}

# Require the intended program to execute successfully. Accept the release
# and source-build forms, including the optional commit printed by rch-common.
verify_binary_versions() {
    local expected="$1"
    shift
    if [[ $# -eq 0 ]]; then
        error "No core binaries selected for verification"
        return 1
    fi
    local path binary output version
    local version_pattern='^([0-9]+\.[0-9]+\.[0-9]+([-+][[:alnum:].+-]+)?)( \(commit [[:alnum:]._-]+\))?$'
    local runner=()
    if command_exists timeout; then
        runner=(timeout -k 1 5)
    elif command_exists gtimeout; then
        runner=(gtimeout -k 1 5)
    fi
    for path in "$@"; do
        binary="${path##*/}"
        if [[ ! -f "$path" || ! -x "$path" ]]; then
            error "$binary: not found or not executable"
            return 1
        fi
        if ! output=$(${runner[@]+"${runner[@]}"} "$path" --version </dev/null 2>/dev/null | head -c 1025); then
            error "$binary: version probe failed"
            return 1
        fi
        output="${output%$'\r'}"
        if [[ ${#output} -gt 1024 || "$output" != "${binary%.exe} "* ||
              ! "${output#* }" =~ $version_pattern ]]; then
            error "$binary: unexpected --version response"
            return 1
        fi
        version="${BASH_REMATCH[1]}"
        if [[ -z "$expected" ]]; then
            expected="$version"
        elif [[ "$version" != "$expected" ]]; then
            error "$binary: version $version does not match $expected"
            return 1
        fi
        success "$binary: $version"
    done
    RABS_CORE_VERSION="$expected"
}

# Validate the entire selected toolset before replacing the daemon, worker or
# client, or activating an optional RABS generation. A malformed release must
# not leave a newer daemon beside the old client that still needs to drain it.
validate_archive_binaries() {
    local archive_dir="$1"
    local binary source_path
    local selected=()
    local binaries=("$WORKER_BIN")
    if [[ "$MODE" != "worker" ]]; then
        binaries=("$DAEMON_BIN" "$WORKER_BIN" "$HOOK_BIN")
        # Old releases predate the separate frontend. Validate a bundled
        # frontend before replacing any binary, and never retain an older
        # frontend beside a newly installed CLI from an incomplete archive.
        if [[ -e "$archive_dir/$HOOK_FRONTEND_BIN" || -L "$archive_dir/$HOOK_FRONTEND_BIN" ]]; then
            binaries+=("$HOOK_FRONTEND_BIN")
        elif [[ -e "$INSTALL_DIR/$HOOK_FRONTEND_BIN" || -L "$INSTALL_DIR/$HOOK_FRONTEND_BIN" ]]; then
            error "Archive omits $HOOK_FRONTEND_BIN but one is already installed; use a complete matching release"
            return 1
        fi
    fi
    for binary in "${binaries[@]}"; do
        source_path="$archive_dir/$binary"
        if [[ "$MODE" != "worker" && "$binary" == "$WORKER_BIN" &&
              "${RCH_SKIP_FLEET_SYNC:-}" == "1" &&
              ! -e "$source_path" && ! -L "$source_path" ]]; then
            continue
        fi
        if ! validate_binary_source "$source_path"; then
            error "RCH archive validation failed for $binary; installation refused before replacing binaries"
            return 1
        fi
        validate_binary_destination "$INSTALL_DIR/$binary" || return 1
        selected+=("$source_path")
    done
    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        verify_binary_versions "${2:-}" ${selected[@]+"${selected[@]}"} || return 1
    fi
}

install_binary_file() {
    local source_path="$1"
    local dest_path="$2"
    local temp_path

    validate_binary_source "$source_path" || return 1
    validate_binary_destination "$dest_path" || return 1
    temp_path=$(command mktemp "${dest_path}.tmp.XXXXXXXX") || return 1
    install -m 755 "$source_path" "$temp_path" || return 1

    if [[ "$dest_path" == "$INSTALL_DIR/$HOOK_BIN" &&
          "${MODE:-local}" == "local" && "${EASY_MODE:-false}" == "true" &&
          "${RCH_SKIP_DAEMON_RESTART:-}" != "1" && -x "$dest_path" ]] &&
       ! system_rchd_service_active; then
        if [[ "$DAEMON_BINARY_INSTALLED" != "true" ]]; then
            warn "Cannot upgrade the client before installing its sibling daemon; existing client retained at $dest_path"
            warn "Incoming client is staged at $temp_path"
            return 1
        fi
        # The running daemon can speak an older admission protocol than the
        # incoming client (notably 2.1.34 -> 2.1.35). Let its existing client
        # drain it and launch the new sibling rchd before replacing that client.
        # A stop before binary installation would race supervisor respawning.
        # Keep the final new-client restart below: the legacy client's success
        # is not proof of readiness under the new maintenance protocol.
        info "Using the existing client to drain rchd before replacing it..."
        if ! restart_daemon_if_needed; then
            warn "Existing client retained at $dest_path; incoming client staged at $temp_path"
            return 1
        fi
    fi

    validate_binary_destination "$dest_path" || return 1
    mv -f "$temp_path" "$dest_path" || return 1
    if [[ "$dest_path" == "$INSTALL_DIR/$DAEMON_BIN" ]]; then
        DAEMON_BINARY_INSTALLED=true
    fi
}

# Validate the complete source-built selection before activating RABS or
# replacing any core binary. These paths must match the profiles we just built:
# a retained target/release binary is not an output of either Cargo invocation.
validate_split_binaries() {
    local binary profile source_path
    local selected=()
    local binaries=("$WORKER_BIN")
    if [[ "$MODE" != "worker" ]]; then
        binaries=("$DAEMON_BIN" "$WORKER_BIN" "$HOOK_BIN")
        if [[ "$SOURCE_HAS_HOOK_FRONTEND" == "true" ]]; then
            binaries+=("$HOOK_FRONTEND_BIN")
        elif [[ -e "$INSTALL_DIR/$HOOK_FRONTEND_BIN" || -L "$INSTALL_DIR/$HOOK_FRONTEND_BIN" ]]; then
            error "Source release omits $HOOK_FRONTEND_BIN but one is already installed; use a complete matching release"
            return 1
        fi
    fi
    for binary in "${binaries[@]}"; do
        profile=daemon-release
        if [[ "$binary" == "$HOOK_FRONTEND_BIN" ]]; then
            profile=hook-release
        elif [[ "$binary" == "$HOOK_BIN" ]]; then
            profile=wrapper-release
        fi
        source_path="$TARGET_DIR/$profile/$binary"
        if ! validate_binary_source "$source_path"; then
            error "Source build validation failed for $binary; installation refused before replacing binaries"
            return 1
        fi
        validate_binary_destination "$INSTALL_DIR/$binary" || return 1
        selected+=("$source_path")
    done
    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        verify_binary_versions "" ${selected[@]+"${selected[@]}"} || return 1
    fi
}

# A021 split-profile installer: resolve NAME only from the requested PROFILE.
# RABS uses install_rabs_toolset so its launcher and binaries cannot be mixed.
install_split_binary() {
    local name="$1" profile="$2" required="$3"
    local src="$TARGET_DIR/$profile/$name"
    if [[ ! -e "$src" && ! -L "$src" ]]; then
        if [[ "$required" == "required" ]]; then
            error "Binary not found: $name (expected $TARGET_DIR/$profile/$name)"
            return 1
        fi
        info "Optional binary $name not present; skipping"
        return 0
    fi
    install_binary_file "$src" "$INSTALL_DIR/$name" || return 1
    success "Installed $name ($profile)"
}

check_rabs_launchers() {
    # Install/probe validates the captured generation before activation. Final
    # checks use either that same native helper or the installed native tool.
    [[ "${2:-}" == "--installed" ]] || return 1
    local installer="${RABS_NATIVE_INSTALLER:-$3/rabs-install}"
    if [[ ! -f "$installer" || ! -x "$installer" ]]; then
        error "Native RABS installer is unavailable for launch checks: $installer"
        return 1
    fi
    "$installer" --probe-installed --bin-dir "$3"
}

install_rabs_toolset() {
    [[ "${WITH_RABS:-false}" == "true" ]] || return 0
    local installer="$1" source_option="$2" source_path="$3"
    local bin_dir="${RCH_RABS_INSTALL_DIR:-$INSTALL_DIR}"
    if [[ ! -f "$installer" || -L "$installer" || ! -x "$installer" ]]; then
        die "Requested native RABS installer is missing or not an ordinary executable: $installer; use a Linux GNU release containing rabs-install"
    fi
    if [[ -n "$RABS_CORE_VERSION" ]]; then
        verify_binary_versions "$RABS_CORE_VERSION" "$installer" ||
            die "RABS installer does not match the selected core release. No generation activated."
    fi
    info "Installing the complete native RABS toolset into $bin_dir..."
    # The native owner captures and verifies archive/build bytes, probes the
    # staged executables, then activates the complete generation atomically.
    if ! "$installer" "$source_option" "$source_path" --bin-dir "$bin_dir" --probe; then
        die "Native RABS installation failed; inspect the reported activation state before retrying. For an unmanaged installation, choose a separate RCH_RABS_INSTALL_DIR."
    fi
    RABS_NATIVE_INSTALLER="$installer"
    success "Installed cargo-rabs, rabs-cargo, rabs-wrap, rabsd, rabs-wkr, rabs-cargo-root, rabs-recover, rabs-delivery-cas and rabs-install"
}

# Bind native source builds and installation to the same output layout. Cargo
# can otherwise honor build.target-dir/build.target from environment or config
# while an older executable remains at the installer's guessed profile path.
configure_source_build_layout() {
    local project_dir="$1" compiler_version line host_fields=0
    SOURCE_HAS_HOOK_FRONTEND=false
    if [[ -f "$project_dir/rch-hook/Cargo.toml" ]]; then
        SOURCE_HAS_HOOK_FRONTEND=true
    fi
    SOURCE_BUILD_HOST=""
    if ! compiler_version=$(rustc -vV); then
        error "Cannot determine native Rust host; source build refused before replacing binaries"
        return 1
    fi
    while IFS= read -r line; do
        if [[ "$line" == host:* ]]; then
            host_fields=$((host_fields + 1))
            SOURCE_BUILD_HOST="${line#host: }"
            SOURCE_BUILD_HOST="${SOURCE_BUILD_HOST%$'\r'}"
        fi
    done <<< "$compiler_version"
    if [[ "$host_fields" != 1 ||
          ! "$SOURCE_BUILD_HOST" =~ ^[A-Za-z0-9_]+(-[A-Za-z0-9_]+){2,}$ ]]; then
        error "Invalid native Rust host reported by rustc -vV; source build refused before replacing binaries"
        return 1
    fi

    SOURCE_BUILD_TARGET_DIR="${CARGO_TARGET_DIR:-$project_dir/target}"
    if [[ "$SOURCE_BUILD_TARGET_DIR" != /* ]]; then
        SOURCE_BUILD_TARGET_DIR="$project_dir/$SOURCE_BUILD_TARGET_DIR"
    fi
    # --target places final artifacts beneath the triple, even for the host.
    # Keep the base separate so repeated source setup never nests the triple.
    TARGET_DIR="${SOURCE_BUILD_TARGET_DIR%/}/$SOURCE_BUILD_HOST"
}

build_hook_frontend() {
    [[ "$SOURCE_HAS_HOOK_FRONTEND" == "true" && "$MODE" != "worker" ]] || return 0
    # A separate Cargo invocation prevents the CLI's rich-ui/miette features
    # from being unified into the dedicated frontend's qualified dependency set.
    info "Building lightweight rch-hook (hook-release profile)..."
    if ! cargo build --locked --profile hook-release -p rch-hook --bin rch-hook \
        --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
        error "RCH hook build failed; existing binaries were not replaced"
        return 1
    fi
}

build_rabs_toolset() {
    [[ "${WITH_RABS:-false}" == "true" ]] || return 0
    local project_dir="$1"
    info "Building the requested RABS toolset..."
    if ! cargo build --locked --profile wrapper-release -p rabs-wrap -p rabs-cli \
        --bin rabs-wrap --bin cargo-rabs --bin rabs-cargo --bin rabs-recover --bin rabs-install \
        --features rabs-cli/installer \
        --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
        die "Requested RABS wrapper/operator build failed; installation stopped"
    fi
    if ! cargo build --locked --profile daemon-release -p rabsd -p rabs-wkr \
        --bin rabsd --bin rabs-wkr --bin rabs-cargo-root --bin rabs-delivery-cas \
        --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
        die "Requested RABS daemon/worker build failed; installation stopped"
    fi
    install_rabs_toolset "$TARGET_DIR/wrapper-release/rabs-install" --from-build "$TARGET_DIR"
}

build_windows_worker() {
    if [[ "$MODE" != "worker" || "$SOURCE_BUILD_HOST" != x86_64-pc-windows-* ]]; then
        error "Windows source installation requires --worker and a native x86_64 Windows Rust toolchain"
        return 1
    fi
    cargo build --locked --profile daemon-release -p rch-wkr --bin rch-wkr \
        --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST" || return 1
    validate_split_binaries || return 1
    install_split_binary "$WORKER_BIN" "daemon-release" required
}

build_from_source() {
    info "Building from source..."

    # Find project root
    local project_dir
    if [[ -f "Cargo.toml" ]] && grep -q "remote_compilation_helper" Cargo.toml 2>/dev/null; then
        project_dir="$(pwd)"
    elif [[ -f "$(dirname "${BASH_SOURCE[0]}")/Cargo.toml" ]]; then
        project_dir="$(dirname "${BASH_SOURCE[0]}")"
    else
        die "Cannot find RCH source directory. Run from project root or clone the repo first."
    fi

    project_dir=$(cd "$project_dir" && pwd) || return 1
    cd "$project_dir" || return 1
    if [[ "${VERSION_EXPLICIT:-false}" == "true" ]]; then
        local requested_tag
        requested_tag=$(installer_release_tag "$VERSION") || return 1
        verify_source_release "$project_dir" "$requested_tag" || return 1
    fi

    # A021 split profiles: hook CLI under wrapper-release (startup +
    # footprint first), daemon/worker under daemon-release (throughput,
    # symbols retained for crashpacks). RABS is built only when requested and
    # its complete generation must install successfully before reporting success.
    configure_source_build_layout "$project_dir" || return 1
    if [[ "$WORKER_BIN" == rch-wkr.exe ]]; then
        build_windows_worker
        return $?
    fi

    if $USE_GUM; then
        if ! spin "Building rch (wrapper-release profile)..." cargo build --locked --profile wrapper-release -p rch --bin rch \
            --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            error "RCH wrapper build failed; existing binaries were not replaced"
            return 1
        fi
        if ! spin "Building rchd + rch-wkr (daemon-release profile)..." cargo build --locked --profile daemon-release -p rchd -p rch-wkr \
            --bin rchd --bin rch-wkr --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            error "RCH daemon/worker build failed; existing binaries were not replaced"
            return 1
        fi
    else
        info "Building rch (wrapper-release profile; this may take a while)..."
        if ! cargo build --locked --profile wrapper-release -p rch --bin rch \
            --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            error "RCH wrapper build failed; existing binaries were not replaced"
            return 1
        fi
        info "Building rchd + rch-wkr (daemon-release profile)..."
        if ! cargo build --locked --profile daemon-release -p rchd -p rch-wkr \
            --bin rchd --bin rch-wkr --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            error "RCH daemon/worker build failed; existing binaries were not replaced"
            return 1
        fi
    fi

    build_hook_frontend || return 1
    validate_split_binaries || return 1
    build_rabs_toolset "$project_dir" || return 1

    if [[ "$MODE" == "worker" ]]; then
        install_split_binary "$WORKER_BIN" "daemon-release" required || return 1
    else
        # Local mode: hook CLI from wrapper-release; daemon and worker from
        # daemon-release (worker binary needed for fleet deploy). Install the
        # client last so the existing client can drain the running daemon.
        install_split_binary "$DAEMON_BIN" "daemon-release" required || return 1
        install_split_binary "$WORKER_BIN" "daemon-release" required || return 1
        install_split_binary "$HOOK_BIN" "wrapper-release" required || return 1
        if [[ "$SOURCE_HAS_HOOK_FRONTEND" == "true" ]]; then
            install_split_binary "$HOOK_FRONTEND_BIN" "hook-release" required || return 1
        fi
    fi

    success "Build complete"
}

installer_release_tag() {
    local version="${1:-}"
    local tag="v${version#v}"
    if [[ -z "$version" || ! "$tag" =~ ^v[0-9][A-Za-z0-9._+-]*$ ]]; then
        error "Cannot bind installation to release version: $version"
        return 1
    fi
    printf '%s\n' "$tag"
}

release_download_url() {
    local tag="$1" asset="$2"
    if [[ ! "$tag" =~ ^v[0-9][A-Za-z0-9._+-]*$ ||
          ! "$asset" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]]; then
        error "Invalid release tag or asset name"
        return 1
    fi
    printf 'https://github.com/%s/releases/download/%s/%s\n' "$GITHUB_REPO" "$tag" "$asset"
}

verify_source_release() {
    local source_root="$1" source_tag
    local source_commit release_commit source_status
    source_tag=$(installer_release_tag "$2") || return 1
    source_commit=$(git -C "$source_root" rev-parse --verify HEAD) || return 1
    release_commit=$(git -C "$source_root" rev-parse --verify "refs/tags/${source_tag}^{commit}") || return 1
    if [[ "$source_commit" != "$release_commit" ]]; then
        error "Source checkout does not match release tag $source_tag; build refused"
        return 1
    fi
    source_status=$(git -C "$source_root" status --porcelain --untracked-files=all) || return 1
    if [[ -n "$source_status" ]]; then
        error "Source checkout has changes outside release tag $source_tag; build refused"
        return 1
    fi
}

download_binaries() {
    # Try to download pre-built binaries first
    # If not available, automatically fall back to building from source

    info "Checking for pre-built binaries..."

    # Prefer versioned release artifacts, bound to the one resolved tag.
    local asset_name=""
    local asset_url=""
    local matched_target=""
    local checksum_url=""
    local downloaded=false
    local release_info=""
    local tag_name=""
    local checksum_tag=""
    local asset_ext="${RELEASE_ARCHIVE_EXT}"

    TEMP_DIR=$(mktemp -d)
    trap 'rm -rf "$TEMP_DIR"; cleanup_lock' EXIT

    if [[ -n "${VERSION:-}" ]]; then
        tag_name=$(installer_release_tag "$VERSION") || return 1
    else
        local release_url="${GITHUB_API}/releases/latest"
        release_info=$(curl -sL --connect-timeout 10 ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$release_url" 2>/dev/null || echo "")
        if [[ -n "$release_info" ]] && echo "$release_info" | grep -q '"tag_name"'; then
            tag_name=$(echo "$release_info" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
        fi
        tag_name=$(installer_release_tag "$tag_name") || return 1
        VERSION="${tag_name#v}"
    fi

    if [[ -n "$tag_name" && ${#RELEASE_TARGETS[@]} -gt 0 ]]; then
        # Try each candidate target triple in preference order and use the first
        # asset that actually exists in this release (rch#23: linux-x86_64 falls
        # back from -musl to -gnu when only -gnu was published).
        local candidate_target
        for candidate_target in ${RELEASE_TARGETS[@]+"${RELEASE_TARGETS[@]}"}; do
            local versioned_asset="rch-${tag_name}-${candidate_target}.${asset_ext}"
            local versioned_url
            versioned_url=$(release_download_url "$tag_name" "$versioned_asset") || return 1
            info "Downloading $versioned_asset from $tag_name..."
            if curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$versioned_url" -o "$TEMP_DIR/$versioned_asset" 2>/dev/null; then
                downloaded=true
                asset_name="$versioned_asset"
                asset_url="$versioned_url"
                matched_target="$candidate_target"
                checksum_url=$(release_download_url "$tag_name" "${versioned_asset}.sha256") || return 1
                checksum_tag="$tag_name"
                break
            fi
        done
    fi

    if [[ "$downloaded" != "true" ]]; then
        local candidate_target unversioned_asset version_url
        for candidate_target in ${RELEASE_TARGETS[@]+"${RELEASE_TARGETS[@]}"}; do
            unversioned_asset="rch-${candidate_target}.${asset_ext}"
            version_url=$(release_download_url "$tag_name" "$unversioned_asset") || return 1
            info "Downloading $unversioned_asset from $tag_name..."
            if curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$version_url" -o "$TEMP_DIR/$unversioned_asset" 2>/dev/null; then
                downloaded=true
                asset_name="$unversioned_asset"
                asset_url="$version_url"
                matched_target="$candidate_target"
                checksum_tag="$tag_name"
                checksum_url=$(release_download_url "$tag_name" "${unversioned_asset}.sha256") || return 1
                break
            fi
        done
    fi

    if [[ "$downloaded" != "true" ]]; then
        warn "No pre-built binaries available for ${TARGET}"
        info "Falling back to building from source..."
        rm -rf "$TEMP_DIR"  # Clean up before fallback to avoid leak
        clone_and_build_from_source
        return
    fi

    download_and_verify_asset_checksum "$checksum_tag" "$asset_name" "$TEMP_DIR/$asset_name" "$checksum_url" || return 1
    verify_minisign_signature "$TEMP_DIR/$asset_name" "$asset_url" "$asset_name" || return 1

    # Extract and install
    info "Extracting binaries..."
    if [[ "$asset_ext" == "zip" ]]; then
        if ! command_exists unzip; then
             warn "unzip command not found"
             info "Falling back to building from source..."
             rm -rf "$TEMP_DIR"
             clone_and_build_from_source
             return
        fi
        if ! unzip -q "$TEMP_DIR/$asset_name" -d "$TEMP_DIR"; then
            warn "Failed to extract zip"
            info "Falling back to building from source..."
            rm -rf "$TEMP_DIR"  # Clean up before fallback to avoid leak
            clone_and_build_from_source
            return
        fi
    else
        if ! tar -xzf "$TEMP_DIR/$asset_name" -C "$TEMP_DIR"; then
            warn "Failed to extract tarball"
            info "Falling back to building from source..."
            rm -rf "$TEMP_DIR"  # Clean up before fallback to avoid leak
            clone_and_build_from_source
            return
        fi
    fi

    validate_archive_binaries "$TEMP_DIR" "${tag_name#v}" || return 1
    install_prebuilt_rabs_archive "$tag_name" "$matched_target" "$TEMP_DIR/$asset_name" || return 1

    if [[ "$MODE" == "worker" ]]; then
        if [[ -f "$TEMP_DIR/$WORKER_BIN" ]]; then
            install_binary_file "$TEMP_DIR/$WORKER_BIN" "$INSTALL_DIR/$WORKER_BIN" || return 1
            success "Installed $WORKER_BIN"
        else
            warn "Worker binary not in release"
            info "Falling back to building from source..."
            rm -rf "$TEMP_DIR"  # Clean up before fallback to avoid leak
            clone_and_build_from_source
            return
        fi
    else
        for binary in "$DAEMON_BIN" "$WORKER_BIN" "$HOOK_BIN" "$HOOK_FRONTEND_BIN"; do
            if [[ -f "$TEMP_DIR/$binary" ]]; then
                install_binary_file "$TEMP_DIR/$binary" "$INSTALL_DIR/$binary" || return 1
                success "Installed $binary"
            elif [[ "$binary" == "$WORKER_BIN" && "${RCH_SKIP_FLEET_SYNC:-}" == "1" ]]; then
                warn "Worker binary not in release (fleet sync disabled)"
            elif [[ "$binary" == "$HOOK_FRONTEND_BIN" ]]; then
                info "Legacy release uses the rch hook entry point"
            else
                error "Validated binary disappeared from release: $binary; installation stopped"
                return 1
            fi
        done
    fi

    success "Binary installation complete"
}

clone_and_build_from_source() {
    # Clone the repository and build from source
    # This is the fallback when pre-built binaries aren't available

    local source_tag
    source_tag=$(installer_release_tag "$VERSION") || return 1
    ensure_command git

    TEMP_DIR=$(mktemp -d) || return 1
    trap 'rm -rf "$TEMP_DIR"; cleanup_lock' EXIT

    # Check for Rust toolchain
    if ! command_exists cargo || ! command_exists rustc; then
        info "Rust toolchain not found. Installing via rustup..."
        if ! install_rust_toolchain; then
            die "Failed to install Rust. Please install manually: https://rustup.rs"
        fi
    fi

    info "Cloning repository..."
    if $USE_GUM; then
        if ! spin "Cloning RCH release $source_tag..." git clone --depth 1 --branch "$source_tag" -- "$REPO_URL" "$TEMP_DIR/rch"; then
            die "Failed to clone repository from $REPO_URL"
        fi
    else
        if ! git clone --depth 1 --branch "$source_tag" -- "$REPO_URL" "$TEMP_DIR/rch"; then
            die "Failed to clone repository from $REPO_URL"
        fi
    fi

    cd "$TEMP_DIR/rch" || die "Failed to change to cloned repository directory"
    verify_source_release "$TEMP_DIR/rch" "$source_tag" || return 1

    # A021 split profiles (see build_from_source for rationale).
    configure_source_build_layout "$TEMP_DIR/rch" || return 1
    if [[ "$WORKER_BIN" == rch-wkr.exe ]]; then
        build_windows_worker
        return $?
    fi

    if $USE_GUM; then
        if ! spin "Building rch (wrapper-release profile; this may take a few minutes)..." cargo build --locked --profile wrapper-release -p rch --bin rch \
            --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            die "Build failed. Check that Rust nightly is installed: rustup toolchain install nightly"
        fi
        if ! spin "Building rchd + rch-wkr (daemon-release profile)..." cargo build --locked --profile daemon-release -p rchd -p rch-wkr \
            --bin rchd --bin rch-wkr --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            die "Build failed. Check that Rust nightly is installed: rustup toolchain install nightly"
        fi
    else
        info "Building rch (wrapper-release profile; this may take a few minutes)..."
        if ! cargo build --locked --profile wrapper-release -p rch --bin rch \
            --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            die "Build failed. Check that Rust nightly is installed: rustup toolchain install nightly"
        fi
        info "Building rchd + rch-wkr (daemon-release profile)..."
        if ! cargo build --locked --profile daemon-release -p rchd -p rch-wkr \
            --bin rchd --bin rch-wkr --target-dir "$SOURCE_BUILD_TARGET_DIR" --target "$SOURCE_BUILD_HOST"; then
            die "Build failed. Check that Rust nightly is installed: rustup toolchain install nightly"
        fi
    fi

    build_hook_frontend || return 1
    validate_split_binaries || return 1
    build_rabs_toolset "$TEMP_DIR/rch" || return 1

    if [[ "$MODE" == "worker" ]]; then
        install_split_binary "$WORKER_BIN" "daemon-release" required || return 1
    else
        install_split_binary "$DAEMON_BIN" "daemon-release" required || return 1
        install_split_binary "$WORKER_BIN" "daemon-release" required || return 1
        install_split_binary "$HOOK_BIN" "wrapper-release" required || return 1
        if [[ "$SOURCE_HAS_HOOK_FRONTEND" == "true" ]]; then
            install_split_binary "$HOOK_FRONTEND_BIN" "hook-release" required || return 1
        fi
    fi

    success "Build from source complete"
}

# Pin the native rustup-init bytes, independently of the download response.
# Refresh the version and hashes together from each archive's .sha256 file.
download_rustup_init() {
    local dir="$1" host filename=rustup-init digest
    local base="https://static.rust-lang.org/rustup/archive/1.29.3"
    case "$TARGET" in
        linux-x86_64|linux-aarch64)
            host="${TARGET#linux-}-unknown-linux-gnu"
            if [[ "$(ldd --version 2>&1 || true)" == *musl* ]]; then
                host="${TARGET#linux-}-unknown-linux-musl"
            fi
            ;;
        darwin-x86_64|darwin-aarch64) host="${TARGET#darwin-}-apple-darwin" ;;
        windows-x86_64) host=x86_64-pc-windows-msvc; filename=rustup-init.exe ;;
        *) error "No verified Rustup bootstrap for $TARGET"; return 1 ;;
    esac
    case "$host" in
        x86_64-unknown-linux-gnu)   digest=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;;
        aarch64-unknown-linux-gnu)  digest=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;;
        x86_64-unknown-linux-musl)  digest=1552169aba2836777136ccff7a381e95c17233b5d8250cd5e10ae3cb971bfcfc ;;
        aarch64-unknown-linux-musl) digest=956deacdc27ab82ae7ac821d5d3e9e95e4795d476d17efe99743bb8531ca1031 ;;
        x86_64-apple-darwin)        digest=bc107f1fb0228de7fa32413c89c1b305cea9cd256e94b01150cd054128145429 ;;
        aarch64-apple-darwin)       digest=63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f ;;
        x86_64-pc-windows-msvc)     digest=38027d51d69a5d05493627a0634dbea52d6cd793c8f072d2373d3f4163eec7db ;;
        *) return 1 ;;
    esac

    info "Downloading Rustup for $host..."
    curl --proto '=https' --tlsv1.2 -fsS ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} \
        "$base/$host/$filename" -o "$dir/$filename" || return 1
    printf '%s  %s\n' "$digest" "$filename" > "$dir/rustup.sha256" || return 1
    verify_checksum "$dir/$filename" "$dir/rustup.sha256" "$filename" || return 1
    chmod 700 "$dir/$filename" || return 1
}

install_rust_toolchain() {
    if command_exists rustup; then
        info "rustup found, ensuring nightly toolchain..."
        rustup toolchain install nightly || return 1
    else
        local installer="$TEMP_DIR/rustup-init"
        if [[ "$TARGET" == windows-x86_64 ]]; then
            installer="$installer.exe"
        fi
        download_rustup_init "$TEMP_DIR" || return 1
        "$installer" -y --default-toolchain nightly || return 1
        export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
    fi
    if ! command_exists cargo || ! command_exists rustc; then
        error "Rustup completed but cargo and rustc are not both available on PATH"
        return 1
    fi
    success "Rust installed successfully"
}

# ============================================================================
# Checksum Verification
# ============================================================================

download_and_verify_asset_checksum() {
    local tag="$1"
    local asset_name="$2"
    local asset_path="$3"
    local sidecar_url="$4"

    local sidecar_file="$TEMP_DIR/${asset_name}.sha256"
    if curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$sidecar_url" -o "$sidecar_file" 2>/dev/null; then
        verify_checksum "$asset_path" "$sidecar_file" "$asset_name" true
        return $?
    fi

    local manifest manifest_url checksum_file
    for manifest in SHA256SUMS checksums.txt; do
        checksum_file="$TEMP_DIR/${asset_name}.$manifest"
        manifest_url=$(release_download_url "$tag" "$manifest") || return 1
        if curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$manifest_url" -o "$checksum_file" 2>/dev/null; then
            verify_checksum "$asset_path" "$checksum_file" "$asset_name"
            return $?
        fi
    done
    error "No checksum available for $asset_name from $tag; installation refused"
    return 1
}

install_prebuilt_rabs_archive() {
    [[ "${WITH_RABS:-false}" == "true" ]] || return 0
    local tag_name="$1"
    local matched_target="$2"
    local core_archive="$3"

    # Legacy/custom combined bundles already contain rabs-install beside the core binaries.
    if [[ -f "$TEMP_DIR/rabs-install" && ! -L "$TEMP_DIR/rabs-install" && -x "$TEMP_DIR/rabs-install" ]]; then
        install_rabs_toolset "$TEMP_DIR/rabs-install" --from-archive "$core_archive"
        return 0
    fi

    # Standard DSR split-profile releases publish RABS separately as
    # rabs-${tag}-${linux-gnu-target}.tar.gz (packaging/rabs/dsr-split-profile.toml).
    local rabs_candidates=()
    if [[ "$matched_target" == *-unknown-linux-gnu ]]; then
        rabs_candidates+=("$matched_target")
    fi
    local candidate
    for candidate in ${RELEASE_TARGETS[@]+"${RELEASE_TARGETS[@]}"}; do
        if [[ "$candidate" == *-unknown-linux-gnu && "$candidate" != "$matched_target" ]]; then
            rabs_candidates+=("$candidate")
        fi
    done

    if [[ ${#rabs_candidates[@]} -eq 0 ]]; then
        error "Prebuilt --with-rabs requires a Linux GNU release target (rabs-${tag_name}-<target>.tar.gz); current target is ${TARGET}"
        return 1
    fi

    local rabs_asset="" rabs_url="" rabs_checksum_url=""
    local rabs_downloaded=false
    local attempted=""
    for candidate in ${rabs_candidates[@]+"${rabs_candidates[@]}"}; do
        local candidate_asset="rabs-${tag_name}-${candidate}.tar.gz"
        local candidate_url
        candidate_url=$(release_download_url "$tag_name" "$candidate_asset") || return 1
        attempted="${attempted}${attempted:+, }${candidate_asset}"
        info "Downloading RABS release archive $candidate_asset from $tag_name..."
        if curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$candidate_url" -o "$TEMP_DIR/$candidate_asset" 2>/dev/null; then
            rabs_downloaded=true
            rabs_asset="$candidate_asset"
            rabs_url="$candidate_url"
            rabs_checksum_url=$(release_download_url "$tag_name" "${candidate_asset}.sha256") || return 1
            break
        fi
    done

    if [[ "$rabs_downloaded" != "true" ]]; then
        error "Requested --with-rabs release archive not found for $tag_name (tried: ${attempted})"
        return 1
    fi

    download_and_verify_asset_checksum "$tag_name" "$rabs_asset" "$TEMP_DIR/$rabs_asset" "$rabs_checksum_url" || return 1
    verify_minisign_signature "$TEMP_DIR/$rabs_asset" "$rabs_url" "$rabs_asset" || return 1

    local rabs_stage="$TEMP_DIR/rabs-stage"
    mkdir -p "$rabs_stage"
    info "Extracting RABS release archive..."
    if ! tar -xzf "$TEMP_DIR/$rabs_asset" -C "$rabs_stage"; then
        error "Failed to extract RABS release archive: $rabs_asset"
        return 1
    fi

    install_rabs_toolset "$rabs_stage/rabs-install" --from-archive "$TEMP_DIR/$rabs_asset"
}

verify_checksum() {
    local file="$1"
    local checksum_file="$2"
    local filename="$3"
    local allow_bare="${4:-false}"

    info "Verifying checksum..."

    local expected manifest_content
    if ! manifest_content=$(cat "$checksum_file") ||
       ! expected=$(extract_checksum_from_manifest "$manifest_content" "$filename" "$allow_bare"); then
        error "Checksum missing, malformed or ambiguous for $filename"
        return 1
    fi

    if [[ -z "$expected" ]]; then
        error "Checksum not found for $filename"
        return 1
    fi

    local computed
    if command_exists sha256sum; then
        computed=$(sha256sum < "$file" | awk '{print $1}') || return 1
    elif command_exists shasum; then
        computed=$(shasum -a 256 < "$file" | awk '{print $1}') || return 1
    else
        error "No SHA256 tool found (sha256sum or shasum required)"
        return 1
    fi

    if [[ "$expected" != "$computed" ]]; then
        error "Checksum verification failed!"
        error "  Expected: $expected"
        error "  Got:      $computed"
        return 1
    fi

    success "Checksum verified"
}

extract_checksum_from_manifest() {
    local manifest_content="$1"
    local filename="$2"
    local allow_bare="${3:-false}"

    printf '%s\n' "$manifest_content" | awk -v file="$filename" -v bare="$allow_bare" '
        {
            sub(/\r$/, "")
            if (!NF) next
            records++
            path = $2
            sub(/^\*/, "", path)
            sub(/^\.\//, "", path)
            if (path == file || (bare == "true" && NF == 1)) {
                count++
                if ((NF != 2 && !(bare == "true" && NF == 1)) ||
                    length($1) != 64 || $1 !~ /^[[:xdigit:]]+$/) {
                    invalid = 1
                }
                checksum = tolower($1)
            }
        }
        END {
            if (count != 1 || invalid || (bare == "true" && records != 1)) exit 1
            print checksum
        }
    '
}

# ============================================================================
# Version Detection
# ============================================================================

detect_target_version() {
    # If VERSION already set (e.g., from environment), use it
    if [[ -n "${VERSION:-}" ]]; then
        VERSION_EXPLICIT=true
        return 0
    fi

    # Local operations never need release discovery. For an unnamed archive
    # the banner uses the installer version. Verification probes the payload.
    if [[ -n "${OFFLINE_TARBALL:-}" ]]; then
        if [[ "${OFFLINE_TARBALL##*/}" =~ ^rch-v?([0-9]+\.[0-9]+\.[0-9]+) ]]; then
            VERSION="${BASH_REMATCH[1]}"
        else
            VERSION="$INSTALLER_VERSION"
        fi
        return 0
    fi
    if [[ "${VERIFY_ONLY:-false}" == "true" || "${UNINSTALL:-false}" == "true" ]]; then
        VERSION="$INSTALLER_VERSION"
        return 0
    fi

    # If building from source, read from Cargo.toml
    if [[ "${FROM_SOURCE:-false}" == "true" ]] || \
       { [[ -f "Cargo.toml" ]] && grep -q "remote_compilation_helper" Cargo.toml 2>/dev/null; }; then
        local cargo_version=""

        # Check if this is a Cargo workspace (root Cargo.toml has [workspace])
        # In workspaces, version is often defined in [workspace.package] section
        if [[ -f "Cargo.toml" ]] && grep -q '^\[workspace\]' Cargo.toml 2>/dev/null; then
            # Extract version from [workspace.package] section using awk
            cargo_version=$(awk '
                /^\[workspace\.package\]/ { in_section=1; next }
                /^\[/ { in_section=0 }
                in_section && /^version[[:space:]]*=[[:space:]]*"/ {
                    gsub(/^version[[:space:]]*=[[:space:]]*"/, "")
                    gsub(/".*$/, "")
                    print
                    exit
                }
            ' Cargo.toml)
        fi

        # If workspace extraction failed or not a workspace, try direct extraction
        if [[ -z "$cargo_version" ]]; then
            if [[ -f "rch/Cargo.toml" ]]; then
                cargo_version=$(sed -n 's/^version = "\(.*\)"/\1/p' rch/Cargo.toml | head -1)
            fi
        fi

        # Last resort: try root Cargo.toml with simple pattern
        if [[ -z "$cargo_version" ]] && [[ -f "Cargo.toml" ]]; then
            cargo_version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
        fi

        if [[ -n "$cargo_version" ]]; then
            VERSION="$cargo_version"
            return 0
        fi
    fi

    # Try to fetch latest from GitHub (with timeout)
    local latest
    # NB: use "v*" not "v\?" - \? is a GNU sed extension that BSD sed (macOS)
    # does not understand, where it silently yields an empty match and sends us
    # down the stale-fallback path.
    latest=$(curl -sL --connect-timeout 5 "${GITHUB_API}/releases/latest" 2>/dev/null | \
             sed -n 's/.*"tag_name": *"v*\([^"]*\)".*/\1/p' | head -1)
    if [[ -n "$latest" ]]; then
        VERSION="$latest"
        return 0
    fi

    # The api.github.com endpoint above is rate limited to 60 requests/hour for
    # unauthenticated clients, per source IP. A host that installs many tools in
    # one batch (or several hosts behind one NAT) exhausts that budget, and the
    # rate-limited response carries no "tag_name" — so the parse above yields an
    # empty string and we silently fall through. Retry via the github.com
    # releases/latest redirect, which is not part of the API rate limit: it 302s
    # to .../releases/tag/vX.Y.Z, so the resolved URL carries the version.
    local latest_url
    latest_url=$(curl -sL -o /dev/null --connect-timeout 5 --max-time 20 \
                 -w '%{url_effective}' "${REPO_URL}/releases/latest" 2>/dev/null)
    latest=$(printf '%s' "$latest_url" | sed -n 's|.*/releases/tag/v*\([0-9][0-9.]*\).*|\1|p')
    if [[ -n "$latest" ]]; then
        VERSION="$latest"
        return 0
    fi

    # Fallback to installer version. This is a floor, not a target: it goes stale
    # every release, so enforce_no_downgrade() below refuses to replace a newer
    # existing install with it.
    VERSION="$INSTALLER_VERSION"
}

# Refuse to replace an existing install with an older one.
#
# Version discovery is best-effort (network, API rate limits, offline installs),
# and every fallback path is stale by construction. Without this guard a
# transient lookup failure turns a routine "keep tools updated" run into a
# silent DOWNGRADE of a working binary — which is exactly how the fleet ended up
# running rch 1.0.52 while 1.0.57 was the published release.
#
# An explicitly requested version (VERSION=... or --version) is always honoured,
# so intentional rollbacks still work.
version_gt() {
    [[ "$1" != "$2" ]] && \
        [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V 2>/dev/null | tail -1)" == "$1" ]]
}

enforce_no_downgrade() {
    [[ "${VERSION_EXPLICIT:-false}" == "true" ]] && return 0
    [[ -n "${OFFLINE_TARBALL:-}" ]] && return 0
    [[ "${FROM_SOURCE:-false}" == "true" ]] && return 0
    [[ -x "$INSTALL_DIR/rch" ]] || return 0

    local current
    current=$("$INSTALL_DIR/rch" --version 2>/dev/null | head -1 | sed 's/rch //' | awk '{print $1}')
    [[ -n "$current" ]] || return 0
    [[ -n "${VERSION:-}" ]] || return 0

    if version_gt "$current" "$VERSION"; then
        warn "Installed rch v${current} is newer than resolved target v${VERSION}."
        warn "This usually means the release lookup failed (GitHub API rate limit) and"
        warn "the installer fell back to its built-in floor. Keeping v${current}."
        info "To force a specific version anyway: VERSION=${VERSION} $0"
        VERSION="$current"
        SKIP_INSTALL_NO_DOWNGRADE=true
    fi
    return 0
}

# ============================================================================
# Upgrade Detection
# ============================================================================

check_existing_install() {
    if [[ -x "$INSTALL_DIR/rch" ]]; then
        local current
        current=$("$INSTALL_DIR/rch" --version 2>/dev/null | head -1 | sed 's/rch //' || echo "")
        if [[ -n "$current" ]]; then
            if $USE_GUM; then
                gum style \
                    --border rounded \
                    --border-foreground 208 \
                    --padding "0 2" \
                    "Upgrading RCH" \
                    "Current: v$current" \
                    "Target:  v$VERSION"
            else
                draw_box "1;33" \
                    "Upgrading RCH" \
                    "Current: v$current" \
                    "Target:  v$VERSION"
            fi
            return 0
        fi
    fi
    return 1
}

# ============================================================================
# Minisign & Sigstore Signature Verification
# ============================================================================

verify_minisign_signature() {
    local file="$1"
    local artifact_url="$2"
    local label="${3:-$(basename "$file")}"

    local sig_url="${artifact_url}.minisig"
    local sig_file="${file}.minisig"

    if ! command_exists minisign; then
        if [[ "${REQUIRE_SIGNATURE:-false}" == "true" ]]; then
            error "Signature verification required (--require-signature / RCH_REQUIRE_SIGNATURE=true) but minisign is not installed"
            return 1
        fi
        warn "minisign not installed; verified SHA-256 checksum only for $label (install minisign to verify release key ${RELEASE_MINISIGN_KEY_ID})"
        return 0
    fi

    info "Downloading minisign signature for $label..."
    if ! curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$sig_url" -o "$sig_file" 2>/dev/null; then
        rm -f "$sig_file"
        if [[ "${REQUIRE_SIGNATURE:-false}" == "true" ]]; then
            error "Signature verification required, but ${label}.minisig could not be downloaded from ${sig_url}"
            return 1
        fi
        warn "No .minisig signature published for $label; verified SHA-256 checksum only"
        return 0
    fi

    info "Verifying minisign signature (key ${RELEASE_MINISIGN_KEY_ID})..."
    local verify_err=""
    if ! verify_err=$(minisign -V -q -P "$RELEASE_MINISIGN_PUBLIC_KEY" -m "$file" -x "$sig_file" 2>&1); then
        rm -f "$sig_file"
        error "Minisign signature verification failed for $label (expected key ${RELEASE_MINISIGN_KEY_ID})!"
        if [[ -n "$verify_err" ]]; then
            error "  minisign: $verify_err"
        fi
        return 1
    fi

    rm -f "$sig_file"
    success "Minisign signature verified (key ${RELEASE_MINISIGN_KEY_ID})"
    return 0
}

# ============================================================================
# Skill Installation
# ============================================================================

# A destination already holds a *full* skill (not the inline stub) when SKILL.md
# is present and at least one companion reference file exists beside it — the
# stub only ever writes a lone SKILL.md. Used to keep the stub fallback from
# downgrading a real skill on unattended re-runs (nightly updaters). See GH#45.
_rch_skill_is_full() {
    local dest="$1"
    [[ -f "${dest}/SKILL.md" ]] || return 1
    local f
    for f in "${dest}"/references/*.md "${dest}"/assets/*.toml; do
        [[ -f "$f" ]] && return 0
    done
    return 1
}

# An `rch` skill package installed by jsm (jeffreys-skills.md) belongs to jsm,
# and copying RCH's tree over it would leave a hybrid of the two distributions
# (GH#93). Without jsm on PATH this is never true, so behaviour is unchanged.
# If jsm is present but cannot list its packages, nothing is known about
# ownership: warn and keep today's behaviour (install), and point at the
# explicit opt-out, which never depends on this detection.
_rch_skill_managed_by_jsm() {
    command_exists jsm || return 1
    local listing=""
    local -a runner=()
    if command_exists timeout; then
        runner=(timeout 20)
    elif command_exists gtimeout; then
        runner=(gtimeout 20)
    fi
    # `jsm list --json` reads local installed state. JSM_OFFLINE=true keeps it
    # off the network; unlike the --offline flag, a jsm release that predates
    # offline mode ignores the variable instead of rejecting the command.
    # Its output is {"skills": [{"name": "...", ...}], ...}.
    # The `+` form keeps an empty runner safe under `set -u` on bash < 4.4.
    if ! listing=$(JSM_OFFLINE=true ${runner[@]+"${runner[@]}"} jsm list --json 2>/dev/null); then
        warn "jsm is installed but 'jsm list --json' failed; cannot tell whether jsm manages the rch skill. Set RCH_SKIP_SKILL=1 (or pass --skip-skill) to leave it untouched."
        return 1
    fi
    # Match in-process, not with `printf | grep -q`: grep -q exits at the first
    # match, and under pipefail the writer's SIGPIPE on a listing larger than a
    # pipe buffer would turn that match into a miss.
    local rch_entry='"name"[[:space:]]*:[[:space:]]*"rch"'
    [[ "$listing" =~ $rch_entry ]]
}

install_skill() {
    local claude_dest="$HOME/.claude/skills/rch"
    local codex_dest="$HOME/.codex/skills/rch"
    local installed_claude=false
    local installed_codex=false
    local repo_skill_path=""
    local skill_raw_base="https://raw.githubusercontent.com/${GITHUB_REPO}/main/.claude/skills/rch"
    local skill_stage="${TEMP_DIR:-/tmp}/rch-skill-stage.$$"
    local raw_skill_ok=true
    local rel_path=""
    local script_dir
    local skill_url="https://github.com/${GITHUB_REPO}/releases/latest/download/skill.tar.gz"
    local skill_temp="${TEMP_DIR:-/tmp}/skill.tar.gz"
    # Optional companion files fetched alongside SKILL.md. Keep this in sync with
    # the actual .claude/skills/rch tree, but a stale entry here is no longer
    # fatal: only SKILL.md is required (see the fetch loop below), so a renamed
    # or removed companion degrades to a warning instead of discarding the whole
    # raw-tree install and falling through to the inline stub.
    local skill_files=(
        "assets/workers-template.toml"
        "references/COMMANDS.md"
        "references/CONFIGURATION.md"
        "references/DISK_AND_PRESSURE.md"
        "references/ERROR_CODES.md"
        "references/EXEC_MODES.md"
        "references/FAIL_OPEN.md"
        "references/HOOKS.md"
        "references/MACHINE_INTROSPECTION.md"
        "references/MULTI_AGENT_CONTENTION.md"
        "references/OPERATIONS.md"
        "references/PATH_DEPENDENCIES.md"
        "references/RECOVERY_PLAYBOOKS.md"
        "references/SELF_HEALING.md"
        "references/SHIM.md"
        "references/SSH_KEY_RECOVERY.md"
        "references/SSH_TUNING.md"
        "references/TELEMETRY_RECOVERY.md"
        "references/TROUBLESHOOTING.md"
        "references/WORKERS.md"
        "scripts/auto_recover.sh"
        "scripts/diagnose-rch.sh"
        "scripts/mine_rch_history.sh"
        "scripts/multi_agent_safety.sh"
        "scripts/protocol_test.sh"
        "scripts/validate-setup.sh"
        "scripts/worker_disk_triage.sh"
    )

    # GH#93: decide before creating, downloading or copying anything, so a skip
    # leaves both skill trees exactly as they were. Only the companion skill is
    # skipped; binaries, hook and daemon setup are unaffected.
    if [[ "${SKIP_SKILL:-false}" == "true" || "${RCH_SKIP_SKILL:-}" == "1" ]]; then
        info "Skipping the RCH companion skill (RCH_SKIP_SKILL=1 / --skip-skill)"
        return 0
    fi
    if _rch_skill_managed_by_jsm; then
        info "Skipping the RCH companion skill: jsm manages the installed rch skill (update it with jsm)"
        return 0
    fi

    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    if [[ -f "$script_dir/.claude/skills/rch/SKILL.md" ]]; then
        repo_skill_path="$script_dir/.claude/skills/rch"
    elif [[ -n "${OFFLINE_TARBALL:-}" ]]; then
        info "Offline installation: no local RCH skill found, skipping skill download"
        return 0
    fi

    info "Installing RCH skill for AI coding agents..."

    # Create both skill directories
    mkdir -p "$claude_dest/references"
    mkdir -p "$codex_dest/references"

    if [[ -n "$repo_skill_path" ]] && cp -R "${repo_skill_path}/." "$claude_dest/" && cp -R "${repo_skill_path}/." "$codex_dest/"; then
        success "Installed RCH skill from repository source at $repo_skill_path"
        show_skill_info true true
        return 0
    fi
    if [[ -n "${OFFLINE_TARBALL:-}" ]]; then
        warn "Could not copy the local RCH skill. Offline installation skips downloads."
        return 0
    fi

    mkdir -p "$skill_stage/assets" "$skill_stage/references" "$skill_stage/scripts"
    # SKILL.md is mandatory; without it the raw tree cannot yield a usable skill.
    if ! curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "${skill_raw_base}/SKILL.md" -o "${skill_stage}/SKILL.md" 2>/dev/null; then
        raw_skill_ok=false
    fi
    # Companion files are best-effort: a single missing/renamed file must not
    # discard the whole install (that regression is what forced every tarball
    # user onto the inline stub — see GH#45).
    if $raw_skill_ok; then
        for rel_path in "${skill_files[@]}"; do
            mkdir -p "${skill_stage}/$(dirname "$rel_path")"
            if ! curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "${skill_raw_base}/${rel_path}" -o "${skill_stage}/${rel_path}" 2>/dev/null; then
                warn "Skill companion file not found (skipping): ${rel_path}"
                rm -f "${skill_stage}/${rel_path}" 2>/dev/null || true
            fi
        done
    fi

    if $raw_skill_ok && cp -R "${skill_stage}/." "$claude_dest/" && cp -R "${skill_stage}/." "$codex_dest/"; then
        success "Installed RCH skill from repository raw skill tree"
        show_skill_info true true
        return 0
    fi

    # Try release-packaged skill only after repo-local and raw repo sources.
    if curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$skill_url" -o "$skill_temp" 2>/dev/null; then
        if tar -xzf "$skill_temp" -C "$HOME/.claude/skills" 2>/dev/null; then
            installed_claude=true
        fi
        if tar -xzf "$skill_temp" -C "$HOME/.codex/skills" 2>/dev/null; then
            installed_codex=true
        fi
        rm -f "$skill_temp"

        if $installed_claude || $installed_codex; then
            [[ $installed_claude == true ]] && success "Installed RCH skill to $claude_dest"
            [[ $installed_codex == true ]] && success "Installed RCH skill to $codex_dest"
            show_skill_info "$installed_claude" "$installed_codex"
            return 0
        fi
    fi

    # Fallback: create minimal skill inline
    info "Creating minimal skill (download failed)..."

    local skill_content
    skill_content=$(cat << 'SKILL_EOF'
---
name: rch
description: >-
  Offload cargo/gcc/bun builds to remote workers. Use when compilation is slow,
  workers are unhealthy, hook routing is unclear, or remote sync/execution is
  failing.
---

# RCH — Remote Compilation Helper

Use this skill for remote compilation offload, worker fleet health checks, and hook incident recovery.

## Quick Start

```bash
rch check
rch status --workers --jobs
rch workers probe --all
rch hook status
rch diagnose --dry-run "cargo check --workspace --all-targets"
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_<name> cargo check --workspace --all-targets
```

If `rch exec -- ...` succeeds, remote offload is healthy and remaining failures are likely project/toolchain specific.

If `rch status` shows storage pressure, always check both `/` and `/tmp` on the worker before deciding what to fix:

```bash
ssh ubuntu@<host> 'df -h / /tmp && free -h && cat /proc/pressure/memory && cat /proc/pressure/io'
```

---

## Fast Triage Order

Run in this order and stop at the first failing stage:

1. **Availability**
```bash
rch check
rch status --workers --jobs
rch workers probe --all
rch queue
```

2. **Config + socket consistency**
```bash
rch config show --sources
rch --json config get general.socket_path
rch --json daemon status
```

3. **Hook integration**
```bash
rch hook status
rch agents status
rch hook install
```

4. **Command classification + path closure**
```bash
rch diagnose "cargo build --release"
rch diagnose --dry-run "cargo test --workspace"
```

5. **Remote compile proof**
```bash
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_<name> cargo check --workspace --all-targets
```

6. **If sync fails or storage looks bad, inspect the worker directly**
```bash
ssh ubuntu@<host> 'df -h / /tmp'
ssh ubuntu@<host> 'du -sh /tmp/rch-* /tmp/rch_target_* 2>/dev/null | sort -h'
ssh ubuntu@<host> 'find /data/projects -maxdepth 2 -type d \\( -name "target_rch_*" -o -name "target_*" -o -name "target-*" -o -name target \\) -exec du -sh {} + 2>/dev/null | sort -h | tail'
```

---

## Quick Fixes

| Symptom | Command |
|---------|---------|
| Hook not installed | `rch hook install && rch hook status` |
| Daemon not running | `rch daemon start` |
| Socket mismatch / stale daemon state | `rch daemon restart -y` then `rch --json daemon status` |
| No workers configured | `rch workers discover --add --yes && rch workers setup --all` |
| Workers unreachable | `rch workers probe --all` then fix SSH key/host reachability |
| Transfer churn under target dirs | Add excludes in `~/.config/rch/config.toml`, then `rch daemon reload` |
| Path dependency missing remotely | Ensure required sibling repos exist on workers under canonical project roots, then retry `rch exec -- ...` |
| Sync fails with `Permission denied` in `/data/projects/<repo>` | Fix remote mirror ownership: `ssh ubuntu@<host> 'sudo chown -R ubuntu:ubuntu /data/projects/<repo> && sudo chmod 775 /data/projects/<repo>'` |
| Worker shows pressure warning | Check `/` and `/tmp` separately, then inspect stale `rch_target_*`, `rch-*`, and `target_rch_*` dirs before broader cleanup |
| Need full environment diagnosis | `rch doctor` and `rch config doctor` |

---

## Reference Index

Use these files for full depth:

- **Runbooks + operational playbooks**: `references/OPERATIONS.md`
- **Troubleshooting flow + failure signatures**: `references/TROUBLESHOOTING.md`
- **Worker lifecycle operations**: `references/WORKERS.md`
- **Config hierarchy + environment controls**: `references/CONFIGURATION.md`
- **PreToolUse hook protocol and behavior**: `references/HOOKS.md`
- **Workers config template**: `assets/workers-template.toml`
- **Project docs**: https://github.com/Dicklesworthstone/remote_compilation_helper
SKILL_EOF
)

    # Write to both destinations — but never downgrade an existing full skill to
    # the stub. On unattended re-runs (e.g. the nightly ACFS updater) a transient
    # fetch failure must not clobber a real skill already on disk (GH#45).
    if _rch_skill_is_full "$claude_dest"; then
        warn "Keeping existing full RCH skill at $claude_dest (not overwriting with stub)"
    else
        echo "$skill_content" > "$claude_dest/SKILL.md"
        installed_claude=true
        success "Created RCH skill at $claude_dest"
    fi
    if _rch_skill_is_full "$codex_dest"; then
        warn "Keeping existing full RCH skill at $codex_dest (not overwriting with stub)"
    else
        echo "$skill_content" > "$codex_dest/SKILL.md"
        installed_codex=true
        success "Created RCH skill at $codex_dest"
    fi
    show_skill_info "$installed_claude" "$installed_codex"
}

# Show info about the installed skill
show_skill_info() {
    local installed_claude="${1:-true}"
    local installed_codex="${2:-false}"

    echo ""

    # Build location lines based on what was installed
    local loc_lines=()
    [[ "$installed_claude" == "true" ]] && loc_lines+=("  📂 Claude Code:  ~/.claude/skills/rch/")
    [[ "$installed_codex" == "true" ]] && loc_lines+=("  📂 Codex CLI:    ~/.codex/skills/rch/")

    if $USE_GUM; then
        gum style \
            --border rounded \
            --border-foreground 141 \
            --padding "1 2" \
            --align left \
            "🤖 AI Agent Skills Installed" \
            "" \
            "The RCH skill is now available to AI coding agents." \
            "It provides setup guidance, troubleshooting, and quick fixes." \
            "" \
            "Installed to:" \
            ${loc_lines[@]+"${loc_lines[@]}"} \
            "" \
            "How Skills Work:" \
            "  When you describe an RCH problem to your AI agent," \
            "  the skill activates automatically. No slash commands" \
            "  needed—just describe the issue naturally:" \
            "" \
            "    \"rch doctor is showing errors\"" \
            "    \"no workers available\"" \
            "    \"how do I add a new worker?\"" \
            "" \
            "  The agent will use the skill's knowledge to help." \
            "" \
            "Trigger phrases: rch doctor, workers.toml, fleet deploy," \
            "                 no workers, compilation slow, self-test"
    else
        echo ""
        if $USE_COLOR; then
            echo -e "${BOLD}${CYAN}╭───────────────────────────────────────────────────────────╮${NC}"
            echo -e "${BOLD}${CYAN}│${NC}  ${BOLD}🤖 AI Agent Skills Installed${NC}                             ${BOLD}${CYAN}│${NC}"
            echo -e "${BOLD}${CYAN}╰───────────────────────────────────────────────────────────╯${NC}"
        else
            echo "╭───────────────────────────────────────────────────────────╮"
            echo "│  AI Agent Skills Installed                                │"
            echo "╰───────────────────────────────────────────────────────────╯"
        fi
        echo ""
        echo "  The RCH skill is now available to AI coding agents."
        echo "  It provides setup guidance, troubleshooting, and quick fixes."
        echo ""
        echo "  Installed to:"
        for line in ${loc_lines[@]+"${loc_lines[@]}"}; do
            echo "$line"
        done
        echo ""
        if $USE_COLOR; then
            echo -e "  ${BOLD}How Skills Work:${NC}"
        else
            echo "  How Skills Work:"
        fi
        echo "  ─────────────────"
        echo "  When you describe an RCH problem to your AI agent,"
        echo "  the skill activates automatically. No slash commands"
        echo "  needed—just describe the issue naturally:"
        echo ""
        if $USE_COLOR; then
            echo -e "    ${DIM}\"rch doctor is showing errors\"${NC}"
            echo -e "    ${DIM}\"no workers available\"${NC}"
            echo -e "    ${DIM}\"how do I add a new worker?\"${NC}"
        else
            echo "    \"rch doctor is showing errors\""
            echo "    \"no workers available\""
            echo "    \"how do I add a new worker?\""
        fi
        echo ""
        echo "  The agent will use the skill's knowledge to help."
        echo ""
        if $USE_COLOR; then
            echo -e "  ${BOLD}Trigger phrases:${NC} rch doctor, workers.toml, fleet deploy,"
        else
            echo "  Trigger phrases: rch doctor, workers.toml, fleet deploy,"
        fi
        echo "                   no workers, compilation slow, self-test"
    fi
}

# ============================================================================
# Offline Installation
# ============================================================================

install_from_tarball() {
    local tarball="$1"

    if [[ ! -f "$tarball" ]]; then
        die "Tarball not found: $tarball"
    fi

    info "Installing from offline tarball: $tarball"

    TEMP_DIR=$(mktemp -d)
    trap 'rm -rf "$TEMP_DIR"; cleanup_lock' EXIT

    # Extract tarball
    if $USE_GUM; then
        if ! spin "Extracting tarball..." tar -xzf "$tarball" -C "$TEMP_DIR"; then
            error "Offline tarball extraction failed; existing binaries were not replaced"
            return 1
        fi
    else
        info "Extracting tarball..."
        if ! tar -xzf "$tarball" -C "$TEMP_DIR"; then
            error "Offline tarball extraction failed; existing binaries were not replaced"
            return 1
        fi
    fi

    validate_archive_binaries "$TEMP_DIR" || return 1
    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        if [[ -f "$TEMP_DIR/rabs-install" && ! -L "$TEMP_DIR/rabs-install" && -x "$TEMP_DIR/rabs-install" ]]; then
            install_rabs_toolset "$TEMP_DIR/rabs-install" --from-archive "$tarball"
        else
            local offline_rabs="${RCH_OFFLINE_RABS_TARBALL:-}"
            if [[ -z "$offline_rabs" ]]; then
                local tarball_dir tarball_base candidate_rabs
                tarball_dir=$(dirname "$tarball")
                tarball_base=$(basename "$tarball")
                if [[ "$tarball_base" == rch-* ]]; then
                    candidate_rabs="${tarball_dir}/rabs-${tarball_base#rch-}"
                    if [[ -f "$candidate_rabs" ]]; then
                        offline_rabs="$candidate_rabs"
                    fi
                fi
            fi
            if [[ -n "$offline_rabs" && -f "$offline_rabs" ]]; then
                local rabs_stage="$TEMP_DIR/rabs-stage"
                mkdir -p "$rabs_stage"
                info "Extracting companion offline RABS tarball: $offline_rabs"
                if ! tar -xzf "$offline_rabs" -C "$rabs_stage"; then
                    error "Offline RABS tarball extraction failed: $offline_rabs"
                    return 1
                fi
                install_rabs_toolset "$rabs_stage/rabs-install" --from-archive "$offline_rabs"
            else
                install_rabs_toolset "$TEMP_DIR/rabs-install" --from-archive "$tarball"
            fi
        fi
    fi

    # Install binaries from tarball
    if [[ "$MODE" == "worker" ]]; then
        if [[ -f "$TEMP_DIR/$WORKER_BIN" ]]; then
            install_binary_file "$TEMP_DIR/$WORKER_BIN" "$INSTALL_DIR/$WORKER_BIN" || return 1
            success "Installed $WORKER_BIN"
        else
            die "Worker binary not found in tarball"
        fi
    else
        for binary in "$DAEMON_BIN" "$WORKER_BIN" "$HOOK_BIN" "$HOOK_FRONTEND_BIN"; do
            if [[ -f "$TEMP_DIR/$binary" ]]; then
                install_binary_file "$TEMP_DIR/$binary" "$INSTALL_DIR/$binary" || return 1
                success "Installed $binary"
            elif [[ "$binary" == "$WORKER_BIN" ]]; then
                if [[ "${RCH_SKIP_FLEET_SYNC:-}" == "1" ]]; then
                    warn "Worker binary not found in tarball (fleet sync disabled)"
                else
                    die "Worker binary not found in tarball (required for fleet deploy)"
                fi
            elif [[ "$binary" == "$HOOK_FRONTEND_BIN" ]]; then
                info "Legacy tarball uses the rch hook entry point"
            else
                error "Validated binary disappeared from tarball: $binary; installation stopped"
                return 1
            fi
        done
    fi

    success "Offline installation complete"
}

install_binaries() {
    # Check for offline tarball first
    if [[ -n "${OFFLINE_TARBALL:-}" ]]; then
        install_from_tarball "$OFFLINE_TARBALL"
        return
    fi

    if [[ "${FROM_SOURCE:-false}" == "true" ]]; then
        build_from_source
    else
        # Try source first (if we're in the repo), otherwise download
        if [[ -f "Cargo.toml" ]] && grep -q "remote_compilation_helper" Cargo.toml 2>/dev/null; then
            info "Found source directory, building from source..."
            FROM_SOURCE=true
            build_from_source
        else
            # Try binary download (handles fallback to source build internally)
            download_binaries
        fi
    fi
}

# ============================================================================
# Configuration
# ============================================================================

generate_default_config() {
    local daemon_config="$CONFIG_DIR/daemon.toml"
    local workers_config="$CONFIG_DIR/workers.toml"

    if [[ ! -f "$daemon_config" ]]; then
        info "Generating default daemon configuration..."
        cat > "$daemon_config" << 'EOF'
# RCH Daemon Configuration
# See: https://github.com/Dicklesworthstone/remote_compilation_helper

# The daemon socket is not set in this file (a socket_path key here is ignored).
# rchd and the rch hook share config.toml [general] socket_path, or
# RCH_SOCKET_PATH. Default: $XDG_RUNTIME_DIR/rch.sock, else ~/.cache/rch/rch.sock

# Health check interval in seconds
health_check_interval_secs = 30

# Worker timeout before marking as unreachable (seconds)
worker_timeout_secs = 10

# Enable SSH connection pooling
connection_pooling = true

# Base log level: trace, debug, info, warn, error, off
# (RCH_LOG_LEVEL, rchd --verbose and RUST_LOG override it)
log_level = "info"
EOF
        success "Created $daemon_config"
    else
        info "Daemon config already exists: $daemon_config"
    fi

    if [[ ! -f "$workers_config" ]]; then
        info "Generating example workers configuration..."
        cat > "$workers_config" << 'EOF'
# RCH Workers Configuration
# Define your remote compilation workers here.
# Uncomment and modify the examples below.

# Example worker definition:
# [[workers]]
# id = "server1"
# host = "192.168.1.100"
# user = "ubuntu"
# identity_file = "~/.ssh/id_rsa"
# total_slots = 16
# priority = 100
# tags = ["rust", "fast"]
# enabled = true

# [[workers]]
# id = "server2"
# host = "192.168.1.101"
# user = "ubuntu"
# identity_file = "~/.ssh/id_rsa"
# total_slots = 8
# priority = 80
# tags = ["rust"]
# enabled = true
EOF
        success "Created $workers_config"
        warn "Edit $workers_config to add your workers"
    else
        info "Workers config already exists: $workers_config"
    fi
}

# ============================================================================
# Claude Code Hook Integration
# ============================================================================

get_claude_code_settings_path() {
    local paths=(
        "$HOME/.claude/settings.json"
        "$HOME/.config/claude/settings.json"
        "$HOME/Library/Application Support/Claude/settings.json"
    )

    for path in "${paths[@]}"; do
        if [[ -f "$path" ]]; then
            echo "$path"
            return 0
        fi
    done

    echo "$HOME/.claude/settings.json"
}

configure_claude_hook() {
    if [[ -n "${RCH_NO_HOOK:-}" ]]; then
        info "Skipping Claude Code hook setup (RCH_NO_HOOK set)"
        return
    fi

    info "Configuring Claude Code hook..."

    local settings_path
    settings_path=$(get_claude_code_settings_path)
    local settings_dir
    settings_dir=$(dirname "$settings_path")

    mkdir -p "$settings_dir"

    local hook_path="$INSTALL_DIR/$HOOK_BIN"
    if [[ -x "$INSTALL_DIR/$HOOK_FRONTEND_BIN" ]]; then
        hook_path="$INSTALL_DIR/$HOOK_FRONTEND_BIN"
        # The native merger shares this settings-path selection and understands
        # both entry points, quoting, and other tools' hook settings.
        "$INSTALL_DIR/$HOOK_BIN" --json --no-self-healing hook install || return 1
        success "Claude Code hook configured at $settings_path"
        return 0
    fi

    if command_exists jq; then
        configure_hook_with_jq "$settings_path" "$hook_path"
    else
        configure_hook_manual "$settings_path" "$hook_path"
    fi
}

configure_hook_with_jq() {
    local settings_path="$1"
    local hook_path="$2"

    local hook_config
    hook_config=$(cat << EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "$hook_path"
          }
        ]
      }
    ]
  }
}
EOF
)

    if [[ -f "$settings_path" ]]; then
        local existing
        existing=$(cat "$settings_path")

        # Validate existing JSON; if empty or invalid, treat as new file
        if [[ -z "$existing" ]] || ! echo "$existing" | jq -e '.' &>/dev/null; then
            warn "Existing settings file is empty or invalid, creating fresh config"
            echo "$hook_config" | jq '.' > "$settings_path"
            success "Claude Code hook configured at $settings_path"
            return
        fi

        if echo "$existing" | jq -e '.hooks.PreToolUse' &>/dev/null; then
            # Check if rch hook already exists (look for rch in any command field)
            if echo "$existing" | jq -e '.hooks.PreToolUse[] | select(.hooks[]? | .command? | contains("rch"))' &>/dev/null; then
                info "RCH hook already configured"
                return
            fi

            local new_hook='{"matcher": "Bash", "hooks": [{"type": "command", "command": "'"$hook_path"'"}]}'
            echo "$existing" | jq ".hooks.PreToolUse += [$new_hook]" > "$settings_path"
        else
            # Use * for deep merge to preserve other hooks (e.g., PostToolUse)
            echo "$existing" | jq ". * $hook_config" > "$settings_path"
        fi
    else
        echo "$hook_config" | jq '.' > "$settings_path"
    fi

    success "Claude Code hook configured at $settings_path"
}

configure_hook_manual() {
    local settings_path="$1"
    local hook_path="$2"

    warn "jq not found - manual hook configuration required"

    echo ""
    echo -e "${BOLD}Add this to your Claude Code settings ($settings_path):${NC}"
    echo ""
    echo '{'
    echo '  "hooks": {'
    echo '    "PreToolUse": ['
    echo '      {'
    echo '        "matcher": "Bash",'
    echo '        "hooks": ['
    echo '          {'
    echo '            "type": "command",'
    echo "            \"command\": \"$hook_path\""
    echo '          }'
    echo '        ]'
    echo '      }'
    echo '    ]'
    echo '  }'
    echo '}'
    echo ""
}

# ============================================================================
# Service Opt-In Prompt
# ============================================================================

maybe_prompt_service() {
    if [[ "$MODE" == "worker" ]]; then
        ENABLE_SERVICE="false"
        return
    fi

    if [[ "${NO_SERVICE:-}" == "true" ]]; then
        ENABLE_SERVICE="false"
        return
    fi

    if system_rchd_service_active; then
        ENABLE_SERVICE="false"
        info "System-level rchd.service is active; skipping duplicate user daemon setup."
        return
    fi

    local service_manager=""
    service_manager="$(detect_service_manager 2>/dev/null || true)"
    if [[ -z "$service_manager" ]]; then
        ENABLE_SERVICE="false"
        if [[ "${EASY_MODE:-}" == "true" ]] || [[ "${YES:-}" == "true" ]] || [[ "${INSTALL_SERVICE:-}" == "true" ]]; then
            warn "Background service requested but no supported service manager detected; continuing without service."
        else
            info "No supported service manager detected - skipping background service setup"
        fi
        return
    fi

    if [[ "${INSTALL_SERVICE:-}" == "true" ]]; then
        ENABLE_SERVICE="true"
        return
    fi

    if [[ "${EASY_MODE:-}" == "true" ]] || [[ "${YES:-}" == "true" ]]; then
        ENABLE_SERVICE="true"
        return
    fi

    if ! is_interactive; then
        ENABLE_SERVICE="false"
        info "Non-interactive install without opt-in; skipping background daemon setup (use --install-service or --easy-mode)."
        return
    fi

    if confirm "Run rchd automatically in the background? (falls back to local if unavailable)"; then
        ENABLE_SERVICE="true"
    else
        ENABLE_SERVICE="false"
        info "Skipping background daemon setup (you can run 'rch daemon start' later)."
    fi
}

# ============================================================================
# Systemd/Launchd Service
# ============================================================================

setup_systemd_service() {
    if [[ "$MODE" == "worker" ]]; then
        return
    fi

    if ! systemd_user_available; then
        info "systemd user service unavailable - skipping service setup"
        return
    fi

    # Skip only if explicitly disabled
    if [[ "${NO_SERVICE:-}" == "true" ]]; then
        info "Skipping systemd service setup (--no-service)"
        return
    fi

    if [[ "${ENABLE_SERVICE:-true}" != "true" ]]; then
        info "Skipping systemd service setup (background daemon disabled)"
        return
    fi

    info "Setting up systemd service..."

    local service_file="$HOME/.config/systemd/user/rchd.service"
    mkdir -p "$(dirname "$service_file")"

    cat > "$service_file" << EOF
[Unit]
Description=RCH Remote Compilation Helper Daemon
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$INSTALL_DIR/$DAEMON_BIN --foreground --workers-config $CONFIG_DIR/workers.toml
Restart=always
RestartSec=5
Environment=RUST_LOG=info

[Install]
WantedBy=default.target
EOF

    systemctl --user daemon-reload
    systemctl --user enable --now rchd.service || systemctl --user enable rchd.service

    success "Systemd service installed: rchd.service"

    # Enable lingering for reboot persistence (requires sudo)
    local current_user
    current_user=$(whoami)
    if command_exists loginctl; then
        if loginctl show-user "$current_user" 2>/dev/null | grep -q "Linger=yes"; then
            info "Lingering already enabled for $current_user"
        else
            info "Enabling lingering for $current_user (for reboot persistence)..."
            if sudo -n loginctl enable-linger "$current_user" 2>/dev/null; then
                success "Lingering enabled - service will start on boot"
            else
                warn "Could not enable lingering automatically"
                warn "Run: sudo loginctl enable-linger $current_user"
            fi
        fi
    fi

    # Start or restart the service if it is not already running
    if ! systemctl --user is-active rchd.service &>/dev/null; then
        info "Starting rchd service..."
        if systemctl --user start rchd.service; then
            success "rchd service started"
        else
            warn "Could not start rchd service automatically"
            info "Start manually with: systemctl --user start rchd"
        fi
    fi

    info "Check status: systemctl --user status rchd"
    info "Follow logs:  journalctl --user -u rchd -f"
}

setup_launchd_service() {
    if [[ "$MODE" == "worker" ]]; then
        return
    fi

    if [[ "$(uname -s)" != "Darwin" ]]; then
        return
    fi

    if ! command_exists launchctl; then
        info "launchctl not found - skipping service setup"
        return
    fi

    # Skip only if explicitly disabled
    if [[ "${NO_SERVICE:-}" == "true" ]]; then
        info "Skipping launchd service setup (--no-service)"
        return
    fi

    if [[ "${ENABLE_SERVICE:-true}" != "true" ]]; then
        info "Skipping launchd service setup (background daemon disabled)"
        return
    fi

    info "Setting up launchd service..."

    # An already loaded job owns a running (or restarting) daemon. Unloading
    # it here bypasses the client's admission barrier, including on installs
    # that never reach the easy-mode restart below. Leave that job and its
    # definition alone; only the peer-verified CLI maintenance path may stop it.
    local jobs
    if ! jobs="$(launchctl list 2>&1)"; then
        warn "Cannot inspect launchd jobs; daemon service setup is unconfirmed: $jobs"
        return 1
    fi
    if ! printf '%s\n' "$jobs" | awk '
        NR == 1 { if ($1 != "PID" || $2 != "Status" || $3 != "Label" || NF != 3) exit 1; next }
        NF != 3 || ($1 != "-" && $1 !~ /^[0-9]+$/) || $2 !~ /^-?[0-9]+$/ { exit 1 }
        END { if (NR == 0) exit 1 }
    '; then
        warn "Cannot interpret launchd job ownership; leaving the daemon unchanged"
        return 1
    fi
    if printf '%s\n' "$jobs" | awk '$3 == "com.rch.daemon" { found = 1 } END { exit !found }'; then
        info "Existing launchd daemon retained; apply updates with 'rch daemon restart --drain'"
        return 0
    fi

    local plist_file="$HOME/Library/LaunchAgents/com.rch.daemon.plist"
    mkdir -p "$(dirname "$plist_file")"
    mkdir -p "$CONFIG_DIR/logs"

    # Without ProcessType, launchd holds the job at priority 20. On a Mac busy
    # with builds that measured about 1% of one core, so rchd misses its own
    # probe deadlines and drops every worker.
    cat > "$plist_file" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.rch.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>$INSTALL_DIR/$DAEMON_BIN</string>
        <string>--foreground</string>
        <string>--workers-config</string>
        <string>$CONFIG_DIR/workers.toml</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUST_LOG</key>
        <string>info</string>
    </dict>
    <key>StandardOutPath</key>
    <string>$CONFIG_DIR/logs/daemon.log</string>
    <key>StandardErrorPath</key>
    <string>$CONFIG_DIR/logs/daemon.err</string>
</dict>
</plist>
EOF

    success "Launchd service installed: $plist_file"

    # Load and start the service
    info "Loading launchd service..."
    if launchctl load "$plist_file" 2>/dev/null; then
        success "rchd service loaded and started"
        info "Service will start automatically on login"
    else
        warn "Could not load launchd service automatically"
        info "Load manually with: launchctl load $plist_file"
    fi

    info "Check status: launchctl list | grep rch"
}

# ============================================================================
# PATH Setup
# ============================================================================

configure_dispatcher_shim() {
    DISPATCHER_SHIM_CONFIGURED=false
    [[ "$MODE" == "local" ]] || return 0
    local rch_bin config_dir role
    rch_bin=$(cd "$INSTALL_DIR" && pwd) || return 1
    rch_bin="$rch_bin/$HOOK_BIN"
    config_dir=$(cd "$CONFIG_DIR" && pwd) || return 1
    # Resolve the machine configuration with RCH's TOML parser, outside the
    # checkout that happened to invoke this installer. Never infer a role from
    # grep matches in comments or a project's override.
    if ! role=$(cd "$HOME" && env -u RCH_OUTPUT_FORMAT -u TOON_DEFAULT_FORMAT \
        RCH_CONFIG_DIR="$config_dir" RCH_JSON=0 \
        "$rch_bin" --color never config get general.role); then
        warn "Cannot determine machine role; dispatcher shim setup was not completed"
        warn "This installer requires a CLI with 'config get general.role' (the initial v2.0.0 release lacks it). Upgrade installer and binaries together, or fix the configuration error above."
        return 1
    fi
    [[ "$role" == "dispatcher" ]] || return 0
    info "Restoring dispatcher Cargo interception..."
    # A service manager does not inherit shell rc PATH. Establish the repair
    # process's own lookup before status; repair future shells separately below.
    export PATH="$HOME/.rch/shims:${rch_bin%/*}:$PATH"
    local shim_current=false
    if [[ "${RCH_SHIM_WATCHDOG:-}" == "1" ]]; then
        # Status is retained in the journal. Without jq we conservatively
        # reassert, rather than treating an unparsed response as healthy.
        local shim_status
        shim_status=$(cd "$HOME" && RCH_CONFIG_DIR="$config_dir" \
            "$rch_bin" --json shim status) || return 1
        printf '%s\n' "$shim_status"
        if command -v jq >/dev/null 2>&1 &&
            jq -e '(.data // .) | .installed and .up_to_date and
                .clippy_shim_installed and .on_path_ahead_of_cargo and
                (.toolchains_wrapped == .toolchains_total)' <<< "$shim_status" >/dev/null; then
            shim_current=true
        fi
    fi
    if [[ "$shim_current" != "true" ]]; then
        (cd "$HOME" && RCH_CONFIG_DIR="$config_dir" "$rch_bin" shim install) || return 1
    fi
    DISPATCHER_SHIM_CONFIGURED=true

    # The installer's environment cannot repair its parent's PATH. Persist the
    # prepend for new shells.
    if [[ "${RCH_NO_RC:-}" == "1" ]]; then
        info "RCH_NO_RC=1 set; skipping dispatcher shell rc modification"
        return 0
    fi
    local shell_rc path_line quoted_install
    local shell_files=()
    case "${SHELL:-/bin/bash}" in
        */zsh)
            shell_files=("${ZDOTDIR:-$HOME}/.zshenv" "${ZDOTDIR:-$HOME}/.zprofile" "${ZDOTDIR:-$HOME}/.zshrc")
            ;;
        */fish) shell_files=("${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish") ;;
        */bash)
            shell_files=("$HOME/.bashrc")
            # Bash reads only the first existing login file in this order.
            # Do not create .bash_profile and thereby shadow an existing .profile.
            if [[ -f "$HOME/.bash_profile" ]]; then
                shell_files+=("$HOME/.bash_profile")
            elif [[ -f "$HOME/.bash_login" ]]; then
                shell_files+=("$HOME/.bash_login")
            else
                shell_files+=("$HOME/.profile")
            fi
            ;;
        *) shell_files=("$HOME/.profile") ;;
    esac
    quoted_install="${rch_bin%/*}"
    quoted_install="${quoted_install//\'/\'\\\'\'}"
    if [[ "${SHELL:-/bin/bash}" == */fish ]]; then
        path_line="set -gx PATH \"\$HOME/.rch/shims\" '$quoted_install' \$PATH"
    else
        path_line="export PATH=\"\$HOME/.rch/shims\":'$quoted_install':\"\$PATH\""
    fi
    # Reassert at the end: an updater may have appended its own PATH prepend
    # after an older RCH line. Consecutive installs remain idempotent.
    for shell_rc in ${shell_files[@]+"${shell_files[@]}"}; do
        mkdir -p "$(dirname "$shell_rc")"
        if [[ ! -f "$shell_rc" ]] || [[ "$(tail -n 1 "$shell_rc")" != "$path_line" ]]; then
            printf '\n# RCH dispatcher: keep Cargo offload ahead of toolchain binaries\n%s\n' "$path_line" >> "$shell_rc"
        fi
    done
    success "Dispatcher shim restored; shell startup files: ${shell_files[*]}"
    warn "Existing shells must refresh PATH or restart; this installer cannot change their environment"
}

install_dispatcher_shim_watchdog() {
    [[ "${DISPATCHER_SHIM_CONFIGURED:-false}" == "true" ]] || return 0
    local watchdog="$HOME/.rch/shim-watchdog" watchdog_tmp
    mkdir -p "$HOME/.rch"
    watchdog_tmp=$(mktemp "$HOME/.rch/shim-watchdog.XXXXXXXX") || return 1
    # Persist only this self-contained repair function, not the downloader or
    # installer entry point. %q preserves spaces and shell metacharacters.
    {
        printf '#!/usr/bin/env bash\nset -euo pipefail\n'
        printf 'MODE=local\nHOOK_BIN=rch\nRCH_SHIM_WATCHDOG=1\n'
        printf 'INSTALL_DIR=%q\nCONFIG_DIR=%q\n' "$(cd "$INSTALL_DIR" && pwd)" "$(cd "$CONFIG_DIR" && pwd)"
        printf 'SHELL=%q\n' "${SHELL:-/bin/bash}"
        printf 'ZDOTDIR=%q\n' "${ZDOTDIR:-$HOME}"
        printf 'RCH_NO_RC=%q\n' "${RCH_NO_RC:-0}"
        if [[ -n "${RUSTUP_HOME:-}" ]]; then
            printf 'export RUSTUP_HOME=%q\n' "$RUSTUP_HOME"
        fi
        if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
            printf 'export XDG_CONFIG_HOME=%q\n' "$XDG_CONFIG_HOME"
        fi
        printf 'info() { printf "%%s\\n" "$*"; }\n'
        printf 'warn() { printf "%%s\\n" "$*" >&2; }\n'
        printf 'success() { printf "%%s\\n" "$*"; }\n'
        declare -f configure_dispatcher_shim
        printf '\nconfigure_dispatcher_shim\n'
    } > "$watchdog_tmp"
    chmod 755 "$watchdog_tmp"
    mv -f "$watchdog_tmp" "$watchdog"
    if [[ "${NO_SERVICE:-false}" == "true" || "${ENABLE_SERVICE:-true}" != "true" ]]; then
        info "Dispatcher repair installed at $watchdog; timer disabled by service preference"
        return 0
    fi
    if ! systemd_user_available; then
        warn "No user systemd; schedule $watchdog to repair dispatcher drift periodically"
        return 0
    fi
    local unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    mkdir -p "$unit_dir"
    if systemctl --user cat rch-fleet-watchdog.service >/dev/null 2>&1; then
        mkdir -p "$unit_dir/rch-fleet-watchdog.service.d"
        cat > "$unit_dir/rch-fleet-watchdog.service.d/50-rch-shim.conf" << 'EOF'
[Service]
ExecStartPost="%h/.rch/shim-watchdog"
EOF
        systemctl --user daemon-reload
        success "Dispatcher repair attached to each fleet-watchdog cycle"
        return 0
    fi
    cat > "$unit_dir/rch-shim-watchdog.service" << 'EOF'
[Unit]
Description=Restore dispatcher Cargo interception
[Service]
Type=oneshot
ExecStart="%h/.rch/shim-watchdog"
EOF
    cat > "$unit_dir/rch-shim-watchdog.timer" << 'EOF'
[Unit]
Description=Periodically restore dispatcher Cargo interception
[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
[Install]
WantedBy=timers.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now rch-shim-watchdog.timer
    success "Dispatcher repair timer enabled (two-minute interval)"
}

setup_path() {
    # Test harnesses and automation MUST set RCH_NO_RC=1: modifying the
    # user's real shell rc from a non-interactive/CI context is how a test
    # fixture's stub `rch` ended up shadowing the real binary on PATH for
    # five days (2026-07-11..16 incident). Never remove this guard.
    if [[ "${RCH_NO_RC:-}" == "1" ]]; then
        info "RCH_NO_RC=1 set; skipping shell rc PATH modification"
        return 0
    fi
    if [[ ":$PATH:" == *":$INSTALL_DIR:"* ]]; then
        info "$INSTALL_DIR already in PATH"
        return 0
    fi

    warn "$INSTALL_DIR is not in PATH"

    local shell_rc=""
    case "${SHELL:-/bin/bash}" in
        */bash) shell_rc="$HOME/.bashrc" ;;
        */zsh)  shell_rc="$HOME/.zshrc" ;;
        */fish) shell_rc="$HOME/.config/fish/config.fish" ;;
        *)      shell_rc="$HOME/.profile" ;;
    esac

    local path_line="export PATH=\"$INSTALL_DIR:\$PATH\""

    if [[ -f "$shell_rc" ]] && grep -qF "$INSTALL_DIR" "$shell_rc"; then
        info "PATH already configured in $shell_rc"
        return 0
    fi

    if [[ "${EASY_MODE:-}" == "true" ]] || confirm "Add $INSTALL_DIR to PATH in $shell_rc?"; then
        {
            echo ""
            echo "# RCH - Remote Compilation Helper"
            echo "$path_line"
        } >> "$shell_rc"
        success "PATH configured in $shell_rc"
        warn "Run 'source $shell_rc' or restart your shell"
    fi
}

# ============================================================================
# Shell Completions
# ============================================================================

setup_shell_completions() {
    if [[ "$MODE" == "worker" ]]; then
        return
    fi

    info "Setting up shell completions..."

    local rch_bin="$INSTALL_DIR/$HOOK_BIN"
    if [[ ! -x "$rch_bin" ]]; then
        warn "RCH binary not found, skipping completion setup"
        return
    fi

    local current_shell
    current_shell=$(basename "${SHELL:-}")

    case "$current_shell" in
        bash)
            if "$rch_bin" completions install bash 2>/dev/null; then
                success "Installed bash completions"
            else
                warn "Could not install bash completions"
            fi
            ;;
        zsh)
            if "$rch_bin" completions install zsh 2>/dev/null; then
                success "Installed zsh completions"
            else
                warn "Could not install zsh completions"
            fi
            ;;
        fish)
            if "$rch_bin" completions install fish 2>/dev/null; then
                success "Installed fish completions"
            else
                warn "Could not install fish completions"
            fi
            ;;
        *)
            info "Unknown shell ($current_shell), skipping completion setup"
            info "Run 'rch completions install bash' for Bash, or replace bash with zsh or fish"
            ;;
    esac
}

# ============================================================================
# Post-Install Doctor Check
# ============================================================================

run_doctor() {
    if [[ "${RCH_SKIP_DOCTOR:-}" == "1" ]]; then
        info "Skipping doctor check (RCH_SKIP_DOCTOR=1)"
        return 0
    fi

    if [[ "$MODE" == "worker" ]]; then
        return 0
    fi

    info "Running post-install diagnostics..."

    local rch_bin="$INSTALL_DIR/$HOOK_BIN"
    if [[ -x "$rch_bin" ]]; then
        if "$rch_bin" doctor 2>&1; then
            success "Doctor check passed"
        else
            warn "Doctor check reported issues (this may be expected on fresh install)"
        fi
    else
        warn "Cannot run doctor: rch binary not found"
    fi
}

# ============================================================================
# Post-Install Worker Harmonization
# ============================================================================

restart_daemon_if_needed() {
    if [[ "${RCH_SKIP_DAEMON_RESTART:-}" == "1" ]]; then
        info "Skipping daemon restart (RCH_SKIP_DAEMON_RESTART=1)"
        return 0
    fi

    if [[ "$MODE" == "worker" ]]; then
        return 0
    fi

    if system_rchd_service_active; then
        info "System-level rchd.service is active; skipping user-daemon restart."
        return 0
    fi

    local rch_bin="$INSTALL_DIR/$HOOK_BIN"
    if [[ ! -x "$rch_bin" ]]; then
        warn "Cannot confirm daemon upgrade: rch binary not found at $rch_bin"
        return 1
    fi

    info "Draining rchd before applying updates (up to 300 seconds)..."
    if "$rch_bin" daemon restart --drain --drain-timeout 300 2>&1; then
        success "rchd restarted"
        return 0
    fi

    # A timeout, old protocol, lost connection or ownership refusal is not
    # evidence of an idle daemon. In particular, do not replace this failure
    # with systemctl restart or launchctl unload/load: both can kill builds.
    warn "Daemon upgrade is unconfirmed; no service-manager restart was attempted"
    warn "Binaries may already be installed. Resolve the client diagnostic, then retry: $rch_bin daemon restart --drain --drain-timeout 300"
    return 1
}

harmonize_workers() {
    if [[ "${RCH_SKIP_FLEET_SYNC:-}" == "1" ]]; then
        info "Skipping worker fleet sync (RCH_SKIP_FLEET_SYNC=1)"
        return 0
    fi

    if [[ "$MODE" == "worker" ]]; then
        return 0
    fi

    local rch_bin="$INSTALL_DIR/$HOOK_BIN"
    if [[ ! -x "$rch_bin" ]]; then
        warn "Cannot sync workers: rch binary not found"
        return 1
    fi

    local workers_config="$CONFIG_DIR/workers.toml"
    if [[ ! -f "$workers_config" ]]; then
        info "No workers config found; skipping fleet sync"
        return 0
    fi

    local header_status=0
    grep -Eq '^[[:space:]]*\[\[[[:space:]]*workers[[:space:]]*\]\]' "$workers_config" || header_status=$?
    if [[ "$header_status" -eq 1 ]]; then
        warn "No workers defined in $workers_config; skipping fleet sync"
        return 0
    elif [[ "$header_status" -ne 0 ]]; then
        warn "Cannot read workers from $workers_config"
        return 1
    fi

    local deployed=false
    info "Upgrading worker fleet (rch-wkr)..."
    if "$rch_bin" fleet deploy --yes --verify 2>&1; then
        deployed=true
        success "Worker fleet deployed"
    else
        warn "Fleet deploy failed (workers may be offline or misconfigured)"
    fi

    info "Verifying worker fleet..."
    if "$rch_bin" fleet verify 2>&1; then
        if [[ "$deployed" != true ]]; then
            warn "Existing workers passed verification but deployment failed"
            return 1
        fi
        success "Worker fleet verified"
        return 0
    fi

    warn "Fleet verification failed. Probing connectivity for diagnostics."
    if "$rch_bin" workers probe --all 2>&1; then
        success "Worker probe passed"
    else
        warn "Worker probe reported issues"
    fi
    return 1
}

# ============================================================================
# Easy Mode: Agent Detection
# ============================================================================

detect_agents() {
    info "Detecting AI coding agents..."

    local errexit_enabled=false
    case "$-" in
        *e*) errexit_enabled=true; set +e ;;
    esac
    restore_errexit() {
        if $errexit_enabled; then
            set -e
        fi
    }

    local rch_bin="$INSTALL_DIR/$HOOK_BIN"
    if [[ -x "$rch_bin" ]]; then
        local detect_output=""
        if detect_output=$("$rch_bin" agents list 2>&1); then
            [[ -n "$detect_output" ]] && echo "$detect_output"
            restore_errexit
            return 0
        fi

        if echo "$detect_output" | grep -qi "unrecognized subcommand"; then
            warn "Built-in agent detection unavailable; using heuristics"
        else
            warn "Agent detection failed; using heuristics"
            [[ -n "$detect_output" ]] && echo "$detect_output"
        fi
    fi

    # Manual detection
    local agents_found=0

    if command_exists claude; then
        success "Claude Code: detected"
        agents_found=$((agents_found + 1))
    fi

    if [[ -d "$HOME/.cursor" ]] || command_exists cursor; then
        success "Cursor: detected"
        agents_found=$((agents_found + 1))
    fi

    if command_exists codex; then
        success "Codex CLI: detected"
        agents_found=$((agents_found + 1))
    fi

    if [[ $agents_found -eq 0 ]]; then
        warn "No AI coding agents detected"
    fi

    restore_errexit
    return 0
}

# ============================================================================
# Uninstall
# ============================================================================

uninstall() {
    info "Uninstalling RCH..."

    # Stop daemon if running via systemd
    if command_exists systemctl; then
        systemctl --user stop rchd.service 2>/dev/null || true
        systemctl --user disable rchd.service 2>/dev/null || true
        rm -f "$HOME/.config/systemd/user/rchd.service"
        systemctl --user daemon-reload 2>/dev/null || true
    fi

    # Stop launchd service on macOS
    if [[ "$(uname -s)" == "Darwin" ]]; then
        local plist_file="$HOME/Library/LaunchAgents/com.rch.daemon.plist"
        if [[ -f "$plist_file" ]]; then
            launchctl unload "$plist_file" 2>/dev/null || true
            rm -f "$plist_file"
        fi
    fi

    # Remove binaries
    rm -f "$INSTALL_DIR/$HOOK_BIN"
    rm -f "$INSTALL_DIR/$HOOK_FRONTEND_BIN"
    rm -f "$INSTALL_DIR/$DAEMON_BIN"
    rm -f "$INSTALL_DIR/$WORKER_BIN"

    # Remove daemon sockets (XDG_RUNTIME_DIR, XDG_CACHE_HOME/~/.cache, Darwin cache, and legacy /tmp/rch.sock)
    local sock_path
    while IFS= read -r sock_path; do
        [[ -n "$sock_path" ]] || continue
        rm -f "$sock_path"
    done < <(resolve_uninstall_socket_paths)

    success "Binaries removed"

    echo ""
    echo -e "${YELLOW}Config files preserved at: $CONFIG_DIR${NC}"
    echo "To remove config: rm -rf $CONFIG_DIR"
    echo ""
    echo "To remove Claude Code hook, edit your settings and remove the RCH hook entry."
}

# ============================================================================
# Verification
# ============================================================================

verify_installation() {
    info "Verifying installation..."

    local binaries=("$INSTALL_DIR/$WORKER_BIN")
    if [[ "$MODE" != "worker" ]]; then
        binaries=("$INSTALL_DIR/$HOOK_BIN" "$INSTALL_DIR/$DAEMON_BIN")
        if [[ -e "$INSTALL_DIR/$HOOK_FRONTEND_BIN" || -L "$INSTALL_DIR/$HOOK_FRONTEND_BIN" ]]; then
            binaries+=("$INSTALL_DIR/$HOOK_FRONTEND_BIN")
        fi
        if [[ "${RCH_SKIP_FLEET_SYNC:-}" == "1" ]]; then
            # A local-only archive may leave a previous worker in place.
            if [[ -e "$INSTALL_DIR/$WORKER_BIN" || -L "$INSTALL_DIR/$WORKER_BIN" ]]; then
                verify_binary_versions "" "$INSTALL_DIR/$WORKER_BIN" || die "Installation verification failed"
            else
                warn "$WORKER_BIN: not installed (fleet sync disabled)"
            fi
        else
            binaries+=("$INSTALL_DIR/$WORKER_BIN")
        fi
        [[ -f "$CONFIG_DIR/daemon.toml" ]] || die "Daemon config not found"
    fi
    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        binaries+=("${RCH_RABS_INSTALL_DIR:-$INSTALL_DIR}/rabs-install")
    fi
    verify_binary_versions "" "${binaries[@]}" || die "Installation verification failed"

    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        if ! check_rabs_launchers "" --installed "${RCH_RABS_INSTALL_DIR:-$INSTALL_DIR}"; then
            die "Installed RABS toolset failed launch checks"
        fi
        success "RABS toolset launch checks passed"
    fi

    success "Installation verified"
}

# ============================================================================
# Summary
# ============================================================================

print_summary() {
    echo ""
    if $USE_GUM; then
        gum style \
            --border double \
            --border-foreground 82 \
            --padding "1 3" \
            --align center \
            "✅ Installation Complete!"
    else
        draw_box "1;32" \
            "Installation Complete!" \
            "" \
            "RCH is ready to use"
    fi
    echo ""

    # Installation details
    if $USE_COLOR; then
        echo -e "${BOLD}Installation Details:${NC}"
    else
        echo "Installation Details:"
    fi
    echo ""
    echo "  📁 Binaries:    $INSTALL_DIR"
    echo "  ⚙️  Config:      $CONFIG_DIR"
    echo ""

    if [[ "${WITH_RABS:-false}" == "true" ]]; then
        echo "  RABS tools: ${RCH_RABS_INSTALL_DIR:-$INSTALL_DIR}"
        echo "  Opt in to a build with 'cargo rabs build'; see 'cargo rabs --help'."
        echo "  RABS services and Cargo configuration were not changed."
        if [[ "${RCH_RABS_INSTALL_DIR:-$INSTALL_DIR}" != "$INSTALL_DIR" ]]; then
            printf "  Add the RABS tools to PATH: export PATH=%q:\$PATH\n" "$RCH_RABS_INSTALL_DIR"
        fi
        echo ""
    fi

    if [[ "$MODE" == "worker" ]]; then
        echo "  🔧 Worker binary: $INSTALL_DIR/$WORKER_BIN"
    else
        echo "  📦 Installed:"
        echo "      • rch      (hook CLI)"
        if [[ -x "$INSTALL_DIR/$HOOK_FRONTEND_BIN" ]]; then
            echo "      • rch-hook (hook frontend)"
        fi
        echo "      • rchd     (daemon)"
        if [[ -x "$INSTALL_DIR/$WORKER_BIN" ]]; then
            echo "      • rch-wkr  (worker)"
        fi
        echo ""

        if [[ "${ENABLE_SERVICE:-true}" == "true" ]] && [[ "${NO_SERVICE:-}" != "true" ]]; then
            if systemd_user_available; then
                # Check if daemon is actually running
                local daemon_status="unknown"
                if systemctl --user is-active rchd.service &>/dev/null; then
                    daemon_status="running"
                else
                    daemon_status="stopped"
                fi

                if [[ "$daemon_status" == "running" ]]; then
                    echo "  🔄 Service: rchd.service (systemd) - ✅ RUNNING"
                else
                    echo "  🔄 Service: rchd.service (systemd) - ⚠️ NOT RUNNING"
                fi
                echo ""
                if $USE_COLOR; then
                    echo -e "  ${DIM}Commands:${NC}"
                    echo -e "    ${CYAN}systemctl --user status rchd${NC}     # Check status"
                    echo -e "    ${CYAN}journalctl --user -u rchd -f${NC}     # Follow logs"
                    echo -e "    ${CYAN}systemctl --user restart rchd${NC}    # Restart"
                    echo -e "    ${CYAN}systemctl --user stop rchd${NC}       # Stop daemon"
                else
                    echo "  Commands:"
                    echo "    systemctl --user status rchd     # Check status"
                    echo "    journalctl --user -u rchd -f     # Follow logs"
                    echo "    systemctl --user restart rchd    # Restart"
                    echo "    systemctl --user stop rchd       # Stop daemon"
                fi
            elif [[ "$(uname -s)" == "Darwin" ]] && command_exists launchctl; then
                # Check if daemon is running on macOS
                local daemon_status="unknown"
                if launchctl list 2>/dev/null | grep -q "com.rch.daemon"; then
                    daemon_status="running"
                else
                    daemon_status="stopped"
                fi

                if [[ "$daemon_status" == "running" ]]; then
                    echo "  🔄 Service: com.rch.daemon (launchd) - ✅ RUNNING"
                else
                    echo "  🔄 Service: com.rch.daemon (launchd) - ⚠️ NOT RUNNING"
                fi
                echo ""
                if $USE_COLOR; then
                    echo -e "  ${DIM}Commands:${NC}"
                    echo -e "    ${CYAN}launchctl list | grep rch${NC}        # Check status"
                    echo -e "    ${CYAN}tail -f $CONFIG_DIR/logs/daemon.log${NC}"
                    echo -e "    ${CYAN}launchctl unload ~/Library/LaunchAgents/com.rch.daemon.plist${NC}  # Stop"
                else
                    echo "  Commands:"
                    echo "    launchctl list | grep rch        # Check status"
                    echo "    tail -f $CONFIG_DIR/logs/daemon.log"
                    echo "    launchctl unload ~/Library/LaunchAgents/com.rch.daemon.plist  # Stop"
                fi
            fi
            echo ""
        else
            echo "  🔄 Service: disabled"
            echo "     Run 'rch daemon start' when ready"
            echo ""
        fi

        # Next steps box
        if $USE_GUM; then
            gum style \
                --border rounded \
                --border-foreground 208 \
                --padding "0 2" \
                "Next Steps:" \
                "" \
                "1. Edit workers:   vim $CONFIG_DIR/workers.toml" \
                "2. Run diagnostics: rch doctor" \
                "3. Test workers:    rch workers probe --all"
        else
            draw_box "1;33" \
                "Next Steps:" \
                "" \
                "1. Edit workers:    vim $CONFIG_DIR/workers.toml" \
                "2. Run diagnostics: rch doctor" \
                "3. Test workers:    rch workers probe --all"
        fi
    fi
    echo ""

    # Supported commands section
    if [[ "$MODE" != "worker" ]]; then
        if $USE_COLOR; then
            echo -e "${BOLD}Supported Commands (auto-offloaded):${NC}"
        else
            echo "Supported Commands (auto-offloaded):"
        fi
        echo ""
        echo "  🦀 Rust:    cargo build, cargo test, cargo check, rustc"
        echo "  🍞 Bun:     bun test, bun typecheck"
        echo "  🔨 C/C++:   gcc, g++, clang, make, cmake, ninja"
        echo ""
        if $USE_COLOR; then
            echo -e "${DIM}Commands like 'cargo fmt', 'cargo install', 'ls' run locally.${NC}"
        else
            echo "Commands like 'cargo fmt', 'cargo install', 'ls' run locally."
        fi
        echo ""

        # AI Agent skill info
        local has_claude_skill=false
        local has_codex_skill=false
        [[ -f "$HOME/.claude/skills/rch/SKILL.md" ]] && has_claude_skill=true
        [[ -f "$HOME/.codex/skills/rch/SKILL.md" ]] && has_codex_skill=true

        if $has_claude_skill || $has_codex_skill; then
            local skill_locations=""
            $has_claude_skill && skill_locations+="Claude Code (~/.claude/skills/rch/)"
            if $has_codex_skill; then
                [[ -n "$skill_locations" ]] && skill_locations+=", "
                skill_locations+="Codex CLI (~/.codex/skills/rch/)"
            fi

            if $USE_GUM; then
                gum style \
                    --border rounded \
                    --border-foreground 141 \
                    --padding "0 2" \
                    "🤖 AI Agent Integration" \
                    "" \
                    "Skills installed for: $skill_locations" \
                    "" \
                    "Your AI coding agents now have RCH expertise built-in." \
                    "Just describe your issue naturally—no commands needed:" \
                    "" \
                    "  \"rch doctor is failing\"" \
                    "  \"no workers available\"" \
                    "  \"how do I configure a new worker?\"" \
                    "" \
                    "The agent's skill auto-activates on RCH topics."
            else
                draw_box "1;36" \
                    "AI Agent Integration" \
                    "" \
                    "Skills installed for:" \
                    "  $skill_locations" \
                    "" \
                    "Your AI coding agents now have RCH expertise built-in." \
                    "Just describe your issue naturally—no commands needed:" \
                    "" \
                    "  \"rch doctor is failing\"" \
                    "  \"no workers available\"" \
                    "  \"how do I configure a new worker?\"" \
                    "" \
                    "The agent's skill auto-activates on RCH topics."
            fi
            echo ""
        fi

        # Critical reminder about restarting Claude Code session
        if $USE_GUM; then
            gum style \
                --border double \
                --border-foreground 196 \
                --padding "1 3" \
                --align center \
                "!! IMPORTANT: Restart Required !!" \
                "" \
                "You MUST start a NEW Claude Code session" \
                "for the RCH hook to be active." \
                "" \
                "Exit your current session and run 'claude' again."
        else
            echo ""
            draw_double_box "1;31" \
                "IMPORTANT: Restart Required" \
                "" \
                "You MUST start a NEW Claude Code session" \
                "for the RCH hook to be active." \
                "" \
                "Exit your current session and run 'claude' again."
        fi
        echo ""
    fi
}

# ============================================================================
# Help
# ============================================================================

usage() {
    cat << EOF
RCH Installer v$VERSION

Usage: $0 [OPTIONS]

Options:
  --local              Install hook and daemon (default)
  --worker             Install worker agent only
  --from-source        Build from source (requires Rust)
  --with-rabs          Also install complete opt-in RABS tools (Linux GNU only)
  --require-signature  Fail closed unless minisign verifies the pinned release key
  --offline <tarball>  Use local archives, skip downloads, fleet sync and doctor
  --easy-mode          Configure PATH + detect agents + run doctor
  --verify-only        Verify existing installation
  --install-service    Enable background service without prompting
  --no-service         Skip systemd/launchd service setup
  --skip-daemon        Stage a fresh install without service setup, daemon restart, fleet sync or doctor
  --skip-skill         Leave the Claude/Codex rch skill untouched (same as RCH_SKIP_SKILL=1)
  --uninstall          Remove RCH installation
  --no-gum             Disable Gum UI (use ANSI fallback)
  --yes                Skip confirmation prompts
  --help, -h           Show this help

Environment:
  RCH_INSTALL_DIR      Installation directory (default: ~/.local/bin)
  RCH_RABS_INSTALL_DIR Separate RABS bin directory (default: RCH_INSTALL_DIR)
  RCH_OFFLINE_RABS_TARBALL  Optional companion rabs-*.tar.gz for --offline --with-rabs
  RCH_REQUIRE_SIGNATURE     Set to true to require pinned minisign verification
  RCH_CONFIG_DIR       Config directory (default: ~/.config/rch)
  RCH_NO_HOOK          Skip Claude Code hook setup if set
  RCH_NO_COLOR         Disable colored output
  RCH_SKIP_DOCTOR      Skip post-install doctor check
  RCH_SKIP_DAEMON_RESTART  Skip rchd restart after install
  RCH_SKIP_FLEET_SYNC  Skip worker deploy/health checks after install
  RCH_SKIP_SKILL       Set to 1 to leave the Claude/Codex rch skill untouched
  HTTP_PROXY           HTTP proxy URL
  HTTPS_PROXY          HTTPS proxy URL
  NO_PROXY             Hosts to bypass proxy

Companion skill:
  The installer refreshes ~/.claude/skills/rch and ~/.codex/skills/rch. It skips
  both when jsm reports that it manages an installed rch skill, or when
  --skip-skill / RCH_SKIP_SKILL=1 is given. Skipping never affects binaries,
  the hook or the daemon.

Service Setup:
  On Linux:  systemd user service is offered during install (auto-accept in --easy-mode/--yes).
             Use --install-service to opt in without prompting.
             An active system-level rchd.service suppresses duplicate user-daemon setup/restart.
             Lingering is enabled for reboot persistence when possible (requires sudo).
  On macOS:  launchd service is offered during install (auto-accept in --easy-mode/--yes).
             Use --install-service to opt in without prompting.
             Service starts on login when enabled.

Examples:
  ./install.sh                         # Install locally (auto-detects source)
  ./install.sh --from-source           # Force build from source
  ./install.sh --with-rabs             # Install RCH and the complete RABS toolset
  ./install.sh --worker                # Install on a worker machine
  ./install.sh --easy-mode             # Full setup with PATH and detection
  ./install.sh --offline rch.tar.gz    # Install from local tarball
  ./install.sh --install-service       # Enable background service without prompt
  ./install.sh --no-service            # Install without system service
  ./install.sh --uninstall             # Remove installation

EOF
}

# ============================================================================
# Main
# ============================================================================

main() {
    # Parse arguments
    MODE="local"
    FROM_SOURCE="false"
    WITH_RABS="false"
    UNINSTALL="false"
    VERIFY_ONLY="false"
    EASY_MODE="false"
    NO_SERVICE="false"
    SKIP_DAEMON="false"
    INSTALL_SERVICE="false"
    ENABLE_SERVICE="true"
    YES="false"
    SKIP_SKILL="false"
    OFFLINE_TARBALL=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --local)
                MODE="local"
                shift
                ;;
            --worker|--worker-only)
                MODE="worker"
                shift
                ;;
            --from-source)
                FROM_SOURCE="true"
                shift
                ;;
            --with-rabs)
                WITH_RABS="true"
                shift
                ;;
            --require-signature)
                REQUIRE_SIGNATURE="true"
                shift
                ;;
            --offline)
                if [[ -n "${2:-}" ]]; then
                    OFFLINE_TARBALL="$2"
                    shift 2
                else
                    die "--offline requires a tarball path"
                fi
                ;;
            --easy-mode)
                EASY_MODE="true"
                shift
                ;;
            --verify-only)
                VERIFY_ONLY="true"
                shift
                ;;
            --install-service)
                INSTALL_SERVICE="true"
                shift
                ;;
            --no-service)
                NO_SERVICE="true"
                shift
                ;;
            --skip-daemon)
                SKIP_DAEMON="true"
                NO_SERVICE="true"
                shift
                ;;
            --skip-skill)
                SKIP_SKILL="true"
                shift
                ;;
            --uninstall)
                UNINSTALL="true"
                shift
                ;;
            --no-gum)
                NO_GUM="true"
                shift
                ;;
            --yes|-y)
                YES="true"
                shift
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            *)
                error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done

    if [[ "$SKIP_DAEMON" == true ]]; then
        # Staging must never replace a client that still needs to drain its
        # daemon, or deploy workers against a daemon we did not upgrade.
        if [[ "$INSTALL_SERVICE" == true || -e "$INSTALL_DIR/$HOOK_BIN" ||
              -e "$INSTALL_DIR/$DAEMON_BIN" || -S "$SOCKET_PATH" ]]; then
            die "--skip-daemon requires a fresh installation without an active daemon or --install-service"
        fi
    fi

    # Setup UI
    setup_ui

    if [[ "$WITH_RABS" == "true" && "$UNINSTALL" == "true" ]]; then
        die "--with-rabs is an installation option; it cannot be combined with --uninstall. RABS generations are retained."
    fi

    # Detect target version (needed for header and upgrade banner)
    detect_target_version

    show_header

    # Handle special modes
    if [[ "$UNINSTALL" == "true" ]]; then
        uninstall
        exit 0
    fi

    if [[ "$VERIFY_ONLY" == "true" ]]; then
        if [[ "$MODE" == "worker" ]]; then
            detect_platform
        fi
        verify_installation
        exit $?
    fi

    # Acquire lock
    acquire_lock

    # Never let a failed release lookup downgrade a working install
    enforce_no_downgrade
    if [[ "$SKIP_INSTALL_NO_DOWNGRADE" == "true" ]]; then
        if [[ "$WITH_RABS" == "true" ]]; then
            die "RABS was requested but version discovery would downgrade RCH. Retry with VERSION=$VERSION to install matching RABS tools."
        fi
        success "rch v${VERSION} is already installed and newer than the resolved target; nothing to do."
        exit 0
    fi

    # Check for existing installation (shows upgrade banner)
    check_existing_install || true

    info "Installation mode: $MODE"
    echo ""

    # Setup proxy
    setup_proxy

    # Detect platform
    detect_platform

    # Worker mode toolchain verification
    if [[ "$MODE" == "worker" ]]; then
        verify_worker_toolchain || exit 1
    fi

    # Main installation
    check_prerequisites
    create_directories
    install_binaries
    generate_default_config

    if [[ "$MODE" == "local" ]]; then
        configure_claude_hook
        install_skill
        maybe_prompt_service
        setup_systemd_service
        setup_launchd_service || die "Daemon service setup is unconfirmed; installation stopped before daemon restart or worker sync"
    fi

    setup_path
    configure_dispatcher_shim
    if [[ "$SKIP_DAEMON" != true ]]; then
        install_dispatcher_shim_watchdog
    fi
    setup_shell_completions
    verify_installation

    # Easy mode extras
    if [[ "$EASY_MODE" == "true" ]]; then
        detect_agents
        if [[ "$SKIP_DAEMON" != true ]]; then
            restart_daemon_if_needed || die "Daemon upgrade is unconfirmed; installation stopped before worker sync"
            if [[ -n "$OFFLINE_TARBALL" ]]; then
                info "Offline installation: skipping fleet sync and doctor"
            else
                local fleet_ok=true
                harmonize_workers || fleet_ok=false
                run_doctor
                if [[ "$fleet_ok" != true ]]; then
                    die "Local binaries installed, but fleet sync is incomplete. Check 'rch fleet verify' and retry 'rch fleet deploy --worker ID --verify' for affected workers."
                fi
            fi
        fi
    fi

    print_summary
}

if [[ "${RCH_INSTALLER_LIB:-}" == "1" ]]; then
    # shellcheck disable=SC2317
    return 0 2>/dev/null || exit 0
fi

main "$@"
