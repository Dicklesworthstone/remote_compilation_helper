# Runbook: Configuration Troubleshooting

## Symptoms

- RCH not intercepting commands
- Wrong workers being selected
- Configuration changes not taking effect
- Unexpected behavior

## Quick Diagnosis

```bash
# Show effective configuration
rch config show

# Validate configuration syntax
rch config validate

# Check which config files are loaded
rch config show --sources
```

## Configuration Hierarchy

Configuration is loaded in this order (later overrides earlier):

```
1. Built-in defaults
2. User config: ~/.config/rch/config.toml
3. Project config: .rch/config.toml (in project directory)
4. Environment variables: RCH_*
5. CLI flags
```

There are no other layers: `RCH_PROFILE` and `.env` / `.rch.env` files are not
read.

## Common Issues

### Commands Not Being Intercepted

**Check hook installation:**
```bash
# Verify hook is installed
rch hook status

# Test classification / offload decision manually
rch diagnose "cargo build --release"
```

**If hook not installed:**
```bash
rch hook install
```

**If classification is LOCAL:**
```bash
# Check confidence threshold
rch config show | grep confidence

# Lower threshold if needed
rch config set compilation.confidence_threshold 0.80
```

**If daemon not running:**
```bash
rch daemon status
rch daemon start
```

### Wrong Worker Selection

**Check workers configuration:**
```bash
rch workers list
```

**Check selection weights:**
```bash
rch config show | grep -A5 "\[selection\]"
```

**Test selection:**
```bash
# See why a worker was chosen
RCH_LOG_LEVEL=debug cargo build 2>&1 | grep -i select
```

**Adjust priorities:**
```toml
# ~/.config/rch/workers.toml
[[workers]]
id = "preferred"
priority = 100  # Higher = more preferred

[[workers]]
id = "fallback"
priority = 50
```

### Configuration Changes Not Taking Effect

**Restart daemon:**
```bash
rch daemon restart
```

**Verify config was loaded:**
```bash
# Check effective config
rch config show

# Compare with file
cat ~/.config/rch/config.toml
```

**Check for syntax errors:**
```bash
rch config validate
```

**Check precedence:**
```bash
# Show which file each setting came from
rch config show --sources
```

### Environment Variable Issues

**Check environment:**
```bash
env | grep RCH
```

**Common variables:**
| Variable | Purpose |
|----------|---------|
| `RCH_ENABLED` | Enable/disable (true/false); `false` runs everything locally |
| `RCH_WORKER` | Force specific worker |
| `RCH_VERBOSE` | Enable verbose logging |
| `RCH_CONFIG_DIR` | Override config directory |

`RCH_LOCAL_ONLY` and `RCH_BYPASS` are not read. To keep one project's builds
local, set `[general] force_local = true` in its `.rch/config.toml`; to turn
RCH off, use `RCH_ENABLED=false` or `[general] enabled = false`. To keep only
`cargo run` local, set `[compilation] cargo_run_local = true` (after v2.1.51).

**If builds unexpectedly run locally, look for a leftover disable:**
```bash
unset RCH_ENABLED
rch config show --sources | grep -E 'enabled|force_local|cargo_run_local'
```

### Profiles

There are none. `RCH_PROFILE` is not read, so setting it changes nothing. Set
the values directly instead, e.g. `RCH_LOG_LEVEL=debug` or
`RCH_LOG_FORMAT=json` (both `rch` and `rchd` read these).

## Configuration Reference

### Main Config (`~/.config/rch/config.toml`)

```toml
[general]
enabled = true
log_level = "info"
# socket_path = "/run/user/1000/rch.sock"  # absolute; default $XDG_RUNTIME_DIR/rch.sock, else <cache dir>/rch/rch.sock

[compilation]
confidence_threshold = 0.85  # 0.0-1.0
min_local_time_ms = 2000     # Skip if local < 2s

[transfer]
compression_level = 3        # zstd level 1-19
exclude_patterns = [
    "target/",
    ".git/",
    "node_modules/",
]

[selection]
strategy = "balanced"        # priority | fastest | balanced | cache_affinity | fair_fastest

[selection.weights]          # read by rchd at startup; restart it after a change
speedscore = 0.5
slots = 0.4
cache = 0.2
```

`config.toml` has no `[daemon]` section; a `[daemon]` table there is ignored.
The daemon socket is `[general] socket_path` above.

### Daemon Config (`~/.config/rch/daemon.toml`)

rchd's own settings are top-level keys in `daemon.toml`, read once at startup
(restart the daemon after editing it):

```toml
health_check_interval_secs = 30  # worker health check cadence (default 30)
worker_timeout_secs = 10         # budget for one health/recovery probe (default 10)
connection_pooling = true        # reuse SSH connections (default true)
log_level = "info"               # base log level; RCH_LOG_LEVEL, --verbose, RUST_LOG win
```

The daemon socket is not set here: `rchd` uses `config.toml`
`[general] socket_path` (or `RCH_SOCKET_PATH`), like `rch`.

### Workers Config (`~/.config/rch/workers.toml`)

```toml
[[workers]]
id = "worker1"
host = "10.0.1.10"
user = "builder"
identity_file = "~/.ssh/rch_key"
total_slots = 16
priority = 100
tags = ["fast", "ssd"]
```

### Project Config (`.rch/config.toml`)

```toml
# Override settings for this project
[general]
enabled = true

[routing]
preferred_workers = ["worker1"]   # only these workers take this project's builds

[transfer]
exclude_patterns = [
    "benches/data/",
    "test_fixtures/",
]

[environment]
allowlist = ["RUSTFLAGS"]
```

### Forward Cargo artifact-size settings

RCH forwards supported Cargo profile settings from the caller's environment by
default, including when an existing `environment.allowlist` only contains
`TMPDIR`, `CARGO_TARGET_DIR`, and `RUSTUP_TOOLCHAIN`. For example:

```bash
CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_TEST_INCREMENTAL=false \
  rch exec -- cargo test --workspace
```

Automatic forwarding validates both the setting name and its scalar value. The
supported `CARGO_PROFILE_<PROFILE>_<SETTING>` controls are:

| Setting | Accepted values |
|---------|-----------------|
| `DEBUG` | `0`, `1`, `2`, `false`, `true`, `none`, `limited`, `full`, `line-directives-only`, `line-tables-only` |
| `STRIP` | `none`, `debuginfo`, `symbols`, `false`, `true` |
| `INCREMENTAL` | `false`, `true` |
| `SPLIT_DEBUGINFO` | `off`, `packed`, `unpacked` |
| `OPT_LEVEL` | `0`, `1`, `2`, `3`, `s`, `z` |
| `CODEGEN_UNITS` | Positive decimal integers fitting in `u32` |
| `LTO` | `false`, `true`, `off`, `thin`, `fat` |

Custom profile names use Cargo's uppercase spelling with dashes replaced by
underscores: `ci-small` becomes `CARGO_PROFILE_CI_SMALL_DEBUG`. Build-dependency
overrides use `CARGO_PROFILE_<PROFILE>_BUILD_OVERRIDE_<SETTING>` with the same
validation, except that Cargo does not support `LTO` in build overrides. RCH
also forwards `CARGO_INCREMENTAL=0|1` and
`CARGO_BUILD_INCREMENTAL=false|true`, which can override profile incremental
settings. Executable paths, output paths, compiler flags, credentials, and
arbitrary `CARGO_*` variables are not added by this policy.

Caller values take precedence over RCH's Layer 0 defaults. Assignments inside
the delegated command retain shell precedence, and explicit `env -u` or `env -i`
still remove inherited values. Managed artifact directories and the remote
loop-prevention setting retain their existing isolation policy.

To disable automatic forwarding while preserving the exact allowlist:

```toml
[environment]
forward_cargo_profile_settings = false
allowlist = ["TMPDIR", "CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN"]
```

The equivalent CLI command is
`rch config set environment.forward_cargo_profile_settings false`.
`RCH_FORWARD_CARGO_PROFILE_SETTINGS=false` overrides file configuration. Resetting
the key returns to `true`. An explicitly allowlisted supported profile key still
forwards when automatic forwarding is disabled, with the same value validation.

Reducing `DEBUG` can reduce intermediate compilation artifacts; `STRIP` controls
stripping of final binaries and is not a substitute for reducing generated debug
information. Disabling incremental compilation saves its additional target data
but may slow subsequent builds. These settings complement worker disk admission
and monitoring; they do not constitute a disk quota. See Cargo's
[environment-variable reference](https://doc.rust-lang.org/cargo/reference/environment-variables.html)
and [profile reference](https://doc.rust-lang.org/cargo/reference/profiles.html)
for toolchain and target-specific behavior.

## Validation Steps

### 1. Syntax Validation

```bash
rch config validate
```

Should output: `Configuration is valid`

### 2. Worker Connectivity

```bash
rch workers probe --all
```

All workers should show `OK`

### 3. Hook Integration

```bash
# Send one PreToolUse event without executing the build.
printf '%s\n' '{"tool_name":"Bash","tool_input":{"command":"cargo build","timeout":600000}}' | rch
```

With default settings, `hookSpecificOutput.updatedInput.command` is
`rch exec -- cargo build` and `updatedInput.timeout` is `600000`. Repeat
with `rch-hook` when that executable is installed. Empty stdout leaves the
command unchanged. The separate `rch hook test` command uses its own sample.

### 4. End-to-End Test

```bash
# In a Rust project
RCH_VERBOSE=1 cargo check 2>&1 | head -20
```

Should show remote execution logs

## Resetting Configuration

### Reset to Defaults

```bash
# Backup current config
cp ~/.config/rch/config.toml ~/.config/rch/config.toml.bak

# Remove user config
rm ~/.config/rch/config.toml

# Restart daemon with defaults
rch daemon restart
```

### Generate Fresh Config

```bash
# Writes templates; files that already exist stay as they are
rch config init

# Or answer questions; asks before it overwrites a file
rch config init --wizard
```

## Debug Mode

For detailed configuration debugging:

```bash
# Show all config sources
RCH_LOG_LEVEL=debug rch config show --sources

# Watch config loading
RCH_LOG_LEVEL=debug rch daemon start 2>&1 | grep -i config
```

## Copy a Configuration to Another Machine

```bash
# The settings are plain files
scp ~/.config/rch/config.toml ~/.config/rch/workers.toml other-machine:.config/rch/

# On the other machine
rch config validate
```

`rch config export` prints the effective settings as shell variables (`--format
shell` or `env`) or as JSON or TOON. There is no import; to use the shell form,
run `source <(rch config export)`.
