# RCH Troubleshooting Guide

## Quick Diagnostics

Run the doctor command for automated diagnostics:

```bash
rch doctor
```

This checks:
- Daemon status and connectivity
- Worker SSH connectivity
- Hook installation
- Configuration validity
- Recent build history

---

## Common Issues

### 1. Builds Run Locally Instead of Remote

**Symptoms:**
- No visible difference in build behavior
- Build times same as before RCH
- `rch status --jobs` shows no active jobs

**Diagnosis:**

```bash
# Check if hook is installed
rch hook status

# Test classification manually
rch diagnose --dry-run "cargo build --release"

# Check if daemon is running
rch daemon status
```

**Solutions:**

| Cause | Fix |
|-------|-----|
| Hooks not installed | `rch hook install` |
| Daemon not running | `rchd` or `rch daemon start` |
| Command not recognized | Check classifier output - may need pattern update |
| All workers down | `rch workers probe --all` |
| Confidence below threshold | Adjust `confidence_threshold` in config |

### 2. "Connection Refused" or "Daemon Not Running"

**Symptoms:**
- Commands hang or fail immediately
- Error: "Could not connect to daemon"
- Socket file missing

**Diagnosis:**

```bash
# Check if daemon process is running
pgrep -x rchd

# Inspect the socket used by this CLI, including any override
socket=$(rch config get general.socket_path) && ls -ld "$socket"

# Check daemon logs
rch daemon logs -n 50
```

Run `rch --json status --workers` and check `error.context.socket_path`.
`RCH-E502` with `socket_state: "missing"` means no socket exists at that
path. `RCH-E500` can indicate a socket that refuses connections. Check the
path and logs before starting another daemon. If the configured daemon
is stopped, run `rch daemon start` and confirm with `rch daemon status`.

### 3. SSH Connection Failures

**Symptoms:**
- "Permission denied"
- "Connection timed out"
- Worker shows as "unreachable" in status

**Diagnosis:**

```bash
# For RCH-E100 with error.context.program == "ssh", check the dispatcher first
command -v ssh
ssh -V

# Test SSH directly
ssh -i ~/.ssh/your_key user@worker-host "echo OK"

# Check RCH's SSH configuration
cat "${RCH_CONFIG_DIR:-$HOME/.config/rch}/workers.toml"

# Verbose SSH test
ssh -v -i ~/.ssh/your_key user@worker-host "echo OK"
```

**Solutions:**

| Cause | Fix |
|-------|-----|
| Wrong SSH key | Update `identity_file` in workers.toml |
| SSH agent not running | `eval $(ssh-agent) && ssh-add` |
| Firewall blocking | Check port 22 or custom SSH port |
| Host key changed | Confirm the new fingerprint with the worker administrator before updating the saved key |
| Known hosts not in file | rch uses `accept-new` so first connections auto-add |

### 4. Slow Sync / First Build Very Slow

**Symptoms:**
- First build takes much longer than local
- "Syncing..." step takes minutes
- High bandwidth usage

**Understanding:**
- First sync transfers entire project (excluding `target/`, `.git/`)
- Subsequent syncs are incremental (only changed files)
- Large projects with many files take longer

**Diagnosis:**

```bash
# See the upload steps when you next build
RUST_LOG=rch::source_upload=debug rch exec --require-remote -- cargo build

# Check project size
du -sh . --exclude=target --exclude=.git
```

Inspect the effective exclusions with
`rch --json config show | jq -e '.data.transfer.exclude_patterns'`.
Put project-specific exclusions in the project's `.rchignore`. Keep
vendored dependencies, generated sources and fixtures the build reads.

### 5. Build Succeeds on Worker but Fails Locally

**Symptoms:**
- Remote build succeeds
- Local verification fails
- Missing artifacts after build

**Diagnosis:**

```bash
# For cargo build --release with the default target and host triple
ls -la "${CARGO_TARGET_DIR:-target}/release/"

# Check transfer settings
rch --json config show | jq -e '.data.transfer'
```

RCH retrieves selected outputs. A normal `cargo test` returns reports,
while `cargo check` and `cargo clippy` stream diagnostics without a target
download. For `cargo build`, check the requested profile, target triple
and output directory. A file left by an earlier build cannot establish
which job produced it. Use [the receipt](guides/verification.md#quick-checks-2-minutes)
to identify your build and inspect any delivery failure before retrying.

### 6. Circuit Breaker Open (Worker Unavailable)

**Symptoms:**
- Worker shows "circuit: open" in status
- Builds going to other workers or running locally
- Recent failures logged

**Understanding:**

RCH uses a per-worker circuit breaker to prevent cascading failures. Think of it
like an electrical breaker: after repeated failures, it "opens" and stops
routing builds to that worker until the cooldown expires.

**States:**
- **Closed**: Normal operation (worker accepts jobs)
- **Open**: Worker excluded after failures; cooldown running
- **Half-open**: Limited probes to test recovery

**Transitions (defaults):**
- **Closed → Open**: 3 consecutive failures or high error rate (>= 50% in 60s)
- **Open → Half-open**: cooldown elapsed (30s)
- **Half-open → Closed**: 2 consecutive successes
- **Half-open → Open**: any failure

**Diagnosis:**

```bash
# Check circuit state (summary)
rch status --workers

# Replace my-worker with the ID from the summary
rch status --json | jq -e --arg worker my-worker '
  select(.success == true) | .data.daemon.workers[] |
  select(.id == $worker and (.circuit_state | type) == "string" and
         (.consecutive_failures | type) == "number") |
  {circuit_state, consecutive_failures, recovery_in_secs, last_error, failure_history}'

# Recent circuit events
rch daemon logs -n 2000 | grep -i circuit
```

**Solutions:**

```bash
# Wait for automatic recovery (half-open probes after cooldown)

# Close the circuit once the worker is fixed (this also ends a disable or a drain)
rch workers enable my-worker

# Force re-probe
rch workers probe my-worker
```

**Configuration (config.toml):**

```toml
[circuit]
failure_threshold = 3        # consecutive failures to open
success_threshold = 2        # consecutive successes to close
error_rate_threshold = 0.5   # error rate to open within window
window_secs = 60             # rolling window size
open_cooldown_secs = 30      # cooldown before half-open
half_open_max_probes = 1     # concurrent probes allowed
```

See the full guide: `docs/guides/circuit-breaker.md`.

### 7. Classification Wrong (Non-build Commands Offloaded)

**Symptoms:**
- Non-build commands sent to worker
- Unexpected behavior for certain commands

**Diagnosis:**

```bash
# Test specific command
rch diagnose --dry-run "your command here"

# See the classifier's reasons
rch --json diagnose --dry-run "your command here" |
  jq -e 'select(.success == true) | .data |
    select((.classification.is_compilation | type) == "boolean" and
           (.tiers | type) == "array" and (.decision | type) == "object") |
    {classification, tiers, decision}'
```

**Solutions:**
- Report false positives as bugs
- There is no per-command local flag (`RCH_LOCAL_ONLY` is not read). Keep a
  project local with `[general] force_local = true` in its `.rch/config.toml`,
  or turn RCH off for a shell with `export RCH_ENABLED=false`
- To keep only `cargo run` local, set `[compilation] cargo_run_local = true`
- Add patterns to never-intercept list (requires code change)

### 8. Memory/Disk Issues on Worker

**Symptoms:**
- Builds fail with OOM (Out of Memory)
- "No space left on device" errors
- Worker becomes slow/unresponsive

**Diagnosis:**

```bash
# Check worker resources via SSH
ssh user@worker "df -h && free -m"

# Find the remote base for isolated builds, then check it on the worker
rch --json config show | jq -er '.data.transfer.remote_base'
ssh user@worker "du -sh /data/tmp/rch/"  # substitute the path printed above
```

**Solutions:**

```bash
# See which idle build folders can go; nothing is removed without --apply
rch gc --workers my-worker

# Remove what the preview listed (folders in use are kept)
rch gc --workers my-worker --apply

# Add more workers to distribute load
```

### 9. Toolchain Mismatch

**Symptoms:**
- Compilation errors about unstable features
- Different behavior on worker vs local
- "error[E0554]: `#![feature]` may not be used on the stable release channel"

**Diagnosis:**

```bash
# Check local toolchain
rustc --version
rustup show

# Check worker toolchain
ssh user@worker "rustc --version && rustup show"
```

**Solutions:**

```bash
# From the project, preview the toolchain for the affected worker
rch workers sync-toolchain my-worker --dry-run
```

---

## Diagnostic Commands Reference

| Command | Purpose |
|---------|---------|
| `rch doctor` | Full diagnostic check |
| `rch status` | Daemon and worker overview |
| `rch status --workers` | Detailed worker status |
| `rch status --jobs` | Active and recent compilations |
| `rch workers probe --all` | Test all worker connections |
| `rch workers probe <id>` | Test specific worker |
| `rch hook status` | Check hook installation |
| `rch diagnose "cmd"` | Show how a command is classified and where it would run |
| `rch config show` | Display current configuration |
| `rch daemon logs` | View daemon logs |

---

## Collecting Debug Information

For bug reports, collect:

```bash
# Generate debug bundle
{
  echo "=== RCH Version ==="
  rch --version 2>&1

  echo -e "\n=== Doctor Output ==="
  rch doctor 2>&1

  echo -e "\n=== Status ==="
  rch status 2>&1

  echo -e "\n=== Workers ==="
  rch status --workers 2>&1

  echo -e "\n=== Config ==="
  rch config show 2>&1

  echo -e "\n=== Hook Status ==="
  rch hook status 2>&1

  echo -e "\n=== Rust Version ==="
  rustc --version 2>&1

  echo -e "\n=== OS Info ==="
  uname -a 2>&1
} > rch-debug.txt

echo "Debug info saved to rch-debug.txt"
```

---

## Getting Help

- **GitHub Issues**: [Report a bug](https://github.com/Dicklesworthstone/remote_compilation_helper/issues)
- **Discussions**: [Ask questions](https://github.com/Dicklesworthstone/remote_compilation_helper/discussions)
- **README**: [Full documentation](https://github.com/Dicklesworthstone/remote_compilation_helper#readme)

When reporting issues, please include:
1. RCH version (`rch --version`)
2. Operating system and version
3. Output of `rch doctor`
4. Steps to reproduce
5. Expected vs actual behavior
