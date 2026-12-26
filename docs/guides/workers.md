# Worker Setup Guide

This guide covers setting up and managing worker machines for RCH.
If you are new to the concept, start with `docs/guides/worker-infrastructure.md`.

## Prerequisites

Workers need:
- Linux (Ubuntu 22.04+ recommended, or any modern distro)
- SSH access with key-based authentication
- Sufficient CPU cores (8+ recommended)
- Sufficient RAM (16GB+ recommended)
- Fast storage (NVMe SSD recommended)
- Network connectivity to workstation

## Adding Your First Worker

### 1. Prepare the Worker Machine

On the worker machine:

```bash
# Ensure SSH is running
sudo systemctl enable ssh
sudo systemctl start ssh

# Create a dedicated user (optional but recommended)
sudo useradd -m -s /bin/bash rch-worker
sudo mkdir -p /home/rch-worker/.ssh
sudo chmod 700 /home/rch-worker/.ssh
```

### 2. Set Up SSH Key Access

On your workstation:

```bash
# Generate a dedicated key (if you don't have one)
ssh-keygen -t ed25519 -f ~/.ssh/rch_worker -C "rch-worker-access"

# Copy to worker
ssh-copy-id -i ~/.ssh/rch_worker.pub user@worker-host

# Test connection
ssh -i ~/.ssh/rch_worker user@worker-host "echo OK"
```

### 3. Configure in RCH

```bash
# Create workers config
mkdir -p ~/.config/rch
cat >> ~/.config/rch/workers.toml << 'EOF'
[[workers]]
id = "my-first-worker"
host = "worker-host-or-ip"
user = "your-username"
identity_file = "~/.ssh/rch_worker"
total_slots = 8  # Adjust to your CPU core count
priority = 100
EOF
```

### 4. Deploy RCH to Worker

```bash
# Install rch-wkr on the worker
rch fleet deploy --worker my-first-worker

# Verify installation
rch fleet verify --worker my-first-worker
```

### 5. Verify Operation

```bash
# Test connectivity
rch workers probe my-first-worker

# Run a test build
cd /path/to/rust/project
cargo build
```

## Worker Configuration Options

### Basic Configuration

```toml
[[workers]]
id = "worker1"           # Unique identifier
host = "10.0.1.10"       # Hostname or IP address
user = "builder"         # SSH username
identity_file = "~/.ssh/rch_key"  # SSH private key
total_slots = 16         # Number of parallel build slots
priority = 100           # Selection priority (higher = preferred)
```

### Advanced Configuration

```toml
[[workers]]
id = "worker1"
host = "worker1.internal"
user = "builder"
identity_file = "~/.ssh/rch_key"
total_slots = 32
priority = 100

# Optional settings
tags = ["fast", "ssd"]   # Descriptive labels; worker selection ignores them
enabled = true           # Enable/disable without removing
```

A worker entry has no SSH port or per-worker environment keys: a `port = ...`
key or a `[workers.environment]` table under `[[workers]]` loads and does
nothing. RCH runs the system `ssh`, so put a non-default port (and any
`ProxyJump`) in `~/.ssh/config` for that host, as in the bastion example
below. Environment variables reach workers from the caller's environment
through `[environment] allowlist` in `config.toml`, the same for every worker.
See the [configuration guide](configuration.md#workers-config-workerstoml) for
the keys `workers.toml` reads.

### SSH via Bastion/Jump Host

If workers are behind a bastion host, configure in `~/.ssh/config`:

```
# ~/.ssh/config
Host rch-bastion
    HostName bastion.example.com
    User admin
    IdentityFile ~/.ssh/bastion_key

Host rch-worker-*
    ProxyJump rch-bastion
    User builder
    IdentityFile ~/.ssh/rch_key

Host rch-worker-1
    HostName 10.0.1.10

Host rch-worker-2
    HostName 10.0.1.11
```

Then in workers.toml:
```toml
[[workers]]
id = "worker1"
host = "rch-worker-1"  # SSH config alias
total_slots = 16
```

## Installing Required Tools on Workers

Workers need these tools installed:

```bash
# On each worker (run via SSH or directly)

# Install Rust (nightly)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup default nightly
rustup update

# Install build tools
sudo apt update
sudo apt install -y build-essential rsync zstd

# For C/C++ projects
sudo apt install -y gcc g++ clang

# For Bun/TypeScript projects
curl -fsSL https://bun.sh/install | bash
```

`rch fleet deploy` automates the RCH side of this: it installs `rch-wkr` and
syncs the Rust toolchain (pass `--no-toolchain` to skip that). It does not
install system packages, so run the commands above yourself.
```bash
rch fleet deploy --worker my-worker
```

## Managing Multiple Workers

### Discovery

Find potential workers from SSH config:

```bash
# Discover from ~/.ssh/config
rch workers discover

# Add discovered workers
rch workers discover --add
```

### Listing Workers

```bash
# List all configured workers
rch workers list

# Show detailed status
rch workers list --verbose
```

### Probing Workers

```bash
# Test all workers
rch workers probe --all

# Test specific worker
rch workers probe worker1 --verbose
```

### Cargo on Dual-Role Workers

A worker can also run its own agents with `rch shim install` enabled. Once RCH
has placed a command on that worker, its child environment supplies both
`RCH_CARGO_WRAPPER_BYPASS=1` and `RCH_CARGO_WRAPPER_ORIGIN=rch`. This applies to
SSH jobs, nested scripts and `rch-wkr execute`, including disk-supervised jobs.
The shim continues to reject a caller-set bypass without the managed origin
when remote execution is required.

An explicit Cargo selector such as `cargo +nightly build` takes precedence over
leading `RUSTUP_TOOLCHAIN` assignments. RCH consumes that selector when it
constructs the selected Rustup runner, preserving the remaining Cargo arguments
so direct toolchain Cargo does not receive a proxy-only `+nightly` argument.
Cargo Zig builds use the same Rust toolchain admission checks. If environment
files, split strings or nested command wrappers make the toolchain unresolved,
RCH refuses Rust admission instead of choosing an ambient toolchain. Clearing
`RUSTUP_TOOLCHAIN` also requires a later explicit pin for this admission path.

Refresh the worker execution checks before sending builds:

```bash
rch --json workers capabilities --refresh --command 'cargo test'
```

On the worker, `rch-wkr capabilities` runs `cargo --version` through PATH and,
when rustup is available, directly invokes the Cargo reported by
`rustup which cargo`. Both use the same managed child environment as worker
execution. The checks share a five-second deadline and a 16 KiB output limit.
A failed check clears the Rust capability and reports its cause in
`probe_warnings`; other runtimes and worker connectivity remain independently
usable. Pinned-toolchain admission also checks both Cargo entry points.

Selection and slot reservation use the same execution requirements. Before
creating a build owner, the daemon rechecks runtime availability, required
named tools, exact Node/Bun versions, Rust components and toolchain versions
against the current capability snapshot. A requested toolchain also requires
a fresh successful preflight. A refresh that invalidates one of these facts
causes selection to retry before it spends slots; existing builds retain their
ownership, and jobs without the failed requirement remain eligible.

Completed toolchain checks belong to the worker connection and lifecycle that
produced them. Disabling a worker, replacing its endpoint or losing its shared
transport invalidates both successful and failed checks. After recovery, RCH
checks the requested toolchain again before reserving slots; reconnecting alone
cannot reuse a pre-outage success or keep a repaired toolchain excluded.

### Installing or Repairing a Named Toolchain

After installing the exact toolchain requested by a project, refresh the
daemon's evidence before retrying the build:

```bash
rch workers probe worker1
# Or refresh the entire fleet:
rch workers capabilities --refresh
```

A successful capability publication invalidates that worker's cached
toolchain verdicts, including both missing-toolchain refusals and earlier
successes. The next build runs the concrete Cargo/rustc preflight again;
listing a toolchain or its components alone does not authorize execution.
Repeated builds may reuse the new definitive verdict for up to ten minutes,
unless another explicit refresh, a changed inventory or a lifecycle change
invalidates it first.

When a build reuses a successful verdict that is more than five minutes old,
the daemon runs the same preflight again in the background. The build does
not wait for it. A toolchain in steady use therefore keeps a current verdict,
and builds stop paying a preflight round trip every ten minutes. A background
check that cannot reach the worker leaves the existing verdict alone until it
expires, and it is not retried for at least a minute. If the check shows the
toolchain is now broken, its failure replaces the old verdict. A toolchain no
build has used for ten minutes still expires, and the next build checks it
again.

The daemon also publishes capabilities after every successful health check.
That periodic refresh keeps cached toolchain verdicts while the worker reports
the same rustc version, installed toolchains and components, so builds do not
repeat the preflight over SSH after every heartbeat. Installing or removing a
toolchain, or adding a target or component, invalidates the verdicts at the
next health check. If a refresh invalidates them while a build's preflight is
still running, the daemon discards that preflight's result and runs it again
against the new inventory, up to three attempts within the original preflight
deadline.
The worker is refused only if a rerun fails, all three attempts are
discarded this way, or the deadline passes.

`workers probe` collects its direct report and asks the running daemon to
refresh the same worker independently. JSON output reports that separate
result in `daemon_refresh`: `live: true` means the daemon accepted fresh
inventory. `live: false` means a matching daemon refresh was not confirmed;
the accompanying message explains the failure or mismatch. A successful
direct probe with an unavailable daemon is not an admission check.

`rch daemon reload` also invalidates toolchain verdicts after a successful
configuration reload, even when the workers file is unchanged. It preserves
running build ownership and disk observations. A daemon restart is not needed
to discard a repaired toolchain's cached refusal. Probes started before the
refresh or reload cannot restore old verdicts, and a genuinely unavailable
toolchain continues to fail its new preflight.

For `worker Cargo execution check failed`, inspect the reported PATH or
toolchain failure, update the dispatcher and worker binaries together, and
repair the worker's Cargo/shim installation as needed. Re-run the capability
refresh afterward. Do not export bypass markers globally in an agent shell.

### Updating Workers

```bash
# Update all workers
rch fleet deploy

# Update specific worker
rch fleet deploy --worker worker1

# Force reinstall
rch fleet deploy --worker worker1 --force
```

## Worker Maintenance

### Draining a Worker

Before maintenance, drain the worker to stop new builds:

```bash
# Start draining (waits for active builds)
rch fleet drain worker1

# Check drain status
rch status --workers

# After maintenance, re-enable
rch workers enable worker1
```

### Cleaning Worker Cache

```bash
# Preview which idle build folders and caches would go
rch gc --workers worker1

# Remove what the preview lists
rch gc --workers worker1 --apply
```

### Removing a Worker

```bash
# Disable first
rch workers disable worker1

# Remove from config
vim ~/.config/rch/workers.toml
# Delete the [[workers]] block

# Restart daemon
rch daemon restart
```

## Performance Tuning

### Slot Calculation

```
Recommended: total_slots = CPU_cores × 0.8
```

This leaves headroom for system processes and rsync.

### Lending Fewer Slots Than the Machine Has

`total_slots` is one dispatcher's own setting. A worker that several dispatchers
use, or that people and agents also work on, can set its own limit for all of
them together. On the worker, as the user that receives the builds, write
`~/.config/rch/worker.toml`:

```toml
# At most this many CPU slots for builds, whoever sends them.
build_slots = 4
```

The worker reports the smaller of this number and its CPU count, and refuses
builds beyond it before they start (`capacity_busy`), so dispatchers send them
elsewhere. Every dispatcher learns the new number with its next capability
report; `rch workers capabilities --refresh` asks at once. Running builds go on.

- The limit counts slots, not memory: one large `rustc` can still use several GB.
  [Builds That Need Much Memory](#builds-that-need-much-memory) says what RCH does
  about that.
- Without the file the worker lends one slot for each CPU. A file with a mistake
  counts as no file, and the capability report then has a warning about it in
  `probe_warnings`.
- A build that wants more slots than the worker lends gets what is free there.
  Only one that names this worker and sets a larger `-j` itself is refused.
- The smallest limit is 1. To send no builds to a machine, take it out of each
  dispatcher's `workers.toml`.
- It needs an `rch-wkr` newer than 2.1.50 on the worker. Dispatchers choose
  workers by the reported number since 2.1.49; older ones learn it only from the
  refusal. Windows workers do not read the file.

### Builds That Need Much Memory

When a worker's memory runs out, the kernel kills a large process, often a
compiler. Cargo then reports `signal: 9, SIGKILL`. To avoid that:

- Each Linux worker measures how much memory a build holds, swap included: all of
  its processes together, and the largest one. The daemon keeps the highest
  figures for 30 days, one pair for all commands of a kind with the same `-p`
  packages, or for the command itself if it names none.
- The next build of that kind reserves the first figure on its worker, as it does
  disk space and CPU slots. A worker lends 15/16 of its RAM, without swap, to all
  dispatchers together. If the builds there have reserved too much of it, the
  build goes elsewhere or waits, and the worker refuses it (`capacity_busy`)
  before it starts. Where no other build has reserved any, a build is never
  refused for its RAM.
- It also goes only to a worker whose RAM is larger than its largest process and
  which has that much free. If only a busy worker does, a build that can wait
  does so.
- For a build that waits because of its memory, `rch queue` names
  `memory.insufficient`. Free memory stops counting after two minutes, the rest
  after 30 minutes or four fifths of the time that the build may wait.
- If no worker in service qualifies that the command may use, the build runs
  anyway. If the RAM is only reserved for other builds, one that can wait does.
- A `cargo build`, `check` or `clippy` whose compiler was killed is tried again.
  Of the workers with enough memory free, the one with the most RAM comes first.
  One with less RAM than that process held is never used for it.

The first build of a new command is placed without any of this, and it reserves
nothing, so it can still take the memory of others. How much a build needs also
depends on how many compilers run at once: a figure from a worker with many slots
is too high for one with few. Fewer builds run side by side, so they wait longer.
With `-p`, a single test that needs much memory counts for all tests of those
packages, whatever the filter. `rch footprints forget` drops the figures with the
others of the command. Worker and dispatcher need a version newer than 2.1.51.

### Network Optimization

There are no per-worker SSH or transfer settings: a `[workers.ssh]` or
`[workers.transfer]` table under a `[[workers]]` entry is ignored. For slow or
distant workers, tune the global settings in `~/.config/rch/config.toml`
instead; they apply to every worker:

```toml
[transfer]
compression_level = 9                  # rsync zstd level for transfers (default 3)
ssh_control_persist_secs = 300         # also borrow rchd's open connection (unset: one per dispatch)
ssh_server_alive_interval_secs = 30    # ssh ServerAliveInterval (15 when unset)
source_sync_silence_timeout_secs = 300 # abort an upload silent this long (default 120)
# sync_timeout_ms = 1200000            # per-attempt upload cap (default: 30 s + 4 s/MiB, max 1 h)

[timeouts]
scale = 2.0                            # stretches SSH connect (10 s) and other slow-path deadlines (default 1.0, max 10.0)
```

Remote command limits are `[compilation] build_timeout_sec` (default 1800) and
`test_timeout_sec` (default 1800). The daemon's health probes allow
`worker_timeout_secs` (default 10, in `daemon.toml`), also scaled by
`[timeouts] scale`. Each key is described in the
[configuration guide](configuration.md#transfer).

### SSD vs HDD

Workers with SSDs are significantly faster. Tags such as `tags = ["ssd"]` are
descriptive only; selection ignores them. To send more work to the fast
workers, give them a higher `priority` (the default balanced strategy weighs
it, and the `priority` strategy orders by it), and let benchmarks raise their
SpeedScore:

```toml
[[workers]]
id = "fast-worker"
priority = 200
tags = ["ssd", "nvme"]

[[workers]]
id = "slow-worker"
priority = 50
tags = ["hdd"]
```

See [Worker Selection](../extending/custom-worker-selection.md) for the
strategies and weights.

## Monitoring Workers

### Health Checks

The daemon automatically checks worker health every 30 seconds.

```bash
# View health status and circuit breaker states
rch status --workers
```

### Logs

```bash
# View daemon logs (includes worker events)
rch daemon logs

# Filter to specific worker
rch daemon logs | grep worker1
```

### Statistics

```bash
# Build totals and success rate
rch status

# SpeedScore per worker
rch workers list --speedscore

# Side-by-side SpeedScore breakdown for two or more workers
rch workers compare worker1 worker2
```

## Troubleshooting

### Worker Not Accepting Builds

```bash
# Check status
rch status --workers

# If its circuit is open and the cause is fixed (this also ends a disable or a drain)
rch workers enable worker1

# If degraded, check latency
rch workers probe worker1 --verbose
```

### SSH Connection Failures

```bash
# Test SSH directly
ssh -v -i ~/.ssh/rch_key user@worker "echo OK"

# Check known_hosts
ssh-keygen -R worker-host
ssh -i ~/.ssh/rch_key user@worker "echo OK"
```

### Disk Space Issues

```bash
# Check worker disk
ssh worker "df -h"

# Preview what could be freed; add --apply to remove it
rch gc --workers worker1
```

See [Worker Recovery Runbook](../runbooks/worker-recovery.md) for detailed troubleshooting.
