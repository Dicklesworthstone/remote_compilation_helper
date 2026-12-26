# RCH Quick Start Guide

Configure one Linux worker, verify a remote Cargo check, then enable automatic
offloading in Claude Code. The machine sending builds is the **dispatcher**.

## Prerequisites

- A macOS or Linux dispatcher and a trusted Linux worker with key-based SSH.
- A Rust project and its toolchain on both hosts.
- `rsync` on both hosts, preferably 3.2 or newer. On macOS, RCH can use the
  stock version in compatibility mode. Run `brew install rsync` for zstd
  support and `rch doctor` to see which version RCH found.
- Claude Code for the optional hook step.

Need help setting up SSH? See the [SSH setup guide](./guides/ssh-setup.md).

## 1. Install the dispatcher

Save and review [install.sh](../install.sh). For a fresh install, run the
saved script **outside** the source checkout so the installer looks for a
release archive first. These options leave hook and daemon setup for later.

```bash
RCH_NO_HOOK=1 bash install.sh --local --skip-daemon --skip-skill
```

Open a new shell with the installation directory (default `~/.local/bin`) on
`PATH`. Check that it resolves the four matching executables.

```bash
command -v rch rch-hook rchd rch-wkr
rch --version
rch-hook --version
rchd --version
rch-wkr --version
```

### Alternative for source builds

Use the [pinned toolchain](../rust-toolchain.toml) at the workspace root.
The [release recipe](../packaging/dsr-split-profile.toml) separates the
lightweight hook from the CLI to keep their Cargo features independent.
All three profiles allow panic unwinding. With an existing RCH fleet,
set `RCH_WORKER` to a builder that targets the intended OS and architecture
for these three commands.

```bash
rch exec --require-remote -- cargo build --locked --profile wrapper-release -p rch --bin rch
rch exec --require-remote -- cargo build --locked --profile hook-release -p rch-hook --bin rch-hook
rch exec --require-remote -- cargo build --locked --profile daemon-release -p rchd -p rch-wkr --bin rchd --bin rch-wkr
```

Each executable lands under its profile name in Cargo's target directory.
Keep all four together on `PATH` so the CLI finds its sibling `rch-hook`.
Clear the temporary worker selection before testing a different worker.
The installer also supports `--from-source` from the checkout.

## 2. Add a worker

Edit `workers.toml` in the dispatcher configuration directory (default
`~/.config/rch`, overridable with `RCH_CONFIG_DIR`). Add a separate entry
for this worker. Replace the example hostname, login, SSH key and slot
budget with your own values before connecting.

```toml
[[workers]]
id = "my-server"
host = "builder.example.org"
user = "builder"
identity_file = "~/.ssh/id_ed25519"
total_slots = 8
priority = 100
```

Verify SSH access with the same account and key.

```bash
ssh -o BatchMode=yes -i ~/.ssh/id_ed25519 builder@builder.example.org 'cargo --version && rsync --version'
```

If the worker can run the dispatcher's copy of `rch-wkr` (same OS,
architecture and compatible runtime), preview and deploy it from the
dispatcher.

```bash
rch workers deploy-binary my-server --dry-run
rch workers deploy-binary my-server
```

For a different target, such as a Mac dispatcher and Linux worker, run the
reviewed installer on the **worker** under its SSH account instead.

```bash
bash install.sh --worker
rch-wkr --version
```

## 3. Start the daemon and verify a remote build

Back on the dispatcher, run these commands from your Rust project. If the
daemon is already running, use `rch daemon reload` to pick up worker edits.

```bash
rch daemon start
rch daemon status
rch workers probe my-server
rch status --workers
```

Check the probe result for connectivity and missing toolchain components.
Then preview a command and run it on the named worker. The preview reserves
no capacity. The execution refuses local fallback.

```bash
rch admit --worker my-server --require-remote -- cargo check
rch exec --worker my-server --require-remote -- cargo check
rch status --jobs
```

If the check fails, inspect the diagnostic and run `rch doctor`. A successful
check verifies this project and worker for this invocation. An ordinary
hook invocation can still run locally when policy permits fallback.

## 4. Enable automatic offloading in Claude Code

Preview and install the Claude Code hook. This works even before Claude
Code creates its settings directory.

```bash
rch hook install --dry-run
rch hook install
```

For an existing Claude Code profile, `rch agents install-hook claude-code`
also works. It skips a missing `~/.claude` directory and exits successfully
with a warning.

Look for `ClaudeCode: Installed` in the hook status, then check dispatcher
readiness.

```bash
rch hook status
rch check
```

Start a new Claude Code session and ask it to run `cargo test`. The hook
classifies the command, and RCH selects an eligible worker, syncs sources
and streams the result. Inspect the worker and job records on the dispatcher.

```bash
rch status --workers --jobs
```

Need deeper verification or live monitoring? See the
[Verifying RCH Is Working](./guides/verification.md) guide.

## Next Steps

- [Configure multiple workers](./guides/workers.md)
- [Understand command classification](./architecture/classifier.md)
- [Set up monitoring](./guides/monitoring.md)
- [Troubleshoot issues](./TROUBLESHOOTING.md)

## Troubleshooting

| Symptom | First check |
|---|---|
| Connection refused | Check `rch daemon status` and the configured socket. |
| No eligible workers | Inspect `rch status --workers` and `rch workers probe my-server`. |
| A command runs locally | Run `rch diagnose "cargo test"` and check `rch hook status`. |
| SSH permission denied | Confirm the login and key match the worker entry. |
| Slow first build | Check sync volume and disk speed. Subsequent builds can reuse the worker's cache. |

Set `RCH_VERBOSE=1` for verbose hook output. `RCH_WORKER` requests a worker
subject to admission checks. To keep one project's ordinary builds local,
set `force_local = true` under `[general]` in its `.rch/config.toml`.

## Uninstall

Check `rch queue` and let active jobs finish. On a standalone dispatcher
using the hook and manually started daemon above, run these commands before
removing the executables.

```bash
rch hook uninstall
rch daemon stop
```

If you also installed the Cargo shim, check `rch shim status` and restore
Cargo with `rch shim uninstall` while the CLI is still available. The installer's
`--uninstall` option removes `rch`, `rch-hook`, `rchd` and `rch-wkr` from its
installation directory, removes its user service and sockets, and keeps the
RCH configuration. Review the installation directory and any service manager
or watchdog on that host before using it. Remote worker copies remain in place.
