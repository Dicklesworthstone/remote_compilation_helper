# Verifying RCH Is Working

RCH is intentionally quiet when it succeeds. Use the checks below to confirm
remote compilation is actually happening.

## Quick Checks (2 minutes)

```bash
# Is the hook installed?
rch hook status

# Is the daemon up and reachable?
rch daemon status

# Do you have healthy workers?
rch status --workers

# Do you see active/recent builds?
rch status --jobs
```

These checks describe the dispatcher. Other people's builds appear in
`status --jobs` too. For proof about one invocation, run this in Bash from
a Cargo project. It requires a worker and checks the receipt on stdout.

```bash
set -o pipefail
rch --json exec --require-remote -- cargo check |
  jq -es 'select(length == 1) | .[0] | select(type == "object" and (.admission | type) == "object") |
    select(.location == "remote" and .outcome == "completed" and
           .remote_exit_code == 0 and .admission.terminal_acknowledged == true and
           (.worker_id | type == "string" and length > 0) and
           .worker_id == .admission.worker_id and
           (.admission.remote_build_id | type == "string" and test("^[1-9][0-9]*$")) and
           (.admission.local_wrapper_id | type == "string" and
             test("^rchw-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))) |
    .admission | {local_wrapper_id, remote_build_id, worker_id}'
```

The three identifiers tell you which build succeeded. A nonzero pipeline
exit can mean that the worker ran the command and it failed. If you have
the wrapper ID, inspect `rch jobs show <wrapper-id>` before deciding what
to do. The [receipt guide](../../README.md#when-a-retry-is-safe) explains
how to distinguish a refusal from an interrupted delivery.

## Watching Builds in Real Time

### TUI Dashboard

```bash
rch dashboard
```

This shows live worker status, active builds, and recent history.

### Fleet Dashboard

```bash
rch config set dashboard.url https://rch-fleet.vercel.app   # once
rch web                                                      # opens it
rch web --no-open                                            # just print the URLs
```

The dashboard is the encrypted static console under `dashboard/` (see
`dashboard/README.md`). Agents should read `<url>/api/fleet?view=help`. For live
per-machine state without the snapshot lag, enable the daemon's tailnet API
(`[api]` in the configuration guide) and query `http://<tailscale-ip>:9101/status`.

### CLI Watch Loop

```bash
# Refresh every second (Linux/macOS)
watch -n 1 rch status --jobs
```

## Build History and Stats

RCH tracks recent builds via the daemon status API.

```bash
# Recent builds + active builds
rch status --jobs

# Build counts and average duration
rch status --json | jq -e 'select(.success == true) | .data.daemon.stats |
  select((.total_builds | type) == "number" and (.success_count | type) == "number")'
```

The TUI dashboard also includes a build history panel.

## Verbose / Diagnostic Modes

Use these when you need to see why a command is or is not being offloaded.

```bash
# Verbose CLI output
rch --verbose status --jobs

# Run the hook classifier directly (no execution)
rch hook test

# Explain classification and worker selection
rch diagnose "cargo build --release"
```

For deeper logs:

```bash
# Hook + CLI logging
RCH_LOG_LEVEL=debug rch status --jobs

# Daemon logging (foreground)
RCH_LOG_LEVEL=debug rchd
```

## When to Investigate

Elapsed time alone cannot tell you where a command ran. A cold remote
build can take longer than a local build with cached dependencies.

- `rch daemon status` reports not running.
- `rch status --workers` shows all workers unreachable.
- `rch hook status` says the hook is not installed.

## If Something Looks Wrong

```bash
# Validate SSH and worker connectivity
rch workers probe --all

# Full diagnostics
rch doctor
```

If the daemon is down, start it with `rchd` or `rch daemon start`.
