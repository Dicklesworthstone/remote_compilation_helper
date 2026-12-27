# Runbook: Daemon Restart

## When to Restart

Restart the daemon when:

- Configuration changes require reload
- Daemon is unresponsive
- Memory usage is unexpectedly high
- After RCH upgrade
- Clearing stale state

## Quick Restart

```bash
# Graceful restart (closes admission and waits for active work)
rch daemon restart --drain

# Non-interactive graceful restart (up to 300 seconds)
rch daemon restart --drain --drain-timeout 300 -y

# Check status
rch daemon status
```

Restart requires a responsive daemon so the CLI can verify its process identity,
acquire a maintenance fence, and confirm shutdown. An unreachable or refused
socket is not proof that its original daemon exited. For that condition, use
the [supervisor recovery procedure](#recover-through-the-matching-supervisor).

## Step-by-Step Procedures

### Graceful Restart

Use this for configuration changes or routine maintenance.

```bash
# 1. Check current status
rch daemon status

# 2. See active builds
rch status --jobs

# 3. Graceful restart (waits up to 300s for builds)
rch daemon restart --drain --drain-timeout 300

# 4. Verify restart
rch daemon status
rch status --workers
```

### Restart a Busy Dispatcher

```bash
# Restart now and leave the builds in flight to the new daemon
rch daemon restart --handoff -y
```

A build runs on its worker under its own client, and its ownership is on disk,
so it does not need the daemon to keep running. With `--handoff`, running
builds go on and report to the new daemon, and waiting builds ask it for a
worker again. New builds wait until it accepts them.

Before it closes admission, the command checks that the program which is about
to start (the one named by `rchd.service` or the launchd job, otherwise the
`rchd` beside `rch`) answers `--version`. If that is another program than the
running one, it also makes sure that the running one can be put back: on Linux
it copies the program of the running process, on macOS it needs a backup made
by `rch update` or a copy named `rchd.prev-<version>` beside the new one.

It refuses, and opens admission again, when a build uses an SSH connection of
the daemon. That happens only with a positive `[transfer]
ssh_control_persist_secs`; restart with `--drain` then. A daemon older than
this option cannot say which builds do, so with that setting it is refused
whenever builds are running.

Afterwards the command follows each build that was running, for up to
60 seconds, and prints its ID, the phase it was in, the time and the result:
`reconnected`, `finished` with the exit code, or not heard from. In the last
case it exits 1; look at `rch status` and `rch jobs`. `--json` has the same
report in `data.handoff`.

If the new program does not come up, the command puts the old one back, starts
it, and exits 1. The program that failed is kept beside it as
`rchd.failed-<version>`.

If the old daemon dies during the restart (killed, or out of memory), the
command still starts the new one. This holds for every kind of restart. Running
builds go on, and waiting builds take up their place in the queue again. A
waiting build can still end with exit 1, "selection remains unconfirmed", when
its client is 2.1.50 or older or runs on macOS; it has not started.

Clients up to 2.1.49 can lose a build that is waiting for a worker when the
daemon restarts at once: the build ends with "Daemon socket not found" and has
not started. If builds are waiting, `--handoff` keeps admission closed for a
second first, so that these clients notice the restart. On a loaded dispatcher
a second can be too short, and some of these builds still end this way.

`--handoff` does not save a waiting build that a worker has already refused
once, if its client is 2.1.49 or older. Such a client takes the closing daemon's
answer for the end of its retries. The build ends with exit 120 and has not
started; run it again. On a dispatcher where most waiting builds have been
refused before, this can be nearly all of them.

Both cases depend on the version of the waiting client, not of the daemon. To
keep the waiting builds when you upgrade from 2.1.49, update the workers first,
install 2.1.50 on the dispatcher without a restart
(`rch update --yes --no-restart`), wait until no build of an older client is
left in the queue, and restart then. The canary for 2.1.50 ran its client
against a 2.1.49 daemon.

After any restart the new daemon still sends a project to the worker that holds
its warm cache. It reads this from the finished builds it keeps in its history
(the newest 100, or `--history-capacity`), as far back as pooled target
directories are kept. A project whose last build is older than those is placed
as if it were new. Daemons up to 2.1.49 forget all of it at every restart.

To wait for the builds instead, use a drain. It closes admission and then waits
for the builds already in flight. On a dispatcher whose builds routinely run
longer than the drain timeout (40-minute test suites, for example), the drain
times out, admission reopens, and the daemon is never restarted, while new
builds were turned away for the whole window. Wait for an idle moment first:

```bash
# Wait up to an hour for nothing to be active, queued or leased, with admission
# still open; then close admission and restart (drain bounded by 540 s)
rch daemon restart --drain --wait-idle 3600 --drain-timeout 540 -y
```

`--wait-idle` requires `--drain` and only reads the admission snapshot while it
waits. If no idle moment comes, the command exits nonzero with
`no idle moment within <N>s; admission was never closed`, and every build and
the admission state are exactly as they were. A build that arrives between the
idle snapshot and the admission change is drained as usual.

### Restart After Cancelling Stuck Work

Cancel the specific stuck builds through the tracked cancellation path, verify
their cleanup, then request a graceful drain. This keeps build identity and
cleanup evidence available when deciding whether the daemon can restart.

```bash
# 1. Inspect admission and identify the stuck builds
rch daemon admission status
rch status --jobs

# 2. Cancel the intended build and verify that its cleanup settles
rch cancel <build-id>
rch queue

# 3. Drain remaining work before restarting
rch daemon restart --drain --drain-timeout 300 -y

# 4. Confirm the new incarnation and open admission
rch daemon status
rch daemon admission status --json
```

`-y` only skips an interactive prompt; it does not authorize a stop while builds
are in flight. The maintenance `--force` flag does. It kills no build, but
unlike `--handoff` it checks and reports nothing about them. It still requires
verified daemon identity, maintenance ownership, and an acknowledged shutdown.
It cannot bypass another owner or a durable ownership fault. A failed or
unconfirmed shutdown returns a nonzero status and does not proceed to a
replacement daemon blindly.
For a daemon that cannot complete the protocol, follow the supervisor recovery
procedure below. Removing its socket or signaling processes by name cannot
establish that the original daemon stopped safely.

### Debug Mode Restart

For troubleshooting issues:

```bash
# 1. Stop daemon
rch daemon stop

# 2. Start in foreground with debug logging
RCH_LOG_LEVEL=debug rchd

# 3. In another terminal, test operations
rch status
cargo build  # In a project

# 4. Review logs in the foreground terminal
# Ctrl+C to stop when done

# 5. Restart in background
rch daemon start
```

## Restart Scenarios

### After Configuration Change

```bash
# Edit configuration
vim ~/.config/rch/config.toml

# Validate before applying
rch config validate

# Apply without a full restart (preferred for config-only changes)
rch daemon reload

# Verify new config is loaded
rch config show --sources
```

### After Adding/Removing Workers

Editing `workers.toml` is correct for a **genuine, lasting** fleet change (adding
a real new host, decommissioning a dead one). It is **not** the way to handle a
worker that is transiently slow/unreachable — that self-heals via temporary
bypass + canary auto-rejoin, and editing it out blocks the rejoin. See the
[worker-recovery runbook](worker-recovery.md).

```bash
# Edit workers file for a real add/remove
vim ~/.config/rch/workers.toml

# Apply (reload picks up worker changes without a restart)
rch daemon reload

# Verify workers
rch workers list
rch workers probe --all
```

### After RCH Upgrade

Compare `rch --version` and `rchd --version` with the process answering on
the configured socket. This also distinguishes a stale daemon from a shell
that found a different installation.

```bash
rch status --json | jq -e 'select(.success) | .data.daemon |
  {version: .daemon.version, pid: .daemon.pid, admission_closed: .admission.admission_closed}'
```

If the client reports a legacy admission protocol, keep the matching
client available. A 2.1.34 daemon lacks the incarnation identifier that a
current client uses to ensure a maintenance request reaches the same
process. A missing admission field in status leaves the answer unknown.

For a user-managed local dispatcher, `install.sh --easy-mode` installs
the incoming `rchd` first. The installed client runs
`rch daemon restart --drain --drain-timeout 300` while it still speaks
the running daemon's protocol. During the drain, a new selection can
return `restart_admission_barrier_active`. Existing builds can finish.
If the drain fails, the installer keeps the existing client and stops.
Check `rch queue`, let outstanding work finish, and retry the installer.
If the matching client is already gone, recover it from the signed
release for the running version before retrying this sequence.

The installer runs the drain command again with the incoming client.
Confirm the serving version and check `rch daemon admission status --json`
for `data.admission_closed == false`. A running daemon can still have
admission closed. System-level services use their own maintenance procedure.

For a current client and daemon that share the maintenance protocol,
check the serving version after the update. If a restart is still needed,
let the active work drain.

```bash
# Update RCH
rch update

# If the running daemon still needs a restart
rch daemon restart --drain --drain-timeout 300

# Verify version
rch --version
rch status --json | jq -e 'select(.success) | .data.daemon.daemon.version'
rch daemon admission status --json
```

### Memory Issues

```bash
# Check daemon memory usage
ps aux | grep rchd

# If memory is high, restart
rch daemon restart

# Consider adjusting config to limit history
vim ~/.config/rch/config.toml
# [history]
# max_entries = 1000
```

### Slow ownership acknowledgements

If a client times out during admission, a heartbeat or release, check the
daemon log before restarting. Operations that take at least one second emit
warnings. Match them by build ID within the same daemon process.

- `Slow build ownership update` reports the operation and total time.
  `lock_wait_ms` covers the ownership edit gate and the active-build lock,
  including reacquisition. `durability_wait_ms` measures how long the caller
  waited for its snapshot sequence to become durable. Progress-only heartbeats
  can finish without waiting for a write.
- `Slow ownership snapshot write` reports the writer's `write_ms`, including
  serialization and syncing the file and directory. One write can cover
  several callers. Match their `sequence` to the inclusive range from
  `first_sequence` through `last_sequence`. Check `success` before treating
  the snapshot as durable. Sequences start over when the daemon restarts.
- `Slow release-worker handling` includes `release_lock_wait_ms` before
  ownership, slot release and completion processing. A repeated release
  can spend most of its time waiting for the first release.

The caller's wait can overlap the writer's work and the release handler's
ownership stage. Adding these durations would count the same time twice.
A late acknowledgement alone cannot tell you whether the command finished.
Use `rch jobs show <wrapper-id>` to inspect the original attempt before
considering another run.

### Stuck Builds

```bash
# Check for stuck builds
rch status --jobs
rch queue

# Cancel the stuck build(s) with tracked cleanup before touching the daemon
rch cancel <build-id>            # graceful (SIGTERM)
rch cancel <build-id> --force    # SIGKILL if it ignores TERM
rch cancel --all -y              # last resort

# Restart after cancellation has settled and the daemon is responding
rch daemon restart --drain -y

# Verify clean state
rch status --jobs
```

## Troubleshooting Restart Failures

### Build Admission Remains Closed

Inspect the daemon's actual state before retrying maintenance:

```bash
rch daemon admission status
rch daemon admission status --json
rch status --json
rch doctor --json
```

`rch daemon admission status --json` returns the complete snapshot in `data`.
The top-level `success` means the inspection completed; `data.admission_closed`
is the field that says whether new builds can start. `rch status --json` includes
the admission ownership state in `data.daemon.admission` and reports posture
`admission_closed` when the barrier is closed, even if every worker is healthy.
Doctor includes an `admission` object and a `daemon_admission` check; reliability
doctor reports `RCH-R015` for a closed barrier.

The admission snapshot nested in `/status`, also used by reliability doctor,
reports ownership without scanning durable client leases. Its empty
`client_lease_ids` array does not establish that no leases block restart, and
`restart_permitted` remains false in that snapshot. Use
`rch daemon admission status --json` for the full bounded lease inspection.

Status advertises `data.schema_version` of `1.4.0` and reliability doctor
uses `1.2.0`. After a restart, worker `probe_times` remain unknown until the
new daemon publishes health results. A failed probe records its completion
time and leaves the time of the last successful probe unchanged.
The admission object includes `maintenance_generation`, the count of holds
acquired by this daemon incarnation. Release leaves the count in place.
Use `admission_closed` to check whether the hold still blocks selection.
Status also reports `data.daemon.readiness` when the daemon supplies it.
Treat both `admission_closed` and `readiness_unknown` postures as unavailable
for automation. Refresh a stale observation before deciding where to send work.
An older saved response without admission data cannot establish an open gate.
The `daemon admission` commands return the complete fenced snapshot in `data`
under the common `ApiResponse` envelope with `api_version` of `1.0`.

Important fields:

| Field | Meaning |
| --- | --- |
| `daemon_incarnation` | Unique identity of this daemon lifetime; old credentials cannot control a replacement. |
| `maintenance_closed` | A maintenance operation currently owns the barrier. |
| `maintenance_owner` | Owner PID, kernel process birth identity, purpose, token, and generation. |
| `maintenance_owner.owner_presence` | `live`, `absent`, or `unknown`, using birth identity rather than PID existence. |
| `maintenance_owner.remaining_ms` | Remaining renewable maintenance lease; enforced by the daemon's monotonic clock until shutdown is committed. |
| `maintenance_owner.deadline_unix_ms` | Informational wall-clock deadline; committed shutdown no longer expires. |
| `last_recovery` | Most recent recovered owner, reason, and time. |
| `ownership_failed` / `ownership_error` | A durable ownership storage failure, such as ENOSPC; independent of maintenance. |
| `shutdown_committed` | Shutdown has passed its fencing check and is in progress. |
| `client_lease_ids` / `client_lease_scan_error` | Durable build owners still blocking restart, or a failure to inspect them. |

An active maintenance operation renews a bounded lease. The daemon recovers it
when the original process is proven absent or the lease expires, including when
process inspection remains uncertain. Status requests and build admission apply
the same recovery rule. Cancellation and drain errors attempt an owner-validated
release and verify the resulting state. If the client or daemon crashes, a
replacement daemon uses a fresh incarnation; old release requests cannot reopen
a new owner's barrier.

To request safe recovery and verify that builds can be admitted again:

```bash
rch daemon admission recover
rch daemon admission recover --json
```

Recovery targets the exact observed incarnation and owner token. The daemon
refuses to steal a live, unexpired maintenance lease, and the CLI checks a fresh
snapshot before reporting admission open. A new concurrent maintenance owner,
an unreadable response, a durable ownership failure, or committed shutdown makes
recovery return an error instead of claiming success. There is no unfenced
administrative release or `--force` recovery option.

If `ownership_failed` is true, inspect `ownership_error` and the daemon logs,
then repair the reported storage problem. The fault is latched for that daemon's
entire lifetime: repair alone, maintenance recovery, and the maintenance
interruption flag cannot clear it. The daemon requests shutdown after
two consecutive fault checks, which run every 30 seconds. Once shutdown begins,
the process watchdog enforces a further 30-second exit deadline. Whether a
replacement starts automatically depends on the supervisor's restart policy.
Follow the supervisor recovery procedure if it does not return with open
admission. For `shutdown_committed`, wait for exit/restart and verify the new
daemon incarnation's admission state.

Durable **job** leases have a separate conservative rule: a stale lease stops
blocking restart only when its original owner is proven absent, including a
recycled PID or old boot identity. A live wrapper still blocks restart despite
an old heartbeat; uncertain identity remains blocking. A refused or timed-out
maintenance operation releases its own admission barrier so this uncertainty
does not indefinitely prevent unrelated builds. Pre-admission wrappers waiting
for maintenance do not count as work to drain unless they retain remote or
source ownership. No lease file is deleted merely to make a restart pass.

New builds wait up to `RCH_RESTART_ADMISSION_WAIT_SECS` (default 600 seconds) for
admission after the initial status probe. Once a closed barrier is observed,
subsequent probes share the remaining wait budget, including when a daemon
stops replying. A zero value refuses after the first closed observation. A proven
no-start refusal retires the wrapper's lease without inventing a remote exit code.

### When the daemon socket filesystem is full

If the daemon keeps restarting, inspect the socket from the affected dispatcher.
An unreachable daemon can leave a stale socket even when its history is readable.

```bash
rch daemon status --json
rch status --json
rch check
```

Look for `error.context.socket_directory` and
`error.context.socket_storage_exhausted`. The latter reports `blocks`, `inodes`,
or `blocks and inodes` when the filesystem reports zero availability for a
measured resource. A failed connection alone cannot establish the cause. The
client checks the configured socket directory without writing to it.

On Linux, compare the affected directory with the path in the startup journal.

```bash
socket=$(rch config get general.socket_path --json | jq -er '.data.value')
directory=$(dirname -- "$socket")
df -h -- "$directory"
df -i -- "$directory"
journalctl --user -u rchd.service -n 40 --no-pager
```

By default, `rchd` must be able to persist a new ownership snapshot beside
the socket. A full `$XDG_RUNTIME_DIR` can prevent this even with ample space on
the project volume. If the service uses `--history-file`, inspect its directory
separately. Check quotas and the space needed for a fresh snapshot if the
journal reports a failed write despite some free space.

Restore capacity on the affected filesystem and keep large scratch jobs off
the runtime volume. Preserve the existing history, ownership snapshot, socket
and client leases. Changing the history path during an incident can strand
outstanding reservations. Follow the supervisor procedure below, then confirm
that `rch daemon admission status --json` reports open admission.

### Daemon state after a reboot

Without `--history-file`, four files sit beside the socket: `rch.history.jsonl`
(finished builds), `rch.history.ownership.json` (builds this host still owns on
workers), `rch.history.footprints.json` (measured disk growth) and
`rch.history.live_checkouts.json`. `$XDG_RUNTIME_DIR` is usually a RAM disk, so
a reboot removes them. Without that variable, as on macOS, they sit in the
user's cache folder (`~/Library/Caches/rch`), which cleanup tools empty.

A daemon that runs while the folder is removed keeps its builds, also the
waiting ones. Within about a second it binds the socket again, writes the four
files again and logs `The daemon's socket file was removed`. Commands that start
in between do not reach the daemon. Tell the cleanup tool to skip the folder.

For a socket in one of these directories or under `/run`, `rchd` also copies the
files to `<state>/daemon/<socket path with - for />/`, for example
`~/.local/state/rch/daemon/run-user-1000-rch.sock/`. `<state>` is
`RCH_STATE_HOME`, else `$XDG_STATE_HOME/rch`, else `~/.local/state/rch`. A start
puts back every file that is missing beside the socket and logs it. Builds that
were running at the reboot keep their slots until recovery settles them.

- Changed files are copied every 30 seconds, the footprints every 10 minutes,
  and all of them when the daemon stops. A power loss can cost the changes
  since the last copy.
- Requests never wait for the copies. If the state directory cannot be written,
  the daemon logs `Cannot copy daemon state to disk` once and keeps working.
- The files beside the socket win whenever they exist. An older `rchd` ignores
  the copies, so a downgrade needs no extra step while the host stays up.
- To move a file aside on purpose, stop the daemon and move both the file and
  its copy. Otherwise the next start restores it.

### Recover Through the Matching Supervisor

Use this after repairing a durable ownership storage fault, or when the daemon
cannot answer enough of the maintenance protocol to confirm a CLI restart.
An enabled `rchd.service` may serve a different socket. Match the service to the
affected daemon before changing it, and retain any available original PID,
start time, socket path, and incarnation for the recovery check.

```bash
# Inspect the configured endpoint and capture its current identity, if reachable
rch daemon status --json
rch status --json | jq '.data.daemon | {daemon, admission}'

# Inspect each possible systemd scope without changing it
systemctl --user show rchd.service -p MainPID -p ActiveState -p SubState -p Restart -p ExecStart
systemctl show rchd.service -p MainPID -p ActiveState -p SubState -p Restart -p ExecStart
```

For a reachable endpoint, the owning service's current `MainPID` must match
`data.daemon.daemon.pid` from `rch status --json`; also check its `ExecStart` and
configured socket. If the endpoint is already unreachable, use previously
recorded identity and the supervisor's process and journal evidence. A matching
service name alone does not establish ownership.

After storage repair, allow the faulted daemon's automatic shutdown to finish.
Inspect the matched unit again. If it already has a replacement PID and the
endpoint reports a new incarnation with `admission_closed: false`, recovery is
complete; preserve that replacement because it may have admitted new work.
If the matched unit has exited (`MainPID=0`, with an inactive or failed state),
start that unit and verify the endpoint:

```bash
# User-scope example; use the verified scope and service name
systemctl --user start rchd.service
rch daemon status --json
rch daemon admission status --json
```

If the original daemon remains unresponsive and you explicitly choose to
interrupt its remaining work, first recheck that the unit still owns that
original process, then stop only that matched unit with
`systemctl --user stop rchd.service`. Verify `MainPID=0` and an inactive or failed
state before the start step. For a system-scope unit, use the corresponding
system-scope commands with the required administrative permissions. A stop of
a live supervised daemon can interrupt builds; it is not a verified drain.
If a different process appeared during inspection, diagnose its admission state
before deciding whether any stop is still needed.

For launchd or another supervisor, perform the same identity and service-state
checks using that supervisor. For a manually launched daemon, observe its
original process exit through its owning terminal or launcher, then run
`rch daemon start` and verify admission. Preserve the durable job journals and
socket ownership evidence throughout recovery; do not bypass an unconfirmed
shutdown by deleting leases or unlinking the endpoint.

### Socket File Already Exists

```
Error: Address already in use
```

Inspect the configured endpoint and its service owner:

```bash
rch daemon status --json
rch daemon admission status --json
```

An unreachable socket can still belong to a live daemon. `rch daemon restart`
refuses when it cannot verify that daemon; it does not reclaim the socket.
After the matching supervisor or original launcher confirms process exit,
`rch daemon start` delegates any stale endpoint cleanup to the daemon's startup
checks. Verify open admission afterward. If startup still refuses the endpoint,
inspect its ownership and configuration using the supervisor procedure above.

### Permission Denied

```
Error: Permission denied: <socket path>
```

Inspect the resolved socket and the account that owns the corresponding service:

```bash
rch daemon status --json
rch config show --sources
rch doctor --json
```

Correct the configured endpoint, service account, or runtime-directory
permissions after identifying the actual owner. A permission error does not
prove a socket is stale. Restart does not remove foreign-owned endpoints or
take over a different user's daemon. Follow the matching supervisor procedure
if the intended service needs to stop before permissions are repaired.

### Config Parse Error

```
Error: Failed to parse config
```

**Solution:**
```bash
# Validate config
rch config validate

# Fix any errors shown
vim ~/.config/rch/config.toml

# Then restart
rch daemon start
```

### Workers Config Not Found

```
Warning: No workers configured
```

**Solution:**
```bash
# Create workers config
rch workers discover --add

# Or manually create
vim ~/.config/rch/workers.toml
```

## Health Checks After Restart

```bash
# 1. Verify daemon is running and admission is open
rch daemon status
rch daemon admission status --json

# 2. Check worker connectivity
rch workers probe --all

# 3. Verify the daemon API is responding (resolves the socket path for you)
rch --json daemon status | jq

# 4. Test a build end-to-end
rch self-test --all
```

## Automated Restart (systemd)

For production setups, use systemd to manage the daemon:

```bash
# Create service file
cat > ~/.config/systemd/user/rchd.service << 'EOF'
[Unit]
Description=RCH Daemon
After=network.target

[Service]
Type=simple
ExecStart=%h/.local/bin/rchd
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF

# Enable and start
systemctl --user daemon-reload
systemctl --user enable rchd
systemctl --user start rchd

# Routine restart uses the maintenance fence and drains active work
rch daemon restart --drain

# View logs
journalctl --user -u rchd -f
```

## State Preservation

On restart:

- The daemon gets a new incarnation; credentials from earlier maintenance cannot control it.
- Worker health states reset to "unknown" (re-probed on first use)
- Circuit breakers reset to "closed"
- `rch workers disable` and `rch workers drain` still hold until `rch workers enable`. rchd 2.1.52
  and older forget a plain drain: drain the worker again after such a daemon has restarted.
- Build history is preserved (if persisted)
- Builds in flight. `--drain` waits for them, `--handoff` restarts under them and reports what became
  of each, `--force` restarts without looking.
- Durable ownership and client job leases remain evidence for outstanding work and recovery. Inspect `rch jobs` after an interrupted operation; do not delete that evidence to make a restart pass.
