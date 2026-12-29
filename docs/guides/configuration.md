# Configuration Guide

This guide consolidates how RCH configuration works, where files live, and how
values are resolved when multiple layers exist.

## Overview

RCH has three primary configuration surfaces:

1. **Hook/CLI config** (`config.toml`) for interception, transfer, and circuit
   breaker behavior.
2. **Worker definitions** (`workers.toml`) for daemon-managed worker inventory.
3. **Daemon settings** (`daemon.toml`) for health checks, SSH pooling, the
   build queue, worker cache cleanup, project lanes and the daemon's log level.

These belong to the machine that sends the builds. A worker has one optional
file of its own, `worker.toml`, which limits
[the slots it lends](workers.md#lending-fewer-slots-than-the-machine-has).

## Precedence (Hook/CLI Config)

For `rch` (the hook/CLI), the effective configuration is resolved in this order
(lowest to highest):

1. Built-in defaults
2. User config: `~/.config/rch/config.toml`
3. Project config: `.rch/config.toml`
4. Environment variables (RCH_*)
5. Command-line flags (when a command supports them)

Tip: use `rch config show --sources` to see where each value came from.

There are no other layers. `RCH_PROFILE` and `.env` / `.rch.env` files are not
read, and nothing in RCH loads them. Verify your effective values with
`rch config show --sources`.

## Hook/CLI Config File (`config.toml`)

Location:
- User: `~/.config/rch/config.toml`
- Project: `.rch/config.toml`

Sections and fields:

### `[general]`
- `enabled` (bool, default `true`) — Master on/off switch for the hook.
- `log_level` (string, default `"info"`) — `trace|debug|info|warn|error`.
- `socket_path` (string, default `"$XDG_RUNTIME_DIR/rch.sock"` if set, otherwise
  `"~/.cache/rch/rch.sock"`; falls back to `"/tmp/rch.sock"`) — Unix socket path
  used to communicate with the daemon.

### `[timeouts]`

- `scale` (number, default `1.0`, inclusive range `1.0..=10.0`) — Multiplies
  bounded slow-path control deadlines for healthy workers whose SSH, filesystem
  scans and locks take longer under load. Both integer and fractional TOML
  values are accepted. `RCH_TIMING_SCALE` overrides the file setting. Empty,
  malformed, non-finite and out-of-range values are errors rather than silently
  falling back to a different policy.

```toml
[timeouts]
scale = 2.5
```

The client resolves defaults, user TOML, project TOML and the environment in that
order. An explicit project `scale = 1` resets a larger user value. The on-disk
configuration cache stores only the file layers; each invocation reapplies the
current environment. The client explicitly exports its validated value to
embedded remote helpers, so workers need no environment setup for that job.

The daemon resolves its own user `config.toml` and `RCH_TIMING_SCALE` at startup,
including starts without a configuration file. Restart `rchd` after changing
its timing policy. A project setting or a variable supplied only to `rch exec`
affects that invocation, not the daemon already running in another process.
To use one fleet policy for both, set it in the user configuration and restart
the daemon, or provide the variable to both processes.

Health monitoring and recovery of recorded workers share the same scaled
`worker_timeout_secs` allowance. SSH connection-pool reuse checks also use the
scale. Toolchain and capability checks keep their original elapsed deadline
through connection setup, lock waits and publication. A late or cancelled
capability check retains the previous complete snapshot; it cannot advertise
new capacity or reset that snapshot's age. A late toolchain verdict cannot
refresh a cached worker exclusion.

Periodic and on-demand telemetry retain their original collection deadline
through SSH and publication. A periodic poll commits its sample and clears
command-failure evidence together after checking the worker's endpoint and
administrative generation. On-demand publication preserves its existing
circuit behavior. Waiting for a busy telemetry cache cannot give an old sample
a new freshness window or clear a failure after the probe deadline. If a timely
remote sample cannot be published locally, the poll leaves existing evidence
unchanged instead of recording a worker command failure. Exhausted remote
polls have a fixed one-second local window to record failure; that window starts
at the remote deadline, permits no more SSH work and cannot overwrite a newer
successful observation.

Cancellation uses one overall deadline starting before recovery admission.
Connection inspection, the remote stop attempt and local settlement consume
that same allowance. Historical recovery checks also retain that deadline while
waiting to publish transport evidence. Queued publication consumes the proof's
lifetime; when a down endpoint recovers, its next probe remains due at the
proof's original expiry. A response at or after expiry remains unconfirmed; the
existing process identity, exact receipt and reservation-retention rules still
apply. A timely remote confirmation stays
recorded if later local settlement expires, while incomplete overall
cancellation retains ownership. Durable completion and fallback disk receipts
both use the scaled ten-second read allowance and terminate their owned local
transport on timeout.

The disk monitor's mandatory completion acknowledgment uses the existing scaled
heartbeat allowance when its pipe is full. The guardian also drains queued
heartbeats before accepting that acknowledgment and normal supervisor exit.
Parent loss, cancellation, abnormal exit and uncertain delivery still stop the
owned process group.

Automatic recovery of a dead client's lease scales its five-minute control
allowance and retains a fixed thirty seconds of local exit slack, within the
one-hour cap. Admission, historical transport verification, SSH inspection,
the recovery client and final journal confirmation consume one original
deadline. The child receives the daemon's resolved timing scale and a
whole-second timeout derived from the remaining allowance; the parent enforces
the exact elapsed boundary. Readiness scans also bound queued lock waits while
retaining candidates and their ownership for a later scan. These limits govern
recovery control work and do not change compiler or test lifetimes.

Worker-side source namespace location and cancellation settlement share one
five-second lock-admission budget multiplied by the transported scale. Current
and legacy activity and metadata locks consume that same original window;
waiting for the next lock does not renew it. A lock becoming free at or after
the deadline cannot admit a registry transaction. The enclosing metadata
guardian keeps its separate scaled fifteen-second program limit. Expiry
retains the cancellation obligation and grants no source or slot release.

Recovery of temporarily bypassed workers keeps one captured allowance across
its concurrency queue, admission, SSH setup, capability probes and optional
canary. Telemetry retains its original, unscaled freshness limit through local
publication and the canary; a longer control allowance cannot make an old
sample current. An exhausted remote phase has a fixed one-second allowance for
local failure bookkeeping, with no further SSH work.

Full worker rejoin stages the durable record removal before the final evidence
check and acquires all live eligibility and circuit guards before committing.
Expired or cancelled queued work retains quarantine. The final check uses the
original deadline, telemetry expiry, endpoint and administrative authority.
Once the atomic replacement commits under valid evidence, its outcome remains
explicit even if the directory flush takes longer; unconfirmed durability
retains the live quarantine for a later recovery attempt.

Newly durable, owner-validated job completion requests a fresh probe of the
saved worker endpoint when recovery is waiting on backoff. The hint bounds
queued local waits to one second; an admitted durable schedule write finishes
synchronously. It preserves administrative disable/drain intent, quarantine,
failure counters, active probes, and the spacing between successful recovery
probes. Duplicate completion acknowledgments do not renew the hint. Returning
slots supplies no health evidence: normal probes and any required canary must
still pass before the worker can accept builds again.

The affected operations are worker toolchain/capability/telemetry probes,
embedded disk-monitor admission and heartbeat observations, source-namespace
control, cancellation observation and settlement, and completion-receipt
retries. Their enclosing transport budgets must allow the same scaled work.
Retry windows remain bounded by elapsed time. The shared duration policy caps
each scaled control budget at one hour, even at scale 1.0; oversized configured
base budgets and multiplication overflow cannot create an unbounded deadline.
Fractional values remain fractional inside the control deadlines. OpenSSH's
integer-only `ConnectTimeout` rounds upward: a five-second connection budget
at scale `2.5` becomes `12.5s` internally and `13s` in the SSH argument.
The enclosing elapsed deadline still applies; rounding the transport argument
does not grant extra time to publish a result.

The scale does not change compiler/test lifetimes, signal-escalation grace,
queue limits, periodic polling cadence, worker-exclusion cooldowns, resource or
disk thresholds, or process-ownership evidence. A larger deadline cannot
authorize a signal, declare an unknown process dead, bypass disk admission or
release a reservation without its existing confirmation. Source acquisition,
source release, completion receipts and telemetry reject evidence arriving at
or after their elapsed deadline. An incomplete ownership acknowledgment remains
a failure even when the transport exits successfully.

Scope binding and launch admission may retry an unknown observation while their
original deadline is open. They recheck cancellation and process identity and
keep the execution gate closed until positive evidence is available. Retries
refuse a stopped or backward-moving observation clock. Cancellation settlement
also stays bounded and retains the process record when cleanup is unconfirmed.

Use `rch config set timeouts.scale 2.5`, `get`, `reset`,
`show --sources`, `diff` or `export` to manage and inspect this setting.

### `[compilation]`
- `confidence_threshold` (float, default `0.85`) — Minimum classifier confidence
  to intercept a command.
- `min_local_time_ms` (u64, default `2000`) — Skip interception if the estimated
  local runtime is shorter than this. Uses timing history from past builds.
- `remote_speedup_threshold` (float, default `1.2`) — Minimum predicted speedup
  ratio (local/remote) required for offloading. Set to `1.0` to always offload
  when other criteria are met. Set higher (e.g., `1.5`) to only offload builds
  predicted to be significantly faster remotely.
- `cargo_run_local` (bool, default `false`, after v2.1.51) — Keep `cargo run` on
  this machine, for a program that needs its terminal, ports, sockets or local
  files. `cargo build`, `check`, `clippy` and `test` still go to a worker. Set it
  with `rch config set compilation.cargo_run_local true`, or under
  `[compilation]` in a project's `.rch/config.toml`, which outranks the user's
  file.
  - The hook, `rch exec` and the cargo shim follow it. Like `force_local`, it
    outranks `RCH_REQUIRE_REMOTE=1` from the environment or the shim. It also
    outranks `force_remote`.
  - Cargo then compiles the program here too. Cargo commands that the program
    starts itself, as an `xtask` does, also run here.
  - To send one such run to a worker, ask for it with the command:
    `rch exec --require-remote -- cargo run -p xtask`.
- `remote_test_threads` (`"slots"`, `"off"`, or a positive integer; default
  `"slots"`) — Supplies a default concurrency for remote Rust test harnesses.
  `"slots"` uses the actual positive CPU grant for this attempt, including a
  retry on a different worker. A fixed integer uses the smaller of that value
  and the grant. `"off"` leaves the harness default unchanged. Missing or zero
  grants also leave it unchanged. This setting is separate from Cargo build
  parallelism: `cargo test` receives `RUST_TEST_THREADS`, `cargo nextest` receives
  `NEXTEST_TEST_THREADS`, and generic remote jobs receive both for child runners.
  Other command kinds and Windows workers receive neither default.
  Existing nonempty worker-session values, inline environment assignments, and
  explicit runner flags such as `--test-threads` retain precedence. Commands and
  arguments are unchanged. This is a default for cooperating test harnesses,
  not kernel CPU enforcement, and explicit overrides may exceed the grant.
  Nextest gives `NEXTEST_TEST_THREADS` precedence over a profile's `test-threads`
  setting; use `"off"` to retain a profile-only concurrency choice, or supply
  the runner flag explicitly.
  Manage it with `rch config set compilation.remote_test_threads slots`, `get`,
  `reset`, `show --sources`, `diff`, or `export`. The environment override is
  `RCH_REMOTE_TEST_THREADS` with the same spellings.

### `[transfer]`
- `compression_level` (u32, default `3`) — zstd compression level.
- `exclude_patterns` (list) — Patterns excluded from source upload. Defaults include:
  `target/`, `.git/`, `node_modules/`, common build caches, and
  coverage output. Use `rch config show` to see the full effective list. These
  patterns do not filter artifact downloads.
- `cargo_retrieval_exclude_dirs` (list, default `[]`) — Literal directories
  relative to the Cargo target root that stay on the worker, for example
  `debug/.wrapper-shims` or `aarch64-unknown-linux-gnu/release/.wrapper-shims`.
  These add to built-in cache exclusions and never inherit upload exclusions.
  Use the actual directory name for a custom profile. No globs, absolute paths,
  empty, `.` or `..` components, trailing slashes, backslashes, colons, control
  characters or leading/trailing whitespace are accepted. Interior spaces and
  Unicode are supported. The limit is 128 directories, each at most 4096 bytes.
  A project list replaces the user list; `[]` clears it. Use `rch config get`,
  `set`, `reset`, `show --sources`, `diff` or `export --format json` to inspect
  and manage this setting.
  Successful `cargo build`, ordinary `cargo zigbuild`, and `test/bench --no-run`
  delivery requires durable POSIX execution and a complete Cargo output receipt;
  rules overlapping required executables, libraries, sidecars or priority
  includes refuse delivery.
  Full builds use human output; explicit Cargo JSON remains limited to the
  existing named-executable contract for ordinary Cargo commands when its
  evidence permits. Zigbuild requires the default message format. An explicit
  `--target universal2-apple-darwin` is refused for this opt-in policy.
  Unsupported command/format combinations refuse before remote execution.
  Streaming check, clippy, running tests, native outputs and explicit result
  directories are unaffected. See
  [Cargo target exclusions](../recovery-artifact-selection.md#cargo-target-exclusions)
  for the supported command grammar and immutable recovery behavior.
- `ssh_server_alive_interval_secs` (u64, optional) — Build connections default to
  15 seconds. A positive value sets OpenSSH's `ServerAliveInterval` in seconds.
  Set `0` to let OpenSSH use the worker host's own keepalive setting, including
  on a shared connection.
- `ssh_control_persist_secs` (u64, optional) — How a dispatch to a Unix worker
  shares one SSH connection among its preparation, transfers, execution and
  cleanup. A dispatch runs about nine short SSH commands, and each one that
  opens its own connection pays for a full handshake.
  - Unset: the dispatch opens one connection while it prepares locally and
    closes it when it ends. If the connection is not open yet, breaks, or the
    worker's `MaxSessions` turns a command away, that command connects by
    itself, so sharing never decides whether a build can run.
  - A positive value also lets the dispatch borrow the daemon's pooled
    connection, which saves the remaining handshake. This needs daemon connection
    pooling with the same keepalive and idle settings. Only one dispatch borrows a
    worker's connection at a time; the others open their own. Commands never
    connect by themselves in this mode: if the connection is lost, for example
    because `rchd` restarts, the build is kept for recovery and never run again.
  - `0`: every command opens its own connection. Windows workers and automatic
    recovery always work this way.

  The SSH process of a shared connection ends with the `rch` process that owns
  it. No detached ControlPersist process is left behind.

  Use `rch config get --sources transfer.ssh_control_persist_secs` and
  `rch config get --sources transfer.ssh_server_alive_interval_secs` to check
  the active settings. An unset value appears as `(none)` in `get` and `null`
  in `rch --json config show`. To disable sharing for one invocation, set
  `RCH_SSH_CONTROL_PERSIST_SECS=0` for that command. For a persistent user
  setting, use `rch config set transfer.ssh_control_persist_secs 0`.
  `rch config reset transfer.ssh_control_persist_secs` removes the user override.
  Project and environment settings still take precedence.
- `sync_timeout_ms` (u64, optional; `1000..=3600000`) — Per-attempt timeout for
  uploading source to the worker. When unset, RCH uses a payload-aware default:
  30 seconds plus four seconds per MiB (256 KiB/s, or a slower `bwlimit_kbps`),
  and at least 30 seconds more than the silence limit below, capped at one hour.
  A small upload that goes quiet is therefore retried on another worker instead
  of failing the build. Up to version 2.1.48 it was one second per MiB, and up
  to 2.1.53 a small upload could get less time than the silence limit. Each retry
  receives this full timeout and resumes the same partial
  immutable-base upload. This setting does not affect remote Cargo execution or
  artifact-return timeouts.
- `source_sync_silence_timeout_secs` (u64, default `120`) — Abort a source sync
  after this many seconds with no rsync output at all (no progress refresh,
  stats, or itemized line). This detects a dead channel or wedged rsync far
  faster than the wall-clock `sync_timeout_ms` cap, while a large but
  progressing transfer is never affected: every `--info=progress2` refresh
  counts as forward progress. On a stall, the hook releases the worker's
  reservation and retries the build on another admissible worker. `0` disables
  silence detection.
- `rsync_bin` (string, optional) — Explicit rsync binary for every local
  transfer. Unset (the default) lets RCH resolve one: the `PATH` rsync when it
  is rsync 3.1 or newer, otherwise a modern rsync from
  `/opt/homebrew/bin`, `/usr/local/bin`, or `/opt/local/bin`, otherwise the
  `PATH` binary driven with an openrsync/rsync 2.6.9-compatible flag set (no
  `--info=*`, zlib instead of zstd, no `--append-verify`; the zero-build-output
  detector fails open). `~` is expanded and a bare name is looked up on `PATH`.
  The `RCH_RSYNC_BIN` environment variable overrides this setting. `rch doctor`
  shows the resolved binary and flavour.

### `[remediation.pooled_target]` — worker target sweep

`rchd` can sweep its Linux and macOS workers for idle target directories and
**delete** them. This is off by default. Preview what the workers hold with
`rch gc` before turning it on. Each dispatcher sweeps all of its workers, so one
dispatcher with the sweep on is enough for others that share them. Restart `rchd`
after a change.

```toml
[remediation.pooled_target]
reaper_enabled = true
reaper_interval_mins = 120       # default
reaper_idle_hours = 12           # per-job directories
reaper_pooled_idle_hours = 168   # reused directories, 7 days
```

On a worker short of space the sweep also evicts target directories idle for an
hour, oldest first, until the higher of two lines is reached:

- the free-space ratio below which the worker gets no builds;
- the room for one large build (a 30 GiB budget) beside the space that running
  builds have reserved. The sweep evicts for this line only if the idle directories can
  make that much room. Otherwise it keeps them, and the daemon log says how far
  they reached (`Room for another build: avail_kb=… want_kb=… reach_kb=…`).

It never takes a directory that a process has open, a running build claims or a
keep marker covers.

The sweep also removes entries in the `.rch-tmp` folders of all projects that
nothing has changed for 24 hours. `rch gc --scratch` previews them.

For the lifetime of the surrounding project directory, see
[Source mirror retention](#source-mirror-retention).

### `[circuit]`

- `failure_threshold` (u32, default `3`; alias `down_after_failures`) — Consecutive failures to open; consecutive connection failures also mark the worker temporarily offline.
- `success_threshold` (u32, default `2`) — Consecutive successes to close.
- `error_rate_threshold` (float, default `0.5`) — Error rate to open in window.
- `window_secs` (u64, default `60`) — Rolling error window size.
- `open_cooldown_secs` (u64, default `30`) — Cooldown before half-open.
- `half_open_max_probes` (u32, default `1`) — Concurrent probes allowed.
- `command_failure_threshold` (u32, default `2`) — Consecutive remote command failures to open, tracked separately from connection failures.
- `open_cooldown_max_secs` (u64, default `480`) — Maximum exponential circuit cooldown after repeated reopens, never less than `open_cooldown_secs`.
- `recovery_probe_interval_secs` (u64, default `300`) — Minimum interval between single bounded SSH attempts while offline. A larger `open_cooldown_secs` also applies. One attempt per outage may come earlier: when a worker that went offline at about the same time connects again. Other background polling waits for recovery; the first successful recovery probe restores transport availability.

These settings support `rch config set`, `get`, `reset`, `show --sources`, and `diff`.
The failure threshold and recovery probe interval must be positive. Restart
`rchd` after changing daemon circuit settings. `rch workers disable <id>`
suppresses connections until an explicit enable; the administrative state is
durable across daemon restarts.

Example:

```toml
[general]
enabled = true
log_level = "info"
socket_path = "~/.cache/rch/rch.sock"

[compilation]
confidence_threshold = 0.85
min_local_time_ms = 2000
remote_speedup_threshold = 1.2
remote_test_threads = "slots"

[transfer]
compression_level = 3
exclude_patterns = ["target/", "node_modules/"]
# Optional worker-private directories relative to the Cargo target root.
# cargo_retrieval_exclude_dirs = ["debug/.wrapper-shims", "debug/.kache-build-script-shims"]
ssh_server_alive_interval_secs = 30
ssh_control_persist_secs = 60

[circuit]
failure_threshold = 3
success_threshold = 2
error_rate_threshold = 0.5
window_secs = 60
open_cooldown_secs = 30
half_open_max_probes = 1
command_failure_threshold = 2
open_cooldown_max_secs = 480
recovery_probe_interval_secs = 300
```

### `[path_topology]`
- `canonical_root` (string, optional, default `"/data/projects"`) — Canonical
  project root directory. Override this on systems where `/data/projects` is
  unavailable (e.g., macOS with SIP).
- `alias_root` (string, optional, default `"/dp"`) — Symlink alias root that
  points at the canonical root.

Environment variable overrides:
- `RCH_CANONICAL_PROJECT_ROOT`
- `RCH_ALIAS_PROJECT_ROOT`

A build outside the canonical root (a scratch clone, an exported tree on
another volume) is still offloaded when `RCH_CANONICAL_PROJECT_ROOT` is not
set. `rch exec`, `rch diagnose` and `rch admit` treat the parent of its
project as the root, as if that variable named it: the project is its git
top level, or without one the directory of its outermost `Cargo.toml`.
Workers keep such mirrors under `<remote_base>/offroot/<hash>`. The build
runs locally when no project marker is found, or when that root would be
`/`, your home directory, or a directory that contains your home directory
or the canonical root.

Example (macOS):

```toml
[path_topology]
canonical_root = "/Users/me/Projects"
alias_root = "/Users/me/p"
```

#### Worker compatibility and permanent namespace refusals

For ordinary source mirrors, each selected worker must resolve the configured
canonical and alias roots to **the same physical directory**. The worker may
use a different symlink layout: both roots can be symlinks to one directory.
However, `/dp -> /data/projects` and a separate real `/Users/me/Projects`
directory are incompatible with a request for `/Users/me/Projects` plus `/dp`.
The initializer refuses that mapping before taking source authority or copying
sources. It never replaces an existing alias or merges distinct source trees.

A confirmed `RCH_SOURCE_TOPOLOGY_INCOMPATIBLE` refusal is permanent for that
worker endpoint and requested mapping. After acknowledging the failed
reservation, `rch exec` may select a different eligible worker within the
caller's requested worker set. A pinned incompatible worker, or a pool containing
only workers known to reject that mapping, exits **1**, including when
`RCH_REQUIRE_REMOTE=1`. It does not exit 103 or execute the command locally.
JSON reports `outcome: "refused"`,
`fallback_reason: "source_topology_incompatible"`, and the stable error marker;
the initialization failure identifies the worker and the configured/physical
paths. No compiler exit is invented for a command that never started.

These confirmed preflight refusals do not spend the execution retry budget
(`RCH_MAX_REMOTE_ATTEMPTS`, default `3`). Each rejected worker is excluded from
the invocation, so relocation remains bounded by the eligible worker set.
Actual execution and other pipeline failures still consume attempts. When they
are used up although the build has not started on the last worker, `rch exec`
tries up to five more times. This holds when that worker had no free CPU slots
or disk space, was too slow to prepare or check the source folder, had it in use
by another build, or lost the connection during the upload. An upload that stalls
gets no extra try. Each extra try may upload the source once more and wait in
the queue again. There are none with `RCH_QUEUE_WHEN_BUSY=0`, or with
`RCH_MAX_REMOTE_ATTEMPTS` below `3`. A command with `--source-content-receipt`
has the same tries, but only after an incompatible source topology or one of the
causes above. Any other failure ends it, for example an upload that stalls. A
command that may have run is never repeated, not even on another worker.

The daemon saves namespace-initialization refusals across restarts. It excludes only the
recorded endpoint/mapping pair: another worker, or a different compatible mapping
on the same worker, remains eligible. Last-success affinity cannot override this
exclusion. Isolated overlays, source-content receipt jobs, and off-root staging
use their staging namespace as the placement key. A transient overlapping source
owner remains separately classified and may still produce retryable exit 103.
If another compatible worker is temporarily busy, the normal capacity retry
policy still applies to that worker.

The admitted reservation records the exact requested roots. A refusal report
cannot exclude a different mapping, and final admission checks the saved
exclusions again in case another attempt reported a conflict during selection.
Jobs admitted before this scope was recorded can complete normally; their late
reports do not create new exclusions for unproven mappings.

If startup quarantines contradictory ownership records, it preserves every
independently validated topology exclusion and archives the original snapshot
before replacing it. If the snapshot is truncated, malformed, or has invalid
topology records, startup retains the original file and stops with its path and
repair instructions. An unreadable snapshot cannot establish that no permanent
exclusions existed. Restore a valid ownership snapshot instead of deleting it to
make an incompatible worker eligible again.

Worker capability reports also identify the roots they actually checked. A
confirmed physical conflict for those exact roots can prevent selection before
namespace initialization. A probe for different roots cannot prove the requested
mapping incompatible; namespace initialization still validates it before source
authority is acquired. Missing paths and failed probes are not classified as
confirmed physical conflicts. These capability observations are updated by the
worker probe; they cannot clear a saved namespace-initialization refusal.

Inspect the exact refusals with:

```bash
rch workers list --json
rch workers capabilities --json
rch status --workers --json
```

Each affected worker exposes `source_topology_mismatches` with its requested
mapping and diagnostic detail. To continue immediately, select a compatible
worker, for example `rch exec --worker compatible-builder -- cargo check`, or
remove an unnecessary pin so RCH can select an eligible peer. To restore an
excluded mapping, have the operator reconcile its physical layout safely after
checking existing source owners and the contents of both trees. Do not replace
an existing alias, remove a real directory, or change dispatcher topology merely
to suppress the refusal. Once the mapping actually resolves to one directory:

```bash
rch workers capabilities --refresh
```

Refresh performs a read-only check of saved namespace refusals. Only a complete,
successful check of the exact mapping and current endpoint clears the saved exclusion;
failed probes, ordinary healthy-worker reports, elapsed time, and daemon restarts
do not clear it. Refresh does not create directories, replace links, or release
source ownership. Existing ownership and execution-recovery uncertainty always
retain their stricter no-replay rules.

### `[api]` — daemon status API over the tailnet

`rchd`'s rich state (`/status`, `/workers/capabilities`) lives on a `0600` Unix
socket that only the local user can read. This section serves the same JSON on
a TCP listener so agents and the fleet dashboard on *other* machines can ask a
dispatcher "why are you local-only right now?" without ssh. It is designed for
a Tailscale tailnet and is **off** unless `bind` is set.

- `bind` (string, default `""` = off) — `"tailscale"` resolves this machine's
  Tailscale IPv4 at daemon start (port 9101); `"tailscale:PORT"`, `"IP:PORT"`
  or `"[v6]:PORT"` are taken literally. The address must be loopback or inside
  Tailscale's ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`); anything else is
  refused at startup — the payload carries worker hosts and IPs.
- `token` (string, optional) — bearer token required on `/status`,
  `/workers/capabilities`, `/workers/config`,
  `/repo-convergence/status[?worker=<id>]`. Sent as
  `Authorization: Bearer <token>` or `X-Rch-Token: <token>`.
- `token_file` (string, optional) — file holding the token (trimmed, `~`
  expanded). Wins over `token`. Keep it `0600`.
- `no_token` (bool, default `false`) — serve the status routes with no token.
  Honoured only when no token is configured and must be set explicitly, so an
  empty token is never an accidental open door.
- `allow_any_addr` (bool, default `false`) — permit a bind outside loopback and
  the Tailscale ranges. You almost never want this.

`/health`, `/ready`, `/metrics` and `/budget` are served on the same listener
without a token, exactly as on loopback `:9100`. A bad `[api]` section is
logged with its fix and the daemon keeps running without the API — a dashboard
knob must never stop builds. CLI overrides: `rchd --api-bind`,
`rchd --api-token-file`. Set from the CLI:

```bash
head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=' > ~/.config/rch/api.token
chmod 600 ~/.config/rch/api.token
rch config set api.bind tailscale
rch config set api.token_file ~/.config/rch/api.token
# then restart rchd; verify from another tailnet box:
curl -H "Authorization: Bearer $(cat ~/.config/rch/api.token)" http://100.x.y.z:9101/status | jq .daemon
```

### `[dashboard]`
- `url` (string, optional) — where the fleet dashboard is served, e.g.
  `https://rch-fleet.vercel.app`. `rch web` opens it (`--url` and
  `RCH_DASHBOARD_URL` override). Agents use `<url>/api/fleet?view=help`.

## Workers Config (`workers.toml`)

Location: `~/.config/rch/workers.toml`

Each worker entry:
- `id` (string, required) — Unique identifier.
- `host` (string, required) — Hostname or IP.
- `user` (string, default `"ubuntu"`) — SSH user.
- `identity_file` (string, default `"~/.ssh/id_rsa"`) — SSH key path.
- `total_slots` (u32, default `8`) — CPU slots available.
- `priority` (u32, default `100`) — Higher = preferred.
- `tags` (list, default `[]`) — Descriptive labels; worker selection ignores
  them. Use `os`, `tools` or `priority` to affect selection (see
  [Worker Selection](../extending/custom-worker-selection.md)).
- `tools` (list, default `[]`) — Verified named tool probes; see below.
- `enabled` (bool, default `true`) — Skip worker if false.

Example:

```toml
[[workers]]
id = "worker-1"
host = "203.0.113.20"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 16
priority = 100
tags = ["ssd", "fast"]
enabled = true
tools = [
  { name = "clang",  command = ["clang", "--version"] },
  { name = "ld.lld", command = ["/usr/bin/ld.lld", "--version"] },
]
```

### `tools` — verified named tool probes

Each entry declares a **fixed argv** that the worker runs as its configured
user. The probe is judged by **exit status alone** — zero means present,
anything else (missing binary, error exit, signal) means absent — and its
output is discarded so a chatty tool cannot corrupt the fact stream.

- `name` (string, required) — ASCII letters, digits, `-`, `_`, `.` or `+`.
  Anything else (a space, an `=`, a control character) is **refused when the
  config loads**: such a name could not survive the probe's `RCH_FACT
  tool=<name>` format and would be read back as a different name, which is a
  silent capability lie rather than a loud config error.
- `command` (list of strings, required, non-empty) — the exact argv. It is
  never caller-supplied; RCH exposes no general remote-shell probe API,
  because a caller that could ask a worker to run an arbitrary command "to
  check for a tool" would be a remote execution primitive wearing a
  capability-probe hat.

Results appear in `rch workers capabilities --refresh` under **Named tools**,
split into `verified:` and `failed:`. The split matters: a worker that
declared a tool whose probe fails is broken, while a name nothing declared is
usually a typo or a fleet that was never configured for it.

Declaring no `tools` sends the worker the byte-identical capability command it
has always received, so adding probes to one worker cannot disturb the rest of
a fleet — including workers still running an older `rch-wkr`.

Jobs require them with `rch exec --job --require-tool NAME`, or per project:

```toml
# .rch/config.toml or ~/.config/rch/config.toml
[jobs]
required_tools = ["clang"]
```

Project defaults add to `--require-tool` in **job mode only**. Explicit
`--require-tool NAME` also applies to normal compilations without bypassing
their classifier or Rust target/toolchain requirements. Required tools demand
strict remote execution; forced-local or disabled configuration refuses them.
Both client and daemon need the verified-tools endpoint; older daemons reject
it before worker reservation instead of ignoring the requirement.

A required tool no worker has verified admits no
worker at all; selection reports
`capability_missing:tool:<name>:probe_failed` or `...:not_declared`.

`required_tools` and `--require-tool` (alias `--require-toolchain`) also take
exact runtime versions, `node@MAJOR.MINOR.PATCH` and `bun@MAJOR.MINOR.PATCH`
(for example `required_tools = ["node@22.11.0"]`). They match the version in
the worker's reported capabilities exactly; ranges, partial versions and
aliases are refused, and a mismatch reports
`capability_missing:runtime_version:node:required=<v>:observed=<v>`. Rust has
no such form: pin it with an exact `rust-toolchain.toml` channel, which RCH
preflights on the worker (`rustup run <toolchain> rustc --version`) before
selecting it.
These cached presence probes do not identify the actual compiler or SDK bytes
used in a particular build. `rch admit --require-tool NAME -- <command>` is a
static requirement preview, not live worker or release qualification.

## Daemon Config (`daemon.toml`)

Location: `~/.config/rch/daemon.toml`

Fields:
- `health_check_interval_secs` (default `30`) — Health check cadence.
- `worker_timeout_secs` (default `10`) — Mark worker unreachable after timeout.
- `connection_pooling` (default `true`) — Reuse SSH connections.
- `log_level` (default `"info"`) — the daemon's base log level, read at
  startup: `trace|debug|info|warn|error|off`. `RCH_LOG_LEVEL`, `rchd --verbose`
  (debug) and `RUST_LOG` (a full filter) override it. Any other value is
  ignored with a warning and the daemon logs at `info`.
- `[project_lanes]` (default empty) — how many builds of one project a worker
  may run at once, keyed by worker id. Without it, a worker runs at most one
  build per project, because builds share the worker's mirror of the project.
  Lane `k > 0` syncs into its own mirror, `<root>.rch-lane-<k>`, with its own
  source lock and target dir. Each lane costs a full extra mirror on disk, so
  give lanes only to workers with the disk, cores and slots for them.
  Values are clamped to 1-8, and changes take effect after a daemon restart:

  ```toml
  [project_lanes]
  hz3 = 2
  hz4 = 2
  ```

Parsed for compatibility but not read, so setting them changes nothing:
- `socket_path` — `rchd` listens where `rch` connects: `rchd --socket`, else
  `RCH_SOCKET_PATH` (alias `RCH_DAEMON_SOCKET`), else `[general] socket_path`
  in `config.toml`. Set the socket there so the hook and the daemon agree.
- `max_jobs_per_slot` — admission is one reservation per slot.

### Source mirror retention

**Operators manage retirement of ordinary project mirrors** under
`[path_topology] canonical_root` (default `/data/projects`). RCH has no
expiry timer for these directories. Renaming or removing a project on one
dispatcher leaves its worker mirror in place. Another dispatcher may still
use it, and the directory may contain work that exists only on that worker.
Check ownership and active use with the worker's operator before retiring it.

| What occupies the space | Which settings apply |
|---|---|
| Cargo targets inside a mirror or under `store_base` | The idle windows and `reaper_max_cache_gb` in `[remediation.pooled_target]` apply to targets. The enclosing project remains. |
| Worker Cargo caches named `rch-cargo-cache-*` | `gc_cargo_cache_idle_days` controls when `rch gc` may collect a whole cache that no job uses. Cargo itself trims a cache in use, see below. |
| Staged source trees, including `offroot/<hash>/<project>` | The separate `[cache_cleanup]` section of `daemon.toml` controls the staging sweep. |

Cargo trims its cache during a build, at most once a day and only while no other
build holds the cache. Builds in a worker's shared cache tell it to drop unpacked
sources, Git checkouts and Git repositories that no build has used for 14 days;
Cargo's own ages are one month and three months. Only a nightly Cargo reads the
shorter ages. An `--offline` build that needs a dropped Git dependency fails
until a build with network access has fetched it again. Cargo keeps its own ages
if `registry` or `git` in the cache is a symbolic link, or if the command names
its own `CARGO_HOME`.

Adding `gc_extra_roots` expands the search for recognized runtime directories.
On Linux, cleanup leaves alone what another disk holds that is mounted inside a
searched directory. `rch gc` and the log of the daemon's target sweep name that
disk's mount point after `behind:`. If the disk is meant to be there, add the
mount point too.
The setting gives ordinary project folders no expiry. **Keep the staging root separate
from your project root.** A worker's `remote_base` takes precedence over
`cache_cleanup.remote_base` (default `/data/tmp/rch`). Keep the fallback
aligned with `[transfer] remote_base`.

Staging cleanup defaults to enabled with an hourly sweep (`interval_secs = 3600`).
Normally a staged directory becomes a candidate after 72 hours
(`max_cache_age_hours`). When disk space runs low, a scheduled sweep can
consider younger directories, oldest first. The separate early pressure
sweep keeps the source age limit.
Activity, source claims, retention checks and anything mounted in it can keep a
candidate in place.
Windows workers support inventory only.

For a read-only check, substitute the worker ID for `builder`.

```bash
rch gc --dry-run --workers builder
rch workers stale-mirror-state builder --json
```

The first command previews runtime cleanup. The second measures only
`.ntm`, `.mtdt` and `.beads-recovery` inside Linux project mirrors. An empty
report can coexist with large source trees. Neither command establishes that
a project has been abandoned.

## Environment Variables (RCH_*)

RCH uses environment variables for overrides, tooling, and testing. The list
below groups variables by intent. If you are unsure whether a variable is
applied in your version, verify with `rch config show --sources` or `rch --help`.

### Core runtime overrides (hook/CLI)
These are read by the hook configuration loader:

- `RCH_ENABLED`
- `RCH_TIMING_SCALE` (validated `[timeouts].scale` override, finite `1.0..=10.0`)
- `RCH_LOG_LEVEL`
- `RCH_SOCKET_PATH`
- `RCH_CONFIDENCE_THRESHOLD`
- `RCH_MIN_LOCAL_TIME_MS`
- `RCH_REMOTE_SPEEDUP_THRESHOLD`
- `RCH_REMOTE_TEST_THREADS` (`slots`, `off`, or a positive integer)
- `RCH_COMPRESSION_LEVEL`
- `RCH_COMPRESSION` (legacy alias for `RCH_COMPRESSION_LEVEL`)
- `RCH_SYNC_TIMEOUT_MS` (per-attempt source-upload timeout; `1000..=3600000`)
- `RCH_CANONICAL_PROJECT_ROOT`
- `RCH_ALIAS_PROJECT_ROOT`
- `RCH_TEST_SLOTS`, `RCH_CHECK_SLOTS` (`[compilation] test_slots`, `check_slots`)
- `RCH_EXTERNAL_TIMEOUT_ENABLED` (`[compilation] external_timeout_enabled`)
- `RCH_ENV_ALLOWLIST` (`[environment] allowlist`, comma-separated; replaces the configured list)
- `RCH_HOOK_STARTS_DAEMON`, `RCH_DAEMON_INSTALLS_HOOKS` (the `[self_healing]` keys of the same name;
  `0` or `false` switches one off, `RCH_NO_SELF_HEALING=1` both)
- `RCH_ALLOW_FOREIGN_ARTIFACTS` (`1` keeps programs built for another platform instead of failing with
  `RCH-E327`)
- `RCH_STALE_TARGET_REAP_HOURS` (idle hours before an abandoned per-job target folder on a worker may be
  removed; default `12`, at least `1`; also read by `rchd`)
- `RCH_NO_UPDATE_CHECK` (set to anything: no background check for a new version)

`rch config export` emits the loader-consumed names above so exported shell or
`.env` output can be sourced directly. Use `rch config show --sources` to verify
which layer supplied each value.

### CLI/daemon options (documented in `rch --help` / validators)

- `RCH_LOG_FORMAT`
- `RCH_DAEMON_SOCKET` (legacy alias for `RCH_SOCKET_PATH`; the canonical name wins when both are set)
- `RCH_DAEMON_TIMEOUT_MS` (daemon socket connect/read timeout in milliseconds, `100..=600000`, default `5000`; the select-worker wait keeps `RCH_DAEMON_RESPONSE_TIMEOUT_SECS` / `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS`)
- `RCH_TRANSFER_ZSTD_LEVEL` (legacy alias for `RCH_COMPRESSION_LEVEL`, lowest precedence)
- `RCH_WORKER` (preferred worker override)
- `RCH_WORKERS` (comma-separated preferred worker override list)
- `RCH_FLEET_WAIT_SECS` (seconds a fleet command waits for another one to finish; default `0`, fail at
  once)

SSH identities are per worker (`identity_file` in `workers.toml`); there is no
global `RCH_SSH_KEY` override.

### Integration variables
Read by the integration points described in
[Integration Points](../extending/integration-hooks.md):

- `RCH_JSON`, `RCH_OUTPUT_FORMAT` (`json` or `toon`), `TOON_DEFAULT_FORMAT`
  — machine-readable output for any command.
- `RCH_OTEL_ENABLED`, `RCH_OTEL_EXPORTER_OTLP_ENDPOINT` (falls back to
  `OTEL_EXPORTER_OTLP_ENDPOINT`), `RCH_OTEL_EXPORT_INTERVAL_SECS`,
  `OTEL_SERVICE_NAME` — OTLP metrics export.
- `RCH_SHIM_LOCAL_IDE` — set to `1` to make the cargo shim run that build
  locally. The agent hook leaves a command with `RCH_SHIM_LOCAL_IDE=1` in it alone.

RCH runs no pre-build, post-build or worker-selection scripts, so it sets no
variables for them.

### Fleet dashboard

- `RCH_DASHBOARD_URL` — the URL `rch web` opens (overrides `[dashboard] url`).

### Installer / setup helpers

- `RCH_CONFIG_DIR`
- `RCH_INSTALL_DIR`
- `RCH_NO_COLOR`
- `RCH_NO_HOOK`
- `RCH_SKIP_DOCTOR`
- `RCH_INIT_HOST`
- `RCH_VERBOSE`

### Mocking, test, and CI helpers

- `RCH_MOCK_SSH`
- `RCH_MOCK_CIRCUIT_OPEN`
- `RCH_MOCK_NO_RUSTUP`
- `RCH_MOCK_RSYNC_BYTES`
- `RCH_MOCK_RSYNC_FAIL_ARTIFACTS`
- `RCH_MOCK_RSYNC_FAIL_SYNC`
- `RCH_MOCK_RSYNC_FILES`
- `RCH_MOCK_SSH_DELAY_MS`
- `RCH_MOCK_SSH_EXIT_CODE`
- `RCH_MOCK_SSH_FAIL_CONNECT`
- `RCH_MOCK_SSH_FAIL_EXECUTE`
- `RCH_MOCK_SSH_STDERR`
- `RCH_MOCK_SSH_STDOUT`
- `RCH_MOCK_TOOLCHAIN_INSTALL_FAIL`
- `RCH_E2E_VERBOSE`
- `RCH_E2E_WORKERS_FILE`
- `RCH_E2E_WORKER_HOST`
- `RCH_E2E_WORKER_ID`
- `RCH_E2E_WORKER_KEY`
- `RCH_E2E_WORKER_SLOTS`
- `RCH_E2E_WORKER_USER`
- `RCH_CIRCUIT_FAILURE_THRESHOLD`
- `RCH_CIRCUIT_RESET_TIMEOUT_SEC`
- `RCH_PRESET`
- `RCH_BAD_BOOL`
- `RCH_TEST_`
- `RCH_TEST_1`
- `RCH_TEST_123`
- `RCH_TEST_12345`
- `RCH_TEST_99999`
- `RCH_TEST_BOOL_FALSE`
- `RCH_TEST_BOOL_TRUE`
- `RCH_TEST_LIST`
- `RCH_TEST_MARKER_UNIQUE_12345_XYZ`
- `RCH_TEST_OK`
- `RCH_TEST_OPT`
- `RCH_TEST_SRC`
- `RCH_TEST_U64`
- `RCH_TEST_U64_OOR`
- `RCH_TEST_WORKER_HOST`
- `RCH_TEST_WORKER_KEY`
- `RCH_TEST_WORKER_USER`

### Documented but not yet wired in code

Older docs and plans name these, but neither `rch` nor `rchd` reads them, so
setting one changes nothing:

- `RCH_BYPASS`, `RCH_LOCAL_ONLY` — to keep builds local, set
  `[general] force_local = true` in the project's `.rch/config.toml` (one
  project), or turn RCH off with `RCH_ENABLED=false` / `[general] enabled =
  false`. The hook, `rch exec` and the cargo shim all honor both, and both
  outrank `RCH_REQUIRE_REMOTE`.
- `RCH_PROFILE`, and `RCH_ENABLE_METRICS` / `RCH_TEST_MODE`, which its presets
  would have set: there is no profile layer.
- `RCH_DRY_RUN`
- `RCH_STREAM_MODE`
- `RCH_NO_CACHE`

## Per-Project Configuration

Use `.rch/config.toml` when you need project-specific behavior (e.g. disable
RCH for a repo or change thresholds). Only the sections above are recognized;
unknown keys are ignored.

## Debugging Configuration

- `rch config show` — Show effective config
- `rch config show --sources` — Show value origins
- `rch config export` — Export config to shell/.env format
- `rch doctor` — Diagnose common misconfigurations

## Related Docs

- `docs/QUICKSTART.md`
- `docs/TROUBLESHOOTING.md`
- `docs/runbooks/configuration-troubleshooting.md`
