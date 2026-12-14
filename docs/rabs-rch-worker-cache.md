# RCH-dispatched Cargo with worker-local RABS

This is the master plan's section 3.7 execution profile: RCH still selects a
worker, transfers source, runs Cargo there and returns artifacts. An opt-in
adapter prepares the existing RABS dependency cache on that worker before
executing the original command. It is not fleet-wide per-action scheduling,
cross-worker cache sharing, or automatic `rabs-wkr` action dispatch.

## Enable for a build

Use matching rebuilt `rch` and `rch-wkr` binaries, and install `rabs-wrap` and
`rabsd` on each selected Linux worker. Preparation runs entirely in the native
`rch-wkr worker-cache` command; it does not load the `cargo-rabs` script or an
interpreter. The RABS binaries are located beside the deployed worker or on
its execution PATH, with explicit `CARGO_RABS_WRAP` and `CARGO_RABS_DAEMON`
overrides available. Existing installation instructions are in
[rabs-ssh-deployment.md](rabs-ssh-deployment.md).

```sh
RCH_RABS_WORKER_CACHE=1 rch exec -- cargo build --release
RCH_RABS_WORKER_CACHE=1 rch exec -- cargo check
```

The switch belongs to the process constructing the remote command, usually
RCH on the dispatcher. It is not a path to a dispatcher-side wrapper, and it
need not be forwarded to the worker. Only the exact value `1` enables it.
Unset the variable to restore the previous command builder unchanged; this
does not stop shared daemons or delete cached state. Installation alone never
enables the profile.

Ordinary literal `cargo` commands are recognized after the existing inline
environment or `env` prefix. Non-Cargo commands, quoted or expanded executable
names, absolute executable paths and nested shell commands keep their old
behavior. Existing RCH command normalization and eligibility rules still apply.
The adapter does not expand aliases or rewrite a compound command's later
commands. Darwin and Windows workers execute the original command without
loading the Linux-only preparation path.

## Execution and fallback

### Direct Cargo entry point

The native frontend selects this remote profile directly, without a JSON
profile, an interpreter, local RABS preparation or a local build:

```sh
rabs-cargo --rch build --release
rabs-cargo --rch +nightly check
RCH_WORKER=worker-a rabs-cargo --rch test --no-run
```

`--rch` must be the first frontend option. No Cargo arguments means `build`.
An optional `--` separates this mode from the Cargo argument list, and Cargo's
own later `--` preserves literal program, test or lint arguments, including
arguments named like frontend controls. Before that runtime separator,
canonical-profile options and `--rabs-*` launcher controls refuse instead of
being passed to Cargo. `rabs-cargo --rch --help` needs no installed backend.

`CARGO_RABS_RCH` selects an explicit executable path. Without that override,
the native frontend checks for `rch` beside its physical installed executable,
then on PATH. An invalid explicit override refuses; it never selects another
backend. Symlink aliases retain their invocation spelling, while aliases or
hardlinks to the frontend itself refuse. Linux and macOS dispatchers are
supported. Canonical profiles remain a separate, explicit execution mode.

The existing script launcher also selects the remote profile:

```sh
cargo rabs --rabs-remote build --release
cargo +nightly rabs --rabs-remote check
RCH_WORKER=worker-a cargo rabs --rabs-remote test --no-run
```

Both entry points require a matching rebuilt RCH client and the worker
installation described above. The script retains its sibling/PATH/release
search. Neither remote entry point needs a local RABS daemon or wrapper.
RCH may still perform its own metadata and toolchain probes.

Each frontend execs `rch exec --source-content-receipt -- cargo ...` with
`RCH_REQUIRE_REMOTE=1` and `RCH_RABS_WORKER_CACHE=1`. Source receipts request
RCH's existing owned source/target path. They do not authorize caching an
arbitrary whole-Cargo result. RCH retains source-policy enforcement, worker
selection, toolchain resolution, target isolation, publication and delivery.
RCH's supported POSIX source-receipt transport is required; unsupported worker
or command combinations refuse rather than falling back to a local build.

Cargo arguments are passed as separate, unquoted argv elements. The executable
on the worker is literal `cargo`, not the dispatcher's `CARGO` path. Existing
`RUSTUP_TOOLCHAIN`, explicit Cargo `+toolchain` arguments and RCH routing settings
reach RCH unchanged. No custom local Cargo executable is transported or inferred
from its pathname. Non-UTF-8 arguments refuse remote dispatch without replacement;
the existing local launcher continues to support opaque Unix argv.

Once RCH is execed, the launcher cannot retry a failed/uncertain build or start
a local compiler. RCH owns its own admitted attempts and recovery policy. Its
statuses, output contracts and recovery instructions apply, including its
restrictions on Cargo JSON stdout; this is not a claim that every Cargo command
has stock-Cargo stdout behavior through the current RCH backend. Worker cache
setup remains best effort: remote-required is not cache-hit-required.

`--rabs-remote` cannot be combined with `--rabs-no-start` or
`--rabs-require-daemon`, which refer to local daemon setup. Options after the
first Cargo argument or an explicit `--` are never interpreted by the launcher.
`CARGO_RABS_REMOTE_ACTIVE=1` marks the RCH process tree so re-entering remote mode
refuses; an existing `RCH_RABS_WORKER_ACTIVE=1` similarly prevents second-hop
dispatch. These are recursion controls, not authentication or publication rights.
The native frontend also refuses remote entry from an active canonical build
or while local Cargo root-admission settings are present. It preserves the
caller's cwd, stdin, stdout/stderr and inherited jobserver descriptors across
the exec, including downstream exit codes and signals. It performs no local
toolchain discovery and never replaces the selected `RUSTUP_TOOLCHAIN` value.
Normal local mode and the version-1 imported `prepare()` API are unchanged.

### Worker-side preparation

RCH's existing environment controls run before native preparation. The worker
then execs the unchanged `rustup run <toolchain> cargo ...` (or original
unpinned Cargo) argv. This preserves Rustup's direct Cargo selection and
custom-toolchain fallback.

The native preparer owns bounded daemon startup, dual lifetime locks,
ownership checks and crash recovery. It resolves the existing
`RABS_CONFIG`, `RABS_SOCKET_PATH`, `RABS_STATE_DIR`, `CARGO_RABS_DAEMON`,
`CARGO_RABS_WRAP` and `CARGO_RABS_STARTUP_MS` settings in the worker environment.
A running daemon is neither reconfigured nor stopped. Explicit custom or
disabled wrapper environment settings retain the launcher's stock-Cargo
fallback. As with direct `cargo rabs`, successful setup explicitly selects
`rabs-wrap`, overriding Cargo's `build.rustc-wrapper` configuration.

On Linux, startup and reuse both compare `rabsd --check-config` with the
authenticated socket's version 1 status. The daemon must have the same build
identity, a live coordinator with mounted storage and authority, and the
requested dependency pool when one was specified. The default `advisory`
policy tolerates a missing or expired verdict on an advisory daemon.
`RABS_RELEASE_AUTHORIZATION=required` rejects an advisory daemon. A daemon
running in required mode must report a current authorization even if the
caller uses the default. The coordinator checks authorization again when
serving. Use separate `RABS_STATE_DIR` and `RABS_SOCKET_PATH` values to run
different builds or policies concurrently.

Upgrade `rch-wkr`, `rabsd` and `rabs-wrap` together for the connection checks.
The worker sets the internal `RABS_WORKER_ENDPOINT` value for Cargo. The
matching wrapper checks the authenticated peer PID and socket identity before
every consultation, including reconnects. A replacement daemon therefore
cannot inherit admission from the previous process. Older wrappers ignore this
value. On setup fallback the worker sets it to `disabled` so an independently
configured wrapper passes through to the compiler. An attach-only request
never starts a daemon. A required-daemon request exits 2 on confirmed setup
failure before Cargo runs.

Missing RABS binaries or a confirmed setup failure uses the original command
once, with a worker-stderr explanation. A missing or outdated native worker
refuses the native protocol and needs an installation update. After Cargo
exec there is no retry branch.
Arguments, cwd, target directory, selected toolchain, inherited jobserver
handles and the command's exit status remain under their existing owners.
`RCH_RABS_WORKER_ACTIVE=1` prevents repeated preparation in an already-prepared
process tree; it is not cache-hit or compiler-skip authority.

Preparation runs in a private session with an independent guardian under
`RCH_RABS_PREPARE_TIMEOUT_MS`
(0 skips setup, maximum 35000 ms; default `CARGO_RABS_STARTUP_MS` plus 2000 ms,
or 7000 ms without that override). The guardian watches both the original
deadline and the adapter's private owner connection, including when the
adapter is stopped or killed. The adapter retains its guardian as an unreaped
child until an independent process-and-thread census confirms settlement.
Unconfirmed cleanup returns 255 and does not run Cargo, even after a setup
failure that would otherwise allow fallback. Cargo retains its original descriptors.
Captured setup diagnostics are replayed by a separate, short-lived process
with only stderr, not by a potentially blocking write in the Cargo parent.
Replay has a 100 ms delivery budget and up to 250 ms of cooperative cleanup;
the existing preparation cleanup has its own 250 ms grace. A full stderr pipe
therefore cannot indefinitely prevent the final Cargo exec. No extra relay
is created for silent setup. Cargo's own output is never passed through this
bounded setup logger, and no inherited open-file-description flags are changed.

Readable setup logs retain their raw bytes up to the existing 16 KiB capture
bound. Slow, closed or unavailable diagnostic sinks can lose a suffix or the
whole setup diagnostic; this is not a durable logging contract. Cancellation
during replay terminates the owned relay and does not start Cargo. SIGCHLD
auto-reap bypasses setup before any helper is started,
because those contexts cannot provide the retained PID ownership required for
safe cleanup. The original child-reaping disposition is not overwritten.
Kernel-blocked operations can outlive cooperative deadlines with SIGKILL
pending; this does not assert a hard wall-clock filesystem or process bound.

RABS still checks exact input keys, output custody, publication, trust,
sampling and materialization. Readiness is not a hit. Unsupported units and
required verification executions compile normally. The worker-cache profile
defaults a newly started daemon to `RABS_REUSE_CARGO_LAYOUT=1`, using the
existing tracked-read-safe projection for `CARGO_TARGET_DIR`,
`CARGO_BUILD_TARGET_DIR`, and `CARGO_BUILD_BUILD_DIR`. An explicit
`RABS_REUSE_CARGO_LAYOUT` value is preserved instead. When the adapter supplies
the default itself, it removes that variable again before Cargo is execed, so
the optimization does not create a new Cargo/build-script environment input.
An already-running daemon is never reconfigured. The projection keeps Cargo's
real paths and retains its policy identity and tracked-read publication veto.

No serving policy, target ownership rule or RCH artifact-delivery path is
relaxed. Separate workers retain separate caches; reuse is limited by the
existing live dependency class and its path/input contracts.

## Reading a warm run

Take a `replay-telemetry` snapshot on the worker's authenticated daemon
connection before starting the command. Request the next snapshot with
`since_seq` set to the first response's `seq`. Check that
`daemon_instance_id` is unchanged and `events_truncated` is false. A
restart breaks sequence continuity, and a busy daemon can evict events
from its bounded history. A shared daemon's window can include unrelated
commands. Use an isolated instance when attributing a window to one build.

The daemon numbers scheduler admissions and terminal actions from a
single counter. For example, a probe after sequence 40 may return waits
41 and 43 and actions 42 and 44. If the response ends at 44, the four
records cover the whole interval. Repeating 42 in place of 43 loses a
wait even though the count still matches. The replay reader checks the
echoed cursor, sequence bounds, uniqueness and complete coverage across
both lists. It rejects an unrecognized action class or an inconsistent
compiler skip instead of silently excluding the action from the total.

| Field | How to read it |
|---|---|
| `action_events[].scheduler_wait_us` | Time from dispatch of that admitted decision to the start of its worker closure. A capacity refusal before admission has no measurement. A measured zero is possible at microsecond resolution. |
| `scheduler_wait_events[]` | Individual lane observations. A queued installation can overlap another request's decision. Never join these to actions by proximity or add an action's wait a second time. |
| `window_summary.preliminary_hits_failed_materialization` | Offers that failed to deliver. Check this alongside terminal served results and proven compiler skips. |
| `window_summary.publications_committed` | Completed publications. A verification execution can consume CPU even when the expected output already exists. |

These intervals omit the wrapper's own retry delay and time spent in
Cargo before it launches a compiler. Keep those costs in the elapsed
measurement. An idle daemon can have no action events at all during a
fully fresh Cargo check.

## Validation boundaries

`rabs-cli/tests/cargo.rs` exercises the native `--rch` frontend with actual
frontend processes and an execed Rust RCH fixture. Tests cover literal argument
and raw stdin/output preservation, toolchain and routing environment, exact
process identity, exit and signal propagation, a live FIFO-backed jobserver
token round trip, sibling/PATH/explicit selection, recursive executable and
context refusal, and invalid frontend/argument rejection before backend entry.
The RCH executable in these tests is a fixture; these are native handoff tests,
not SSH, compiler-cache, macOS or live-fleet qualification.

`rch-wkr/tests/worker_cache.rs` exercises the production native worker with
real Linux processes, Unix sockets, inherited descriptors and cancellation.
The native preparation module also tests authenticated readiness, worker
configuration, startup-lock ownership and process-bound recovery receipts.
The Cargo/daemon programs used for isolated protocol tests are explicit fixture
executables; those tests do not establish compiler cache hits or fleet speedups.
The shared command-builder tests cover toolchain selection, quoting and opt-out
parity. The workspace's no-interpreter guard includes the native worker path.

The remaining results below describe historical scripted-launcher and fleet
qualification. They do not qualify the new native worker adapter; the retained
script fixtures are not executed by its Rust test suite.

Eighteen additional tests in `scripts/tests/test_cargo_rabs.py` exercise the
remote entry point with real exec, signals, streams, cwd and jobserver handles.
They cover missing or recursive RCH executables, local-option conflicts,
unsupported argument encoding, routing/toolchain/argument preservation,
status propagation and the absence of launcher retries or local setup. The
RCH program in these tests is an explicit fixture. Three tests continue through
the production `worker_cache.py` and imported preparation API, proving
shared fixture-daemon setup, worker-side cache refusal and jobserver custody.
They still do not run the Rust RCH backend, SSH, real remote Cargo, source receipts
or cache hits. Run this whole test file through DSR with the other native suites.
Native macOS and full fleet acceptance remain separate checks.

`tests/test_rabs_worker_cache_diagnostics.py` adds sixteen adapter regressions
with real filled/broken pipes, raw diagnostic bytes, regular-file offsets,
jobserver descriptors, and relay cancellation under INT/TERM/HUP. Cargo and
installed preparation code are explicit doubles; one cancellation driver records
real fork results, and resource-failure tests inject fork refusal. Successful and
timed-out setup both wedge against the exact prior adapter when stderr is full;
the repaired adapter passes the same tests without draining that pipe. All 68
launcher tests and all 16 diagnostic tests passed during this integration.

CI and release qualification use DSR exclusively. The original fixture-suite
results above establish their stated process and adapter behavior.

Real Linux qualification on November 5, 2026 also passed the original four-round
public cache ladder through RCH/SSH: execute and commit, two verification
executions, then a served hit with no compiler execution for that dependency.
A full `cargo check --locked -j1 -p rabs-key` run repeated this for all eight
eligible registry dependencies. Every invocation used a fresh Cargo target;
all eleven Cargo compiler units reported `fresh=false`, all eight registry
metadata outputs matched stock bytes, and all six remote jobs had terminal
acknowledgements and complete source/target release records.

That full-project test was functionally correct but slower: ordinary RCH took
22.75 and 22.80 seconds, while the warm RABS run took 27.98 seconds. Cache
population and the two verification runs took 96.80, 121.28 and 105.63 seconds.
These results use the qualified e019 Rust build and 3f launcher identified in
[the execution plan](../RABS_BRIDGE_PLAN.md). Their qualification includes
751 Rust tests and 340 launcher/adapter tests, zero ignored/skipped, formatting,
full workspace checks and strict Clippy. A newly built metadata installation
optimization is still being qualified; these older results do not establish its
performance.

The metadata installation build also passed all four original native Linux
scenarios: CHECK with replay, edits, relocation and an expected compiler failure;
BUILD with archive replay and a working delivered binary; three fresh requests
through a persistent worker across coordinator restart; and the same service
with an explicitly prewarmed, complete SDK. These are real compiler runs over
authenticated loopback TLS on one host. Source, tool and full SDK byte audits
matched afterward, with no observed owned test processes remaining. The
source-bound receipts are in [the execution plan](../RABS_BRIDGE_PLAN.md).
This functional result does not establish a speed benefit. A subsequent worker
reconnect repair still requires its own build and native qualification.
Multi-host acceleration and native macOS dispatch remain open.

Before claiming fleet acceleration, qualify rebuilt binaries with actual Cargo
and daemon execution: confirm served decisions correspond to skipped compilers,
compare returned artifact bytes to stock builds, test private target isolation,
record cold/warm/refusal rates and include setup cost in elapsed-time results.
No speedup or production deployment is established by the fixture suite.
