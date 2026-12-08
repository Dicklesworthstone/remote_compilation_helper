# Worker Selection

This page describes how `rchd` chooses a worker for each build and the
settings that change its choice. Everything here is implemented; keys,
defaults and formulas are taken from `SelectionConfig` in
`rch-common/src/types.rs` and from `rchd/src/selection.rs`. Selection has no
plugin interface: the five built-in strategies are the only ones, and you tune
them with config. RCH ignores config keys it does not know, so a key that is
not described here loads without an error and does nothing. See
[Not built](#not-built) for features that earlier versions of this page
described but that RCH does not have.

## How a worker is chosen

For each build the daemon:

1. Drops every worker that cannot take the build
   ([Which workers are eligible](#which-workers-are-eligible)).
2. If the project's last successful build ran on one of the remaining workers
   within the pin window, picks that worker
   ([Affinity pinning](#affinity-pinning-and-last-success-fallback)).
3. Otherwise runs the configured [strategy](#strategies) over the remaining
   workers.

If no worker is eligible only because the eligible ones are busy, the daemon
tries the project's last successful worker and otherwise reports the fleet
busy, so the build can wait in the queue. Any other empty result is refused
with a reason.

## Where the settings live

The daemon reads `[selection]` from its `config.toml` (normally
`~/.config/rch/config.toml`) when it starts. Restart `rchd` after a change:
the strategy, weights, affinity and fairness settings are read only at
startup, while the hot reload watches `workers.toml`. Per-worker
settings (`priority`, `total_slots`, `os`, `tools`) are in `workers.toml`.

## Strategies

```toml
# ~/.config/rch/config.toml
[selection]
strategy = "balanced"   # default; or "priority", "fastest", "cache_affinity", "fair_fastest"
```

Any other value is a parse error, and `rchd` refuses to start with it.

| `strategy` | Picks |
|---|---|
| `priority` | The highest `priority` from `workers.toml`. Ties go to the worker with the warmer cache for the project, then the higher SpeedScore. |
| `fastest` | The highest SpeedScore. |
| `balanced` | The highest [balanced score](#balanced-score). The default. |
| `cache_affinity` | The fastest worker whose cache for the project is warmer than 0.5 ([cache warmth](#cache-warmth)); if there is none, the fastest worker. |
| `fair_fastest` | A random worker, weighted by SpeedScore (at least 10) divided by 1 + the number of times that worker was picked in the last `fairness.lookback_secs`. |

SpeedScore runs from 0 to 100 and comes from worker benchmarks
(`rch workers benchmark`, `rch workers compare`). A worker that has no
benchmark yet scores 50.

### Command priority

Set `RCH_PRIORITY=low`, `normal` (the default) or `high` in the environment
that `rch` runs in to bias one command:

| Strategy | `high` | `low` |
|---|---|---|
| `priority` | Ties go to SpeedScore first, then cache | No change (cache first) |
| `fastest` | No change | Uses `fair_fastest` |
| `balanced` | `speedscore` × 1.25, `network` × 1.15, `cache` × 0.85 | `cache` × 1.25, `slots` × 1.15, `speedscore` × 0.85, `network` × 0.85 |
| `cache_affinity` | Uses `fastest` | No change |
| `fair_fastest` | Uses `fastest` | No change |

Any other value counts as `normal`.

## Balanced score

```toml
[selection.weights]
speedscore = 0.5
slots = 0.4
health = 0.3
cache = 0.2
network = 0.1
priority = 0.5
disk = 0.2               # must be between 0 and 1, or the config fails to load
half_open_penalty = 0.5
```

These are the defaults. Each eligible worker gets:

```text
score = speedscore × SpeedScore / 100
      + slots      × (1 − u) × (1 − u / 2)      u = used slots / total slots
      + health     × (1 − circuit error rate)
      + cache      × cache warmth (× 1.5, at most 1.0, for test commands)
      + network    × 1 / (1 + latency_ms / 200)  (0.5 before the first latency sample)
      + priority   × (priority − lowest) / (highest − lowest) among eligible workers
                     (1.0 when they are all equal)
```

The daemon then adjusts it in this order:

1. × `half_open_penalty` if the worker's circuit is half-open.
2. × (1 − pressure penalty) when the worker has warning-level pressure or
   stale telemetry.
3. × (1 − reliability penalty) when the worker's reliability is degraded.
4. × 0.5 for an x86 worker without AVX2 (below x86-64-v3).
5. \+ `disk` × disk headroom: 0 at `min_free_gb`, 1.0 at 25% of the disk free
   (or one slot's `disk_gb_per_slot` above the floor, whichever is larger),
   and 1.0 when free space is unknown. `disk = 0` turns this off.

A worker with no usable slots scores 0. For example, to favor warm caches for
incremental builds:

```toml
[selection.weights]
speedscore = 0.3
cache = 0.5
```

Keys you leave out keep their defaults.

### Cache warmth

Warmth is tracked per worker and project. A successful remote build records
it, and so does a failed one whose command started on the worker, because the
worker's target directory still holds the dependencies.

| Time since the last build | Warmth |
|---|---|
| Under 1 hour | 1.0 |
| 1 to 6 hours | 1.0 falling to 0.5 |
| 6 to 24 hours | 0.5 falling to 0.2 |
| Over 24 hours | 0.2, falling by a factor of e every 24 hours |

For a test command the warmth comes from the last test run, or 0.4 × the
warmth of the last build if that is higher.

## Which workers are eligible

Before any strategy runs, the daemon drops:

1. Workers whose status is not `healthy` or `degraded` (so `unreachable`,
   `draining`, `drained` and `disabled` workers), or whose connection is not
   ready.
2. Every worker outside the requested set, when the build names workers
   ([Choosing workers yourself](#choosing-workers-yourself)).
3. Workers that cannot host the project's source path layout.
4. Workers on the wrong side of the OS gate. A worker with `os` set in
   `workers.toml` only takes commands that need that OS (for example a
   `--target x86_64-pc-windows-msvc` build), and a command that needs an OS
   only goes to a worker that declares it.
5. Workers whose circuit breaker is open, or half-open with no probe budget
   left.
6. Workers missing the runtime the command needs (Rust, Bun, Node), a tool
   named by `--require-tool`, a needed rustup component, or failing the
   toolchain preflight.
7. Workers already running a build of the same project.
8. Workers where the build's disk budget does not fit.
9. Workers without enough free slots for the build's estimated cores. If a
   busy worker could take the build later, the build queues for it. A worker
   whose total slots are below the estimate is used only as a last resort,
   when it has a free slot and nothing else qualifies.
10. Workers with critical disk or memory pressure, free disk at or below the
    `min_free_gb` floor, a repository sync in progress or failed, or a
    reliability quarantine.

Two more checks set a worker aside instead of dropping it: load per core
above `max_load_per_core`, and a success rate below `min_success_rate`. If no
other worker is eligible, the daemon uses one of these rather than give up; a
low-success-rate worker qualifies only if its rate is at least
`affinity.fallback_min_success_rate`.

## Affinity pinning and last-success fallback

When a project's last successful build ran on a worker within
`affinity.pin_minutes`, and that worker is eligible, the daemon picks it
without running the strategy. The pin is skipped while an eligible worker
with a higher `priority` has enough free slots for the build.

When every eligible worker is busy, the daemon tries the project's last
successful worker, however long ago that build was. It is used if it now has
free slots, passes the same hard checks (status, runtime and tools, OS gate,
disk, pressure, open circuit), and has a success rate of at least
`affinity.fallback_min_success_rate`.

When the build names workers, the fallback is off and a pin applies only if
the pinned worker is one of them.

## Other `[selection]` keys

| Key | Default | Effect |
|---|---|---|
| `min_success_rate` | `0.8` | Success rate a worker needs to be eligible without falling back |
| `max_load_per_core` | `2.0` | Load per core above which a worker is set aside |
| `min_free_gb` | `10.0` | Free-disk floor (GiB) for eligibility, slot derating and disk credit |
| `disk_gb_per_slot` | `10.0` | Disk (GiB) per slot; a worker gets at most (free − `min_free_gb`) / this many slots |
| `fairness.lookback_secs` | `300` | Window `fair_fastest` counts recent picks over |
| `affinity.enabled` | `true` | Affinity pinning on or off |
| `affinity.pin_minutes` | `60` | How long a project stays pinned after a successful build |
| `affinity.enable_last_success_fallback` | `true` | Last-success fallback on or off |
| `affinity.fallback_min_success_rate` | `0.5` | Lowest success rate a fallback worker may have |

`fairness.max_consecutive_selections` (default 3) is accepted but not used.
The disk pressure ratios (`disk_warning_free_ratio`,
`disk_critical_free_ratio` and their caps) are covered in
[Build Disk Budgets](../runbooks/build-disk-budgets.md#configuration-and-diagnosis).

## Choosing workers yourself

| How | Applies to |
|---|---|
| `rch exec --worker ID -- <command>` | One command |
| `RCH_WORKER=id` or `RCH_WORKERS=id1,id2` | Commands run with that environment |
| `[routing] preferred_workers = ["id1", "id2"]` in `.rch/config.toml` | Commands run from that directory; merged with `RCH_WORKER(S)` |

The named workers are an allow-list, not a hint. The daemon never picks a
worker outside it, and the last-success fallback is off. A named worker still
has to pass the eligibility checks: if it is busy
the build waits for it, and if it cannot take the build the selection is
refused with a reason instead of moving to another worker. Among several named
workers the strategy picks as usual. `--worker` also refuses to run the
command locally.

## Worker settings that affect selection

In `workers.toml`:

- `priority` (default 100): orders workers under `priority`, is a balanced
  score term, and can override an affinity pin.
- `total_slots`: the slot ceiling, lowered by `disk_gb_per_slot` when disk is
  short.
- `os` (`linux`, `darwin` or `windows`): restricts the worker to commands that
  need that OS (see the OS gate above).
- `tools = [{ name = "clang", command = ["clang", "--version"] }]`: tools the
  worker proves it has, for `--require-tool`. See the
  [configuration guide](../guides/configuration.md#tools--verified-named-tool-probes).
- `tags`: descriptive labels. Selection ignores them, except that a tag of the
  form `os:<name>` is how `os` is stored and has the same effect.

## Seeing the decision

- `rch admit -- cargo build` previews a selection without reserving
  anything. `.data.selection.worker.id` is the worker and
  `.data.selection.reason` the outcome (`success`, `affinity_pinned`,
  `affinity_fallback`, `all_workers_busy`, `no_matching_workers`, or another
  refusal). Under `fair_fastest` the preview is one random draw.
- Run `rchd` with `RUST_LOG=rchd::selection=debug` and each balanced decision
  logs `Worker <id> balanced score: ...` with every term and penalty.
- `rchd --foreground --debug-routing`, run in a terminal, prints one
  `[ROUTING]` line per decision with the strategy, the chosen worker and the
  top three scores.
- `rch status --workers` shows each worker's status, circuit, slots and
  SpeedScore.

The strategy tests are in the `tests` module of `rchd/src/selection.rs`
(`test_worker_selector_balanced_strategy`,
`test_worker_selector_cache_affinity_strategy`,
`test_worker_selector_fair_fastest_distributes` and others). Run them with
`rch exec -- cargo test -p rchd test_worker_selector_`.

## Not built

Earlier versions of this page documented the following. None of them exist in
RCH. The config keys among them load without an error, because RCH ignores
unknown keys, and do nothing, except where noted.

- A `SelectionStrategy` trait for plugging in strategies, and the
  `TimeBasedStrategy`, `CostAwareStrategy` and `LocalityStrategy` examples.
  `SelectionStrategy` is the config enum with the five values above. A new
  strategy means a change to `rchd/src/selection.rs`.
- Tag-based selection: `[selection] required_tags` and `preferred_tags`. Use
  `os` to restrict a worker to one OS, `tools` with `--require-tool` to require
  a verified tool, or `RCH_WORKERS` / `[routing] preferred_workers` to limit a
  project to named workers.
- `cost_per_hour` and `region` in `workers.toml`.
- `[general] preferred_workers` in `.rch/config.toml`. The key is
  `[routing] preferred_workers`.
- `strategy = "experiment"` with a `[selection.experiment]` table for A/B
  tests. `"experiment"` is not a valid strategy, so `config.toml` fails to
  parse and `rchd` does not start.
