# rch fleet dashboard

A static, password-gated monitoring console for an [`rch`](../) build fleet.

It answers the two questions that matter when you run distributed compilation,
and that every other surface answers badly:

1. **Are my dev machines actually offloading?** — or has one quietly started
   compiling everything on itself while still reporting a healthy worker pool?
2. **Is the worker pool healthy?** — slots really in use (not the configured
   ceiling), disk headroom, CPU load, pressure state, circuit breakers.

It deploys as static files to Vercel, GitHub Pages, or any static host: one
encrypted JSON blob plus a React app that decrypts it in your browser. There is
no database and no stored credential. The optional `/api/fleet` endpoint adds a
single stateless function for LLM/agent consumers — it holds no secret either
(see below).

```
  dev machines ──rchd tailnet API (ssh for self-checks)──▶ tools/snapshot.mjs
  (boxes running rch)                                             │
                                                           AES-256-GCM
                                                                  │
                                              Vercel Blob (every 2 min) + static fallback
                                                                  │
                                       browser: PBKDF2(passphrase) ─▶ decrypt ─▶ UI
                                       agents:  GET /api/fleet?view=problems
```

---

## Why this exists

`rch` distributes compilation from **dev machines** (dispatchers, which run
`rchd` and decide where a build goes) to a **worker pool**. The dangerous
failure mode is not a worker dying loudly — it is a dev machine that *stops
offloading and does not tell you*.

`rch` fails open by design: if no worker is admissible, the build runs locally
and succeeds. Your build still works, so nothing alarms. Meanwhile `rch queue`
reports a full pool of healthy workers, every probe passes, and the whole
cluster sits idle while one box melts.

One concrete way this happens: `rchd` derates each worker's slot count from live
RAM/disk telemetry, independently on every dispatcher. A build asks for
`compilation.build_slots` slots. If derating pushes the *whole* pool below that
number, every worker becomes inadmissible at once and every build silently goes
local. `rch workers list` will not show it — that command prints the
**configured** slot ceiling, not the derated reality.

So this dashboard leads with **offload posture and the remote-vs-local build
split**, and shows the **derated** slot numbers rather than the configured ones.

---

## Security model

The snapshot contains hostnames, IP addresses and hardware inventory. If you
publish it anywhere reachable, that inventory is exposed. So it is never written
in the clear.

- Payload is **AES-256-GCM** ciphertext.
- Key is **PBKDF2-HMAC-SHA256, 600,000 iterations**, derived from your passphrase.
- Decryption happens **entirely in the browser**. The passphrase is never sent
  anywhere and never stored.
- "Stay unlocked" stores the **derived key**, not the passphrase, in a cookie for
  60 days (`SameSite=Strict`, `Secure`, scoped to the app's base path).

This is real confidentiality, not a client-side `if (password === "...")` check
that anyone can bypass by reading the JavaScript.

### The honest limits

**Client-side crypto gives confidentiality, not authorization.** If the URL is
reachable, anyone can download the ciphertext and attack it offline, forever, at
their leisure. Its safety rests entirely on passphrase entropy. Generate one
properly:

```sh
head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '='   # 256 bits
```

A dictionary phrase will eventually fall. You cannot un-publish a blob someone
already copied, and you cannot rotate a passphrase retroactively.

**Prefer a host that also gates access.** Confidentiality and access control
compose well:

| Layer | Stops |
|---|---|
| Host access control (Vercel Deployment Protection, private repo Pages, VPN) | anonymous download of the ciphertext |
| AES-256-GCM + PBKDF2 | reading it without the passphrase |

With both, an attacker needs to defeat your host's auth *before* they can even
begin an offline attack. Vercel enables Deployment Protection on new projects by
default — leaving it on is the recommended configuration.

**Never commit a snapshot.** `public/data/` and `*.enc.json` are git-ignored.
Committing ciphertext pins its salt into git history forever, so a future
passphrase compromise retroactively exposes every snapshot you ever committed.

---

## Quick start

```sh
cd dashboard
npm install

cp .env.example .env      # then fill it in — .env is git-ignored
$EDITOR .env

npm run snapshot -- --dispatchers builder-a,builder-b,local
npm run dev               # http://localhost:5173
```

`.env` holds your real host list so it never lands in source:

```sh
RCH_DASH_PASSPHRASE='<32+ random chars>'
# `name` = probe over ssh; `name=tailscale-ip:9101` = ask rchd's tailnet API
# (fast; see "How machines are collected" below)
RCH_DASH_DISPATCHERS='builder-a=100.64.0.12:9101,builder-b=100.64.0.13:9101,local=100.64.0.11:9101'
RCH_DASH_API_TOKEN='<the [api] token every rchd was configured with>'
RCH_DASH_LABEL='my rch fleet'
# after the blob store exists (see "Two ticks" below):
RCH_DASH_DATA_URL='https://<store>.public.blob.vercel-storage.com/fleet.enc.json'
```

Quote every value. `set -a; . ./.env` word-splits unquoted values and will
happily execute the tail of one as a command.

`--dispatchers` takes **ssh targets that run `rch`** — your dev machines, not
your workers. Workers are discovered automatically from each dev machine's view
of the pool. Use `local` for the machine you collect from, so it monitors itself
too.

### Storing the passphrase in Vault

If you run HashiCorp Vault, keep the canonical copy there and let `.env` be a
convenience cache:

```sh
# store (stdin, so the secret never appears in ps/argv)
printf '{"passphrase":"%s"}' "$PW" \
  | vault kv put secret/rch-fleet-dashboard -

# read back
vault kv get -field=passphrase secret/rch-fleet-dashboard
```

`scripts/deploy-vercel.sh` falls back to Vault automatically when `.env` has no
passphrase, so a scheduled deploy works on a box with no secrets on disk.

---

## Deploying

### Vercel (recommended)

```sh
scripts/deploy-vercel.sh                # collect + build + deploy to production
scripts/deploy-vercel.sh --no-snapshot  # redeploy existing data
scripts/deploy-vercel.sh --preview      # preview deployment
```

The script deploys **prebuilt output** (Build Output API v3), so Vercel never
runs a build, never clones the repo, and never sees `.env`. Before uploading it
refuses to continue if:

- the data file is not an encrypted envelope,
- anything other than the ciphertext appears under `dist/data/`,
- the passphrase appears anywhere inside `dist/`.

It also sets `Content-Security-Policy`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, HSTS, and `X-Robots-Tag: noindex`, with
`Cache-Control: no-store` on the snapshot so a CDN edge can never serve a stale
fleet view that looks live.

Set `RCH_DASH_VERCEL_PROJECT` to control the project name.

### Opening from the CLI (`rch web`)

Once the dashboard is deployed, register its URL in your RCH configuration so
operators can jump straight to it from any terminal:

```sh
rch config set dashboard.url https://<your-project>.vercel.app
rch web                     # opens the configured dashboard URL in your browser
rch web --url https://...   # open a one-off URL without modifying config
rch web --no-open           # print the resolved URL (useful over SSH / scripts)
```

For clean-checkout verification without a live snapshot or production secrets,
`npm run build && npm run build:api && npm test` bundles an empty fallback
envelope (so `/api/fleet` answers `200` on `?view=help` and `500` on bundled
reads) and executes the full endpoint test suite against a synthetic encrypted
fixture. Production deploys via `scripts/deploy-vercel.sh` enforce
`RCH_DASH_REQUIRE_SNAPSHOT=1` and still refuse to publish unless a real
encrypted `public/data/fleet.enc.json` exists.

`npm test` builds the API bundle, then runs the collector, local fleet CLI,
browser parity and endpoint checks in parallel. When no snapshot is present,
the collector tests encrypt a ten-dispatcher fixture in a private directory.
An explicit `RCH_DASH_BUNDLED_SNAPSHOT` must exist.

After building a dashboard with a real snapshot, run `npm run test:published`
with `RCH_DASH_PASSPHRASE` set in the environment. Both deployment scripts
run this check before publishing. It checks that `dist/data/` contains just
the collected encrypted file, compares the bytes and opens the snapshot with
the fleet CLI decoder. This also catches a passphrase change when reusing an
old snapshot with `--no-snapshot`.

### GitHub Pages

```sh
scripts/deploy.sh --repo git@github.com:<you>/<private-dash>.git
```

Prefer a **private** repo's Pages site. The script refuses to target a public
repo without a typed confirmation.

### Two ticks: publish the snapshot (fast), deploy the app (slow)

Freshness and code ship on different schedules:

| Tick | Script | What it does | Cadence |
|---|---|---|---|
| **publish** | `scripts/publish-snapshot.sh` | collect (1–3 s over the tailnet API), encrypt, upload the ciphertext to **Vercel Blob**. No deploy. | every **120 s** |
| **deploy** | `scripts/deploy-vercel.sh` | build the app + `/api/fleet` function and deploy them (with a bundled fallback snapshot) | hourly, or when code changed |

The app and `/api/fleet` fetch the blob at runtime (`RCH_DASH_DATA_URL`; the
blob's CDN cache is 60 s), so a change on the fleet is visible within about
three minutes, and a deploy is no longer what makes data fresh. If the blob is
unreachable both fall back to the deploy-time copy **and say so** (a banner in
the app; `X-Rch-Snapshot-Source: bundled-fallback` on the endpoint).

One-time setup for the blob (needs a Vercel Blob store connected to the project):

```sh
vercel link --yes --project rch-fleet
vercel blob create-store rch-fleet-blob --access public \
  --environment production --environment preview --environment development --yes
vercel env pull .env.vercel --environment production --yes     # BLOB_READ_WRITE_TOKEN
scripts/publish-snapshot.sh                                    # prints the blob URL
echo "RCH_DASH_DATA_URL='https://<store>.public.blob.vercel-storage.com/fleet.enc.json'" >> .env
printf '%s' "$URL" | vercel env add RCH_DASH_DATA_URL production --yes   # the function reads it
scripts/deploy-vercel.sh                                       # bakes VITE_RCH_DASH_DATA_URL into the app
```

Neither tick is a CI job, on purpose: a monitoring dashboard that silently stops
refreshing is worse than no dashboard, and scheduled CI is exactly the thing
that stops quietly. Run both from a box you control.

**macOS (launchd)** — two checked-in agents, logging to
`~/Library/Logs/rch-dashboard-{publish,refresh}.log`:

```sh
for a in publish refresh; do
  sed "s#__DASHBOARD_DIR__#$PWD#g; s#__HOME__#$HOME#g" \
    ../packaging/launchd/com.local.rch-dashboard-$a.plist \
    > ~/Library/LaunchAgents/com.local.rch-dashboard-$a.plist
  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.local.rch-dashboard-$a.plist
done
launchctl kickstart -k gui/$(id -u)/com.local.rch-dashboard-publish   # run one now
```

**Linux (cron)**:

```sh
*/2  * * * * cd /path/to/dashboard && ./scripts/publish-snapshot.sh >>"$HOME/rch-dashboard-publish.log" 2>&1
0    * * * * cd /path/to/dashboard && ./scripts/deploy-vercel.sh   >>"$HOME/rch-dashboard-refresh.log" 2>&1
```

Without a blob store the deploy tick alone still works (the app is then
static-only and every refresh is a deployment — Vercel's Hobby tier caps those
at 100/day, so keep that tick at 20 minutes or more).

Each publish appends to a rolling aggregate history (`.snapshot-history.json`,
kept outside `public/` so it is never published) which drives the trend
sparklines, and refreshes the ssh self-check cache (`.selfcheck-cache.json`,
same treatment).

### How machines are collected: the tailnet API, with ssh behind it

`rchd` can serve its full `/status` JSON over TCP on the tailnet (`[api]
bind = "tailscale"` in `config.toml`, bearer token — see
`docs/guides/configuration.md`). A dispatcher written as `name=100.x.y.z:9101`
in `RCH_DASH_DISPATCHERS` is asked over HTTP: five small GETs (status,
capabilities, config, metrics, repo convergence), no ssh key
exchange, sub-second, with `RCH_DASH_API_TOKEN` as the bearer. What the API
cannot answer — `rch doctor`, `rch shim status`, `rch hook status` and the
command counts of `rch status`, which only the CLI on the dev machine knows —
still comes over ssh, but only every 15 minutes (`--selfcheck-max-age`), cached
locally. A machine whose API does not answer
(old `rchd`, wrong token) falls back to the full ssh probe for that tick, and
its record says so (`dev.collection_error`, and `via: ssh` in the agent view's
dev-machine rows). Plain `name` entries are ssh-only, as before.

For the capacity observed at collection time, read `pool_slots_available`,
`pool_reason`, `pool_observed_ms` and `maintenance_generation` on the agent
row or open **Pool observation** in the dispatcher drawer. A hold can close
admission while a legacy daemon still reports free slots. The pool count
is zero during that hold. An unverified count stays `null`. Query `/ready`
on the dispatcher for a current observation before sending new work.

**Reservations belong to individual dispatchers.** Two machines can both
see eight idle slots on the same worker while only one requires an explicit
pin. Open a dev machine's pool or the worker's **Slots per dev machine** to
see where each restriction applies. On the wide fleet map, dotted amber lines
mark restricted workers. Red dashed lines indicate zero slots.

On the machine reporting `pinned_only`, select one worker explicitly with
`rch exec --worker <id> -- cargo test`. Health, disk and slot checks still
apply. A full drain (`draining` or `drained`) and `disabled` block new jobs
even with a pin.

In JSON and TOON, `workers_pinned_only` counts reservations on each dev
machine. Its diagnosis lists `detail.worker_holds` and pairs the local
`pool_as_seen_here[].hold` with fleet-wide `health`. Worker detail reports
`holds_by_dev` alongside `slots_by_dev`. Older or incomplete inventories
produce a null count and list. A null hold means no restriction was reported
for this worker. Check pool readiness before assuming a job can run.

**Build disk limits.** Each dispatcher can set a different
`max_build_growth_gib` for the same worker. The worker drawer shows each
reported cap under **Slots per dev machine**. The dev machine drawer shows
the limits for its own pool. A `daemon` label identifies the loaded value
from `/workers/config`. A `workers.toml` label identifies the file read by
`rch workers list --json`, which can be ahead of the running daemon.

In JSON and TOON, dev machine diagnosis pairs `max_build_growth_gib` with
`growth_cap_source` in `pool_as_seen_here`. Worker diagnosis lists
`growth_caps` by dev machine. A missing value means no cap was reported.
Older snapshots and older daemons may omit the field. For the actual
allowance and protected floor, preview the command on that dev machine
with `rch admit --worker nitro -- cargo build --workspace`, substituting
your worker and build. See [how RCH derives the budget](../docs/runbooks/build-disk-budgets.md#reading-a-workers-budget).

The compiler survey uses the timestamp from `rch shim status`. Each scan
counts visible Cargo and rustc processes on a Linux dispatcher, excluding
RCH ancestry, managed fallbacks and zombies. The drawer and agent rows
distinguish a fresh scan from a cached scan and keep the last successful
reading separate. At 900 seconds, on refresh failure or when the source
clock is more than 30 seconds ahead, the current count becomes unknown.
Worker and hybrid roles and unsupported systems also report unknown.
Legacy counts without process attribution appear only as raw counts.
The private `.selfcheck-cache.json` entry for a full SSH probe keeps only
the last successful count and timestamp. Switching transports preserves
that history. A failed refresh forces another attempt on the next poll,
even if the previous reading is less than 15 minutes old.

`summary.compiler_surveys_known` and `summary.compiler_surveys_total` give
coverage. With partial coverage, a positive `local_builds_running` is a lower
bound. The summary returns `null` for an incomplete set of clean readings.
Use `local_reason`, `local_refresh` and `local_age_seconds` in the machine
row to decide whether to inspect SSH connectivity or run another survey.

---

## LLM / agent endpoint

The dashboard is HTML; an agent should not scrape it. There are two machine
paths, both emitting the same compact view in **TOON** (default) or JSON.

TOON — [Token-Optimized Object Notation](https://github.com/toon-format/toon),
the same format `rch -F toon` emits — encodes arrays of objects as one header
plus rows, so per-worker keys appear once instead of N times:

```
workers[1]{id,health,used,total,cores,load,disk_free_gb,disk_source,tmp_disk_free_gb,disk_pct,speed,circuit,tags,reason}:
  worker-a,critical,0,16,64,7.4,50,build,1,50,74.9,closed,"","pressure: tmp_free_below_floor on /tmp (tmpfs)"
```

Measured on a real 16-worker fleet: **3.4 KB of TOON vs 10.1 KB of JSON — 66%
fewer characters** for identical content, distilled from a 276 KB encrypted
snapshot.

### HTTP

```sh
BASE=https://your-app.vercel.app
curl "$BASE/api/fleet?view=help"                              # the contract — needs no key
curl -H "Authorization: Bearer $RCH_DASH_PASSPHRASE" "$BASE/api/fleet?view=problems"
curl -H "Authorization: Bearer $RCH_DASH_PASSPHRASE" "$BASE/api/fleet?view=diagnose&target=worker-1"
curl -H "Authorization: Bearer $RCH_DASH_PASSPHRASE" "$BASE/api/fleet?format=json&view=full"
```

| Param | Values | Default |
|---|---|---|
| `view` | `summary` (overview + problems + per-machine/worker rows) · `problems` (problems + next actions only — the cheapest poll) · `full` (+ hints, recent builds, worker detail, history) · `diagnose` (everything about ONE target) · `help` (the contract, no key needed) | `summary` |
| `target` | a dev machine id or worker id; filters any view, required by `diagnose`. A box that is both (dispatches *and* takes builds) returns both halves; `dev:worker-1` / `worker:worker-1` picks one. Unknown id → `404` listing the known ids | — |
| `format` | `toon`, `json` | `toon` |

Key via `Authorization: Bearer PASSPHRASE`, `X-Fleet-Key: PASSPHRASE`, or
`?key=` (last resort — query strings land in logs and shell history).

**The passphrase is the credential *and* the decryption key, and the host never
stores it.** The function ships only the same ciphertext the browser downloads;
it derives the AES key from whatever the caller sends, in-request. A wrong
passphrase fails the GCM auth tag and returns 401. There is no separate API
token to leak, and no way to get plaintext out of the endpoint without already
being able to decrypt the published snapshot yourself.

Responses: `200` body · `400` bad `format`/`view`, or `diagnose` without a
`target` · `401` missing or wrong key · `404` unknown `target` (the body lists
every known id) · `405` non-GET · `500` no snapshot bundled. Errors are one
line of plain text that names the fix, so an agent can branch on them cheaply. `Cache-Control: no-store` throughout — a
cached fleet view that looks live is the exact failure this project exists to
prevent.

If your host also gates access (Vercel Deployment Protection is on by default),
the agent needs that host token too — e.g. `vercel curl`, or a
protection-bypass header.

### Local (no network, no auth dance)

For agents already running on a fleet machine:

```sh
npm run llm -- --view help                       # the contract; no passphrase needed
npm run llm -- --view problems                   # problems + next actions (cheapest)
npm run llm -- --view diagnose --target worker-1 # everything about one machine or worker
npm run llm -- --target dispatcher-a             # summary filtered to one entity
npm run llm -- --format json --view full
npm run llm -- --url "$BASE/data/fleet.enc.json"
```

Passphrase resolution: `RCH_DASH_PASSPHRASE`, then `./.env`, then Vault.
Exit codes: `2` no passphrase, `3` unreadable snapshot, `4` wrong passphrase,
`5` unknown target (stderr lists the known ids).

### Shape

```
schema, label, generated_at, age_seconds, stale
verdict                                     one line: "N critical problems — read problems[]" / "fleet healthy"
summary{...}                                fleet health, incl. hooks_missing, local_builds_running,
                                            daemon_version, version_skew, problems_critical/warn
problems[]{severity,kind,target,detail,since,action,on}
                                            critical first — act on these
next_actions[]{severity,on,run,fixes}       the problems folded into distinct commands, per machine
dev_machines[]{id,level,posture,...,offload_pct,offload_coverage,commands_answered,commands_owed,...,
               basis,remote_builds,local_builds,local_now,...,hook,shim,doctor,via,workers_healthy,workers_pinned_only,...,version,uptime_h}
workers[]{id,health,used,total,cores,load,disk_free_gb,disk_source,tmp_disk_free_gb,
          disk_pct,speed,circuit,tags,reason}
# view=full adds dev_detail[] (hints, alerts, issues, active/queued builds
# with stall detectors, hook/shim/doctor, convergence, recent builds),
# worker_detail[] (pressure confidence/rule, recovery, bypass, probe history,
# per-dev-machine slot readings) and history[]
# view=diagnose&target=X adds the target's detail, its pool as seen from that
# box (dev machine) or what every dev machine says about it (worker)
```

To investigate a slow build, open **Recent builds** on its worker or dev
machine and expand **Phase timings**. In the worker drawer, select a dev
machine name to see that dispatcher's history. A long **Before upload** points
to setup and preflight. **Before execution** covers verification and launch
preparation.
The `full` and `diagnose` views expose the same measurements in `timing_ms`.
The worker drawer and worker diagnosis show up to five remote builds per
dispatcher, newest first within each dispatcher's retained sample. Local
builds and builds with unknown locations stay in the dev machine's history.
Missing measurements stay absent, and a measured zero stays zero. The
dispatcher records pipeline total and build duration separately.

Every `problems[]` row carries **`action`** (the command to run) and **`on`**
(where to run it: a dev machine id, `collector` for the box that publishes the
dashboard, or empty when informational), and `since` when the daemon's own
alert lifecycle knows when it started. The kinds it can emit, with meaning and
fix, are served by `?view=help`:

| kind | severity | means |
|---|---|---|
| `dev.hook_missing` | critical / warn | Claude Code's PreToolUse hook is not installed. Critical when no working cargo shim is on the box either (nothing is intercepted); warn when the shim still covers cargo (bun/gcc/make/nix builds from agents run locally) |
| `dev.unmanaged_local_builds` | critical | A recent Linux dispatcher scan found unmanaged Cargo or rustc processes. The row includes the age of the observation. |
| `dev.local-only` / `dev.unreachable` | critical | posture local, or the collector could not get `rch status` (the detail says whether ssh, rch or rchd failed) |
| `dev.admission-closed` | warn | the daemon holds new remote builds during maintenance, committed shutdown, or an ownership fault; inspect `rch daemon admission status --json` on that dev machine |
| `dev.doctor_failed` / `dev.doctor_warnings` | critical / warn | `rch doctor` findings on the dev machine, with `rch doctor --fix` when fixable |
| `dev.shim_missing` / `dev.shim_stale` | warn | cargo shim absent, out of date, or shadowed on PATH |
| `dev.daemon_version_skew` | warn | this box runs a different rch than the fleet |
| `dev.collection_error` | warn | one probe failed; those columns are **unknown, not fine** |
| `dev.active_incomplete` | warn | the list of active builds is incomplete, a missing detector reading could change a verdict, or a worker's builds cannot all be attributed |
| `dev.worker_conflict` | warn or critical | dispatchers disagree on a worker ID's host or SSH user. An offline or critical local reading raises the severity to critical. |
| `dev.degraded` | warn | partial remote capability for a reason not shared fleet-wide |
| `fleet.degraded` | warn | ≥2 dev machines degraded by the **same** sick workers — one root cause, listed once, naming the workers to fix (replaces N identical per-machine rows) |
| `worker.offline` / `worker.critical` / `worker.warn` | critical / critical / warn | as before, now with `since`, circuit recovery countdown, bypass code, pressure confidence, and rch's own suggested action |
| `worker.convergence_drift` | warn | worker missing repos a dev machine's builds need |
| `build.hook_dead` / `build.stalled` | critical / warn | the daemon reported a stopped hook for an active build, or detected a possible stall |
| `snapshot.stale` / `snapshot.timestamp_unreadable` | critical | this feed itself |

**Active builds.** The collector checks every reported build before it keeps
up to 40 details per dev machine. `active_omitted` counts the builds without
details. Check `active_complete` on the dev machine or
`builds_running_here_complete` in worker diagnosis to see whether the
observations suffice. For example, a stopped hook is conclusive even if
the daemon reports no progress age. A fresh heartbeat alone cannot tell
you whether the hook is still alive. Use `rch queue --json` on the reporting
machine to inspect an incomplete reading.

**Build ownership.** In the dev machine drawer or the `diagnose` and `full`
views, use the row's `inspect` command (`rch jobs show <local_wrapper_id>`)
on the reporting dev machine. Worker diagnosis names that machine in `from`.
The queued row identifies the waiter, which has its own journal even when
its command matches an active build. Older snapshots can lack these IDs.

**Orphaned builds.** A stopped hook marked `orphaned` matches a build in
that daemon's `orphaned_build_ids`. A restart skips the build and preserves
its ownership. The dashboard still counts the active reservation because
the command may be running on the worker. Other builds and client leases
can still block a restart. In `full` and `diagnose`, `orphan_status` is
`unverified` when the collector cannot match the evidence reliably.
Without a journal ID, use `rch daemon admission status --json` on the
reporting dev machine to check the current decision.

**Queued builds.** Open the reporting dev machine and look under **Blocked
by** to see why each worker was unavailable during that request's latest
selection round. For example, `disk_headroom_reserved` means disk space is
reserved for other builds, even if the worker has free slots. Select a
worker name to inspect its current snapshot.

In `full` and dev machine `diagnose`, each `queued_builds[].blocked_by` group
has a `cause` and a list of `workers`. A missing field means no cause was
reported. The collector keeps up to 40 queued rows per dispatcher. Check
`queued_omitted` on the dev machine row and run `rch queue --json` on that
machine for the live queue.

An active row can include a conditional `recovery_hint` when the hook has
stopped, heartbeat and progress are stale, and both slot counts agree on
a positive reservation. Check the journal for pending delivery before
recovery. If admission refuses the project with an empty queue, run
`rch diagnose --dry-run "cargo test"` in the project on that dev machine,
substituting the original command. Look for the excluding lease under
`project.source_fenced`.

Worker **last seen** is the most recent successful health probe for that
endpoint. A failed probe leaves this time unchanged. The daemon clears it
when a worker ID moves to a different endpoint. An explicit unknown in
`probe_times` takes precedence over an older metrics gauge for the same ID.
The collector uses the gauge only for daemons that omit `probe_times`.
Worker age is relative to **snapshot** time so a delayed snapshot reports
its own staleness without declaring the whole fleet offline.

The browser's **Problems** panel and both agent paths are fed by one module
(`src/problems.js`) on top of one distiller (`tools/llm-view.mjs`), so the HTTP
output, the local CLI and the page cannot disagree about what is broken or what
fixes it; `npm run test:llm` proves the browser and endpoint paths emit
byte-identical rows.

---

## What it shows

### Dev machines

Per box running `rch`:

| Field | Meaning |
|---|---|
| `offloading` / `idle` / `admission-closed` / `degraded` / `local-only` / `unreachable` | derived posture |
| recent or retained bar | remote records among completions with fully known locations |
| commands (24 h) | how many `rch exec` commands got their result from a worker, and what became of the others |
| slots | free / total across the pool *as this machine sees it* |
| daemon | `rchd` version, uptime, healthy worker count |
| remediation hints | `rch`'s own per-worker advice |
| recent builds | each build's local-vs-remote outcome, worker, duration |

`local-only` flags a local posture or a majority of local records in the
displayed window. Check the window and current posture together.
`admission-closed` means new remote builds are waiting or refused, regardless of
free worker capacity or earlier successful offloads. It does not imply local
fallback; the admission status command identifies the actual barrier.

The collector keeps the first 25 records of the daemon's newest-first
response. A dispatcher uses this recent window whenever it has rows.
Otherwise it uses retained history. A question mark on a card counts
unknown locations. Missing locations leave the bar blank. The drawer
shows the bounds of dated completions and the number of timestamps
available. Its average duration and failure count use retained history.

In the agent API, `basis` combines the window name and row count.
`recent:12` covers all twelve rows even though the detailed response
includes only the newest ten. `records_dated` counts rows with usable
completion times. `first_completion_ms` and `last_completion_ms` are their
UTC bounds in Unix milliseconds. Check `locations_complete` alongside
`remote_builds`, `local_builds` and `unknown_location`.

The drawer shows the dispatcher's build ID and any recorded cancellation
beside the exit code. For example, the stuck detector can cancel an abandoned
wrapper after the worker has already reported exit 101. An exit of 130 alone
doesn't establish who cancelled a build. A forgotten build can still be
running on its worker.

In JSON and TOON, check `recent_builds` in dev machine detail or
`recent_builds_here` in worker diagnosis. Match the reporting dispatcher
and the exact decimal string `id` together. Collectors whose JSON parser
cannot recover the original digits omit IDs beyond the safe integer range.
When available, `cancellation` includes the daemon's `reason_code`, origin,
final state, escalation stage, remote kill attempt and cleanup result.
Older snapshots may omit both fields.

The dev machine drawer shows test command outcomes for each dispatcher.
In the agent API, look under `detail.tests` in a dev machine diagnosis or
`dev_detail[].tests` in the full view. Check `scope` before comparing machines.
Stored history and a daemon's recent in-memory sample can cover different periods.
The counts cover confirmed command exits. A later artifact delivery error
can leave a successful command in the totals, and an admission refusal
before dispatch can leave no test record at all.

`failures_by_reason` divides failed commands by cause. For example, a worker
can refuse a command before any tests run. `worker_refusals_by_code` divides
only those refusals, so its counts are already included in `failed`. The
drawer shows the three most frequent codes first. Expand the list to see
the rest. An `unknown` count records missing or unrecognized evidence.
A missing breakdown means the daemon supplied no complete breakdown for
that window. Older snapshots still show the command totals.

The fleet summary adds retained counts from reachable dispatchers.
`history_dispatchers` counts reporting machines and
`history_dispatchers_complete` counts those whose locations reconcile
with their retained totals.

`offload_pct` does not come from these records, because retries can produce
several for one command. It comes from the command counts of `rch status`
(`rch` 2.1.51 or newer) and gives the share of `rch exec` commands from the
last 24 hours that got their result from a worker:

| Field | Meaning |
|---|---|
| `commands_answered` | got their result from a worker |
| `commands_owed` | answered, ran locally, refused, ended without a result, or lost their client on a worker |
| `commands_ran_here` | ran on the dev machine instead |
| `commands_first_ms`, `commands_as_of_ms` | the first counted command, and when the counts were taken |
| `offload_pct` | answered / owed, rounded down |

Commands that were cancelled, that someone stopped while they waited, or that
are still running are not owed a result. `detail.commands` and
`dev_detail[].commands` have them too.

`offload_coverage` is `rch_exec_commands` when these counts are behind the
number. The fleet summary adds up the machines that report
(`commands_dispatchers`). It gives a percentage only when all of them do, and
says `some_dispatchers` until then. `attempts_only` and `unavailable` mean that
no command counts are available. A compile that never reaches `rch exec` is not
counted anywhere here, and neither is one that `rch exec` runs on the dev machine
because of the configuration, for example `force_local`. The hook and the shim
show whether builds can get past `rch`, and `local_now` counts the compilers that
run here right now.

A successful `rch status` with schema 1.4 omits `commands` when no commands
started in the last 24 hours. That dispatcher counts toward coverage with
zero commands. A timeout, a truncated reply, an explicit `null` or incomplete
counts leave its share and the fleet percentage unknown. The collector records
the reason in `collection_errors` and asks again on the next run, even within
the 15-minute self-check cache lifetime. Worker, build and compiler readings
from the other successful checks remain visible.

### Workers

| Field | Meaning |
|---|---|
| slots | **derated** used / total, per `rch status` |
| cpu | 1-minute load against core count |
| disk | Free space and usage on the build filesystem when available. Older workers can report the filesystem with the lowest free percentage instead. |
| SpeedScore | `rch`'s own worker ranking |
| pressure | state + reason code (disk ratio, disk IO, memory) |
| circuit | breaker state, consecutive failures, probe history strip |

Open **Pressure** in a worker's details to see which filesystem triggered a
warning or refusal. For example, `/tmp` can fall below its free-space floor
while `/scratch` still has 50 GiB for builds and `/data` has the lowest free
percentage. The separate `/tmp` capability probe may have run at a different
time. Older workers can omit mount names.

**Worker ID conflicts.** When two dispatchers use the same worker ID with
different SSH hosts or users, open each dev machine's pool details. Compare
`rch workers list --json` on those machines. Use consistent host and user
values for a shared worker and distinct IDs for different endpoints.

The dashboard excludes disputed IDs from fleet totals and worker links.
Each dev machine still shows its own slots, restrictions, disk readings and
growth caps. The `full` and dev machine `diagnose` views list those observations
under `worker_conflicts`. The collector compares the reported values literally,
including SSH aliases. Two legacy reports that both omit host and user can
still agree by ID.

When dispatchers agree on the endpoint, the dashboard keeps one complete
pressure report. It picks the more severe state, then the younger reading.
At the same age it prefers a report that isn't marked stale, then one that
names the trigger. If those tie, a valid build-volume reading takes priority
over the tightest filesystem reported by an older worker.

The dashboard compares separate `/tmp` capability probes independently.
For both capacity and `/tmp`, it prefers a valid free and total pair over
partial data. Among comparable readings it shows the higher usage percentage,
then the smaller amount of free space. Each mount label stays with its probe.

In JSON and TOON, `disk_source` identifies the capacity reading as `build`
or `tightest` when known. The `full` and `diagnose` views expose
`pressure_trigger_mount`, `build_disk_mount`, `tightest_disk_mount` and
`tmp_disk_mount` with corresponding `_fs_type` fields. Missing labels are
empty strings and missing measurements are `null`.
`summary.disk_reporting_workers` counts workers with both free and total
space. If none report both, fleet free space and usage are `null`.

Disk fields ending in `_gb` carry GiB. The chart shows MiB below 1 GiB and
TiB from 1024 GiB. A gap means there was no usable reading. A measured zero
means the reporting disks were full. Hover over a partial reading to see how
many workers contributed to the sum. The `full` view includes that count as
`history[].disk_reporting_workers` for new samples. Older samples rounded to
whole GiB and lacked a count, so a zero appears as a gap unless the matching
snapshot still supplies the measurement.

The table lists worker health states in priority order.

| Status | Meaning |
|---|---|
| `disabled` | disabled in `workers.toml` |
| `offline` | circuit open, worker down, or not seen for over an hour |
| `critical` | pressure critical, or disk ≥ 95% |
| `warn` | Pressure warning, high disk usage or load, recent failures, half-open circuit, drain or pinned-only reservation |
| `busy` | slots in use |
| `healthy` | none of the above |

"We cannot see it" outranks a stale disk reading, because reachability is the
more actionable fact. Disk outranks load: a full disk takes a worker down hard,
while high load is usually just work happening.

The snapshot's age is shown at all times and turns amber past 15 minutes, red
past an hour.

---

## Data sources

All from documented `--json` CLI contracts, so nothing depends on scraping
human-readable output:

| Source | Provides |
|---|---|
| `rch status --json` | posture, daemon, derated slots, pressure (state, reason, confidence, policy rule), circuit state + recovery countdown, bypass records, recent builds, remote/local counts, remediation hints, **alerts** (with first-seen), **issues** (with the daemon's remediation command), **active builds with stall detectors**, queued builds, repo convergence, test counters |
| `rch workers capabilities --json` | cores, load average, toolchain versions |
| `rch workers list --json` | tags, priority and per-build disk growth cap from the worker inventory |
| `:9100/metrics` | probe latency, last-seen timestamps for older daemons |
| `rch doctor --json` | the dev machine's own self-checks: hook wired, daemon socket up, config valid, SSH keys — only non-passing checks are shipped |
| `rch shim status --json` | Cargo shim installation, version, PATH order and timestamped dispatcher compiler survey |
| `rch hook status --json` | PreToolUse hook install state per agent (Claude Code, Codex, Gemini, Continue) |

All seven run concurrently on the far side of **one** ssh connection per dev
machine (~2–4 s for the whole fleet). A probe that does not answer — an older
`rch` without `shim status`, say — is reported as *unknown* for that machine
(`dev.collection_error`), never as fine.

Facts are unioned across dev machines, so one unreachable box cannot blank the
fleet view. Each worker records which machines can see it, and its slot counts
per machine — because `rchd` derates independently on each.

---

## Testing

```sh
npm run build                # bakes the Vite base path (RCH_DASH_BASE) into dist/
RCH_DASH_PASSPHRASE='...' npm run test:e2e -- --preview
                             # pass RCH_DASH_BASE=/ too if you built with it
```

The `--preview` flag serves this build on a private loopback port for the
duration of the test. Omit it to test an existing server on
`RCH_DASH_E2E_PORT` (default 4174). Playwright uses its bundled Chromium
by default. Set `RCH_DASH_CHROMIUM` to use an existing Chromium executable.

Drives real Chromium against a real encrypted snapshot: gate, wrong-vs-right
passphrase, rendering, drawers, filtering, theme, cookie session, lock, mobile
overflow, console errors. This test is what caught a slot double-count that
reported 198 build slots for an 80-slot fleet.

## Layout

```
dashboard/
  tools/snapshot.mjs        collector + encryptor (Node, no dependencies)
  tools/llm-view.mjs        the agent views (summary/problems/full/diagnose/help)
  tools/fleet-llm.mjs       local CLI over the same views (npm run llm)
  api/fleet.mjs             GET /api/fleet — the same views over HTTP
  src/problems.js           problem + next-action derivation, shared by page and endpoint
  scripts/publish-snapshot.sh  collect + upload the ciphertext to Vercel Blob (the 2-minute tick)
  scripts/deploy-vercel.sh  build + prebuilt deploy to Vercel (the hourly / on-change tick)
  scripts/deploy.sh         build + deploy to GitHub Pages
  ../packaging/launchd/     the macOS schedules for both ticks
  tests/snapshot.mjs        collector units (probe framing, section isolation, merge)
  tests/parity.mjs          browser vs endpoint classifiers + problem rows must agree
  tests/endpoint.mjs        /api/fleet against the real bundle and live snapshot
  tests/e2e.mjs             browser end-to-end smoke test
  tests/prod-check.mjs      the deployed URL: gate, unlock, map, problems, endpoint
  src/crypto.ts             PBKDF2 + AES-GCM + cookie session
  src/derive.ts             health + posture classification
  src/App.tsx               layout, filtering, sorting
  src/components/           Gate, Problems, WorkerCard/Drawer, DevMachineCard/Drawer, Sparkline
  src/styles.css            design tokens (dark + light)
```

## Base path

Vercel serves at the root, which is the default for `deploy-vercel.sh`
(`RCH_DASH_BASE=/`). GitHub Pages project sites serve from `/<repo>/`:

```sh
RCH_DASH_BASE=/my-repo/ npm run build
```
