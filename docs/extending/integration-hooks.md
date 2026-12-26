# Integration Points

This page lists the ways other tools can drive RCH, read its state, or be told
when something changes. Everything here is implemented; config keys, defaults
and payloads are taken from the source. RCH ignores config keys it does not
know, so a section that is not described here loads without an error and does
nothing. See [Not built](#not-built) for hooks that earlier versions of this
page described but that RCH does not have.

## Sending builds to RCH

### Claude Code PreToolUse hook

`rch hook install` registers the `rch` binary as a `PreToolUse` hook with
matcher `Bash` in `~/.claude/settings.json`. Claude Code then runs `rch` with
no arguments before each Bash tool call and passes the call as JSON on stdin.

- Commands RCH does not intercept, and any tool other than `Bash`: `rch`
  prints nothing and exits 0, which lets the command run unchanged.
- An offloadable build: `rch` returns the command rewritten to
  `rch exec -- <command>`. Other `tool_input` fields (such as `timeout` and
  `run_in_background`) are copied into `updatedInput`.
- In a line with several commands (`cd x && cargo build`, `cargo test; ls`) each
  build gets its own `rch exec -- `. The answer has no `permissionDecision`, so
  your own permission rules still decide.
- Errors fail open: if `rch` cannot read or parse its input, the original
  command runs unchanged.

```bash
$ echo '{"tool_name":"Bash","tool_input":{"command":"cargo build --release","timeout":600000}}' | rch
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"command":"rch exec -- cargo build --release","timeout":600000}}}
```

`rch hook test` runs a sample `cargo build` through the same path, and
`rch hook status` shows whether the hook is installed. `rch agents list` and
`rch agents install-hook <agent>` cover the other agents RCH knows about.

### The cargo shim

The hook only sees Claude Code's Bash calls. Scripts, Makefiles, CI and other
agents call `cargo` directly; `rch shim install` catches those.

- It writes `~/.rch/shims/cargo` and `~/.rch/shims/cargo-clippy`. Put
  `~/.rch/shims` ahead of `~/.cargo/bin` on `PATH`; the install prints the
  `export PATH=...` line if it is not already there.
- By default it also wraps the rustup toolchain `cargo` binaries, so an
  absolute-path call to `~/.rustup/toolchains/<tc>/bin/cargo` is caught too.
  `--no-toolchains` leaves them alone.
- It offloads `build`, `test`, `check`, `clippy`, `bench`, `doc`, `nextest`,
  `run`, `zigbuild`, `xwin` (and their short forms) through `rch exec`, plus
  package verification (`cargo package`, `cargo publish --dry-run`).
  Everything else, including a real publish, runs the real cargo locally.
- It is fail-closed by default: it sets `RCH_REQUIRE_REMOTE=1` unless the
  caller set it, so a build waits for a worker instead of running locally.
  `rch shim install --allow-local-fallback` permits local fallback.
- rust-analyzer's diagnostic builds, a caller-set `RUSTC_WORKSPACE_WRAPPER`,
  and `RCH_SHIM_LOCAL_IDE=1` run locally. If `rch` is not on `PATH`, the shim
  runs the real cargo unchanged.

`rch shim status` reports the installed version, `PATH` order and recent local
builds. `rch shim uninstall` removes it.

### `rch exec` from scripts and CI

Wrap the command yourself:

```bash
rch daemon start                 # no-op if the daemon is already running
rch exec -- cargo build --release
rch exec --require-remote -- cargo test   # refuse to run locally
```

`rch daemon status` exits 0 when the daemon answers and 1 when it is not
running, so `rch daemon status || rch daemon start` works in a script. With
`--json`, a stopped daemon also gives `success: false` and the reason in
`error`. `rch daemon reload` likewise exits 1 unless the daemon confirms the
reload: no daemon, or a reload it rejected such as an unparseable
`workers.toml`.

`rch exec` passes on the program's stdout and stderr as separate streams, so
`cargo test > report.txt` and `cargo test | tail` give the same result on a
worker as on the local machine. RCH's own messages go to stderr. The one
exception is `--message-format=json`. Its records name files on the worker, so
RCH prints them on stderr, unless you ask for
[caller-visible Cargo JSON](../../README.md#named-cargo-json-for-installer-consumers).

With `--json` or `--format toon`, `rch exec` writes an execution receipt to
stdout. Local and remote commands stream their output to stderr. In the
following terminal transcript, `hi` arrives on stderr and the JSON receipt
arrives on stdout.

```bash
$ rch --json exec -- echo hi
hi
{"api_version":"1.0","command":"echo hi","outcome":"completed","location":"local","fallback_reason":"non-compilation command","remote_exit_code":0}
```

| Field | Meaning |
|---|---|
| `outcome` | `completed`, `refused`, `deadline_exceeded`, `cancelled`, `disk_budget_exceeded`, `transport_error`, `collection_error`, or `synced` for `--sync-only` |
| `location` | `remote` or `local` |
| `worker_id` | Selected worker when known. A reservation can precede a refusal. |
| `fallback_reason` | Human explanation of a local run or refusal |
| `refusal` | Versioned evidence for `refused`. Older clients may omit it. |
| `remote_exit_code`, `duration_ms` | Exit status and wall time |
| `payload_exit_code` | Original command status when remote output collection failed, including zero. The effective status remains 102 in `remote_exit_code`. |
| `timing`, `result_dirs`, `error_code`, `admission` | Present when they apply |
| `classification_us` | Recognized compilation decision in microseconds, rounded up. Omitted for explicit jobs. |
| `remote_attempts` | Number of remote pipeline entries, including attempts that stop before execution |
| `admission_ms`, `pipeline_ms` | Final attempt's admission wait and pipeline wall time |
| `transfer` | Final attempt's `upload_bytes`, `upload_files`, `download_bytes` and `download_files`. Downloads include declared result directories. |

Use `rch --schema exec` to validate the JSON receipt or decoded TOON.
Argument and dispatch errors can instead return an API error with
`success: false` and `error.code`. A refusal has no payload exit. A
completed program can itself exit 103 or 120.

Read the schema from the client that will run the command. A non-Unix
client can report a completed local command or an invocation error.
For example, `--require-remote` on that client returns an API error
before launch. Check `client-remote-execution` in `rch capabilities --json`
before offering a remote job.

With `refusal.schema_version` 1, check `source`, `disposition` and the
top-level `error_code` when available. `attempts` lists reservations in
order for this invocation. Associate each `worker_id` and decimal string
`remote_build_id` with `refusal.local_wrapper_id`. An empty list is normal
for classifier rejection or a queue timeout. An attempt can have
`command_started: false` and still lack a release acknowledgement.
`release_acknowledged` describes the reservation only. The terminal journal
and delivery to stdout have separate failure modes.

Treat a missing, null, conflicting or unfamiliar observation as unknown.
Before resubmitting, require a transient cause, owner verification of
the complete history, no starts, acknowledged releases, zero `growth_bytes`
for disk refusals, and permission and budget under the original policy.
An expired deadline alone proves none of these.

When present, `timing.total` matches `duration_ms` and covers earlier attempts
as well. The daemon release uses `pipeline_ms` as its own timing total. Keep
missing counters distinct from zero and check `admission.terminal_acknowledged`
before relying on release. See [the timing example](../../README.md#where-a-remote-build-spends-its-time)
for the clock boundaries.

When delivery succeeds, `rch exec` returns the command's own status. Codes that RCH itself
uses (for example 102 when artifacts or result directories did not come back)
are listed by `rch capabilities --json | jq .data.exit_codes`.

Handle `collection_error` according to `location`. A local validation error
(`RCH-E001`, exit 2) has no payload status. A remote collection error means
the program ran. Preserve the receipt and the original wrapper ID before
attempting [output recovery](../../README.md#did-the-command-fail-or-did-its-output-fail-to-arrive).
Do not infer a delivery failure from exit 102 alone. A program can return
that number with `outcome` set to `completed`.

### Job mode and job rules

`rch exec --job -- <command>` runs a non-compilation command (sharded tests,
fuzzing, benchmarks) on a worker. `--result-dir DIR` (repeatable) syncs a
directory back even when the command fails, and `--require-tool NAME` limits
it to workers that have verified that tool.

The `[jobs]` section in `~/.config/rch/config.toml` or `.rch/config.toml`
sets defaults, and its rules let the hook send matching commands to job mode:

```toml
[jobs]
required_tools = ["clang"]   # added to --require-tool in job mode only
intercept_enabled = true     # default false: rules are ignored

[[jobs.rules]]
name = "cargo-mutants"       # ASCII letters, digits, - _ .; unique
argv_prefix = ["cargo", "mutants"]
required_flags = []          # literal flags that must appear before "--"
result_dirs = ["mutants.out"]
fresh_result_dirs = false
require_tools = ["cargo-mutants"]
output_flag = "--output"     # needs exactly one result_dirs entry
```

The first matching rule wins and the compilation classifier takes precedence.
A rule with an unknown field is a config error, not ignored. A match is
rewritten to `rch exec --job --result-dir=... [--fresh-result-dirs]
[--require-tool=...] -- <argv>`. `rch admit -- <command>` shows which rule
matches without running anything. The README sections
[Job Mode](../../README.md#job-mode-non-compilation-workloads) and
[Opt-in job interception](../../README.md#opt-in-job-interception) cover
matching, output paths and recovery in full.

### Saving selected file digests with a job receipt

On Unix, use `--result-digest` before the workload separator to save what the
publisher recorded for a file. The option requires remote execution, a job
with declared result directories, and JSON or TOON output. It works with
incremental, fresh and mapped results. A mapped job still uses the original
relative paths. Detached jobs and mock transports cannot supply this receipt.

```bash
rch --format=json capabilities |
  jq -e 'any(.data.features[]; .name == "job-result-digests-v1" and .enabled)' &&
rch --format=json exec --job --result-dir reports \
  --result-digest reports/test.json -- ./verify.sh > receipt.json
```

Keep the single stdout document even on a nonzero exit. The program and
collection retain their original status. An empty directory can succeed.
An exit of 102 can be the program's own result. On `collection_error`,
`payload_exit_code` preserves the program's exit separately.

The optional `result_digests` object has version 1. When its status is
`available`, each requested path appears once in path order. A file's
`historical` value is `published` with a lowercase BLAKE3 digest, `absent`
from a completed publication, or `unavailable` with a reason. The whole
observation can also be `unavailable`, for example while terminal
acknowledgment is pending. Acknowledgment records journal state. A broken
stdout stream can still leave an incomplete document.

To require exactly one matching report, compare the saved job identity
and digest against independently expected values. Supply the build ID as
a decimal string. This example requires successful execution and delivery.

```bash
jq -e --arg wrapper "$WRAPPER" --arg build "$BUILD" --arg worker "$WORKER" \
  --arg command "$COMMAND_FINGERPRINT" --arg digest "$EXPECTED_BLAKE3" '
  .admission as $a | .result_digests as $d |
  .location == "remote" and .outcome == "completed" and .remote_exit_code == 0 and
  .worker_id == $worker and $a.strict_remote == true and $a.terminal_acknowledged == true and
  $a.local_wrapper_id == $wrapper and $a.remote_build_id == $build and
  $a.worker_id == $worker and $a.caller_command_fingerprint == $command and
  $d.version == 1 and $d.status == "available" and
  $d.wrapper_id == $wrapper and $d.remote_build_id == $build and
  $d.worker_id == $worker and $d.command_fingerprint == $command and
  $d.payload_exit_code == 0 and $d.wrapper_exit_code == 0 and $d.delivery == "delivered" and
  ($digest | test("^[0-9a-f]{64}$")) and
  $d.files == [{"relative_path":"reports/test.json","result_dir":"reports",
                "historical":"published","blake3":$digest}]
' receipt.json
```

This evidence describes historical publication, including unchanged files.
For a current comparison use `rch jobs show "$WRAPPER" --verify-result reports/test.json`
while the dispatcher retains the journal. Missing fields on older clients or
unsupported versions provide no evidence. Never retry a job just because a
receipt is missing or incomplete. Omit the option for the original behavior.

Repeat the option for 1–64 distinct files under 1–64 distinct, non-overlapping
directories. Use normalized printable ASCII paths without backslashes, glob
patterns or traversal. Each file path has 2–64 components, at most 4096 bytes,
and must lie strictly inside one root. The combined file names may use 16 KiB.
The compact JSON extension has a 96 KiB limit. Admission reserves 4096 bytes
plus 512 per file and the JSON-escaped lengths of both path and root for each
file. Oversized requests fail before selection. Evidence that exceeds the
limit at runtime is unavailable as a whole.

### Looking up a digest after losing stdout

If you saved the whole receipt, use it directly. After checking the admission
and delivery as above, compare the selected hash with `b3sum reports/test.json`
at the actual destination. A later edit can change the bytes there.

If a later reader lost its copy, use the original dispatcher's retained
history for the strict remote job.
Check for `job-result-digest-lookup-v1` in `rch --format=json capabilities`.
For example, a supervisor that saved the original receipt before forwarding
it to a pipe can read the expected identity from that private copy.

```bash
wrapper=$(jq -er '.admission.local_wrapper_id' saved.json) &&
build=$(jq -er '.admission.remote_build_id | strings' saved.json) &&
worker=$(jq -er '.admission.worker_id' saved.json) &&
fingerprint=$(jq -er '.admission.caller_command_fingerprint' saved.json) &&
rch --format=json jobs show "$wrapper" \
  --expect-build-id "$build" --expect-worker "$worker" \
  --expect-command-fingerprint "$fingerprint" \
  --result-digest reports/test.json
```

Keep the build ID as a decimal string throughout. Converting a number such as
`30154070756951249` through floating point can select the wrong attempt.
An independent trusted admission record for the original invocation also
works. Supply the fingerprint whenever the record includes it.

Exit 0 means the saved identity matched and the selected history was read.
Check `data.result_digests` exactly as for `exec`, including each file,
delivery and payload status. A delivered program exit of 102 differs from a
collection failure after exit 102. The lookup never reads today's output
files. Use `--verify-result` separately to compare current contents.

If the original pipe failed before anyone saved an identity, a matching
command, path or recent jobs listing cannot establish which attempt ran.
With only the wrapper, the same selector returns exit 1 and
`data.observed_admission` when available. Reconcile this observation with an
independent record before claiming a match. Without the wrapper, stop.
Missing, busy, pending, unsupported or contradictory history yields no
digest. Inspection never contacts a daemon or worker, starts a command,
recovers a job or extends retention. Use `jobs recover` only for confirmed
pending delivery of that same wrapper.

## Reading RCH's state

### JSON and TOON output

The global flags `--json` (`-j`) and `--format json|toon` (`-F`) switch a
command to machine output. `RCH_JSON=1` and `RCH_OUTPUT_FORMAT=json|toon` do
the same from the environment; `TOON_DEFAULT_FORMAT=toon` makes plain `--json` emit TOON. JSON
output uses one envelope:

```json
{
  "api_version": "1.0",
  "timestamp": 1796698624,
  "command": "status",
  "success": true,
  "data": { "...": "..." }
}
```

On failure `data` is replaced by `error`, with `code` (for example
`RCH-E504`), `category`, `message`, `details` and `remediation`.

For example, `rch status --json` puts the posture (`remote_ready`,
`degraded`, `local_only` or `admission_closed`) at `.data.posture` and the
worker counts at `.data.daemon.daemon.workers_healthy` and `.workers_total`.
Per-worker state is in `.data.daemon.workers[]` and active alerts in
`.data.daemon.alerts[]`.

For discovery:

- `rch capabilities --json`: commands, output formats, environment variables,
  exit codes, reason-code families and recommended commands.
- `rch --schema <command>`: the JSON Schema for that command's output.
- `rch --help-json [command]`: the CLI structure as JSON.
- `rch robot-docs guide`: the agent handbook.

### Daemon event stream

`rch queue --follow --json` (Unix only) prints the daemon's events as they
happen, one JSON object per line:

```json
{"event":"build_started","data":{"build_id":30142547074483251,"project_id":"myapp-2649b4f7","worker_id":"css","command":"cargo test -p core","local_wrapper_id":"rchw-04c00b71-bb06-49df-b67b-cdea597a4223","slots":2},"timestamp":"2026-12-08T02:54:33.275747+00:00"}
```

| `event` | `data` fields |
|---|---|
| `build_queued`, `build_queue_resumed` | `queue_id`, `project_id`, `command`, `queued_at`, `position`, `slots_needed` |
| `build_queue_removed` | `queue_id`, `project_id`, `reason` (`timeout` adds `waited_secs`) |
| `build_started` | `build_id`, `project_id`, `worker_id`, `command`, `local_wrapper_id`, `slots` |
| `build_heartbeat` | `build_id`, `project_id`, `worker_id`, `phase`, `detail`, `progress_counter`, `progress_percent` |
| `build_completed` | `build_id`, `project_id`, `worker_id`, `command`, `exit_code`, `duration_ms`, `location` (`Remote` or `Local`) |
| `build_preparation_completed` | Same fields, for a build that ended before its command started |

The stream also carries other events (`telemetry:update`, `benchmark_*`,
`cancellation_*`, `repo_convergence.*`, `process_triage.*` and more); skip
names you do not handle. The event names and fields follow the daemon's code
and have no schema version. `build_id` and `queue_id` are 64-bit integers
that do not fit in a JavaScript number.

To read the stream without `rch`, connect to the daemon's Unix socket
(`general.socket_path`), write `GET /events\n`, skip the header lines up to
the first blank line, then read one event per line. The socket is readable
only by its owner, and the TCP status API below does not serve `/events`.

### HTTP endpoints

`rchd` serves `/metrics` (Prometheus), `/health`, `/ready` and `/budget` on
`127.0.0.1`, port 9100 by default. `rchd --metrics-port N` changes the port
and `0` turns it off. The [monitoring guide](../guides/monitoring.md#prometheus-integration)
covers the metrics.

The optional `[api]` listener serves `/status`, `/workers/capabilities`,
`/workers/config` and `/repo-convergence/status` over TCP to other machines
on a tailnet, behind a bearer token. See
[`[api]` in the configuration guide](../guides/configuration.md#api--daemon-status-api-over-the-tailnet).

### OpenTelemetry

Set `RCH_OTEL_ENABLED=1` and `RCH_OTEL_EXPORTER_OTLP_ENDPOINT` (or the
standard `OTEL_EXPORTER_OTLP_ENDPOINT`) in the environment of `rchd` or
`rch doctor --reliability` to push metrics over OTLP/gRPC.
`RCH_OTEL_EXPORT_INTERVAL_SECS` defaults to 30 and `OTEL_SERVICE_NAME` to
`rchd` for the daemon and `rch` for the CLI. Export only starts when both the
switch and an endpoint are set. Metrics only; there is no span or log export.
Details are in the [monitoring guide](../guides/monitoring.md#opentelemetry-otlp-export).

## Notifications

RCH has two independent webhook senders. Neither sends build events.

### Worker alert webhooks (`[alerts.webhook]`)

The daemon raises an alert when a worker's health changes and can POST it to
one URL. It reads this from its `config.toml` (normally
`~/.config/rch/config.toml`) at startup, so restart `rchd` after a change.

```toml
[alerts]
enabled = true                  # default true
suppress_duplicates_secs = 300  # default 300

[alerts.webhook]
url = "https://hooks.example.com/rch"
secret = "change-me"            # optional; enables the signature header
timeout_secs = 5                # default 5
retry_count = 3                 # default 3 retries after the first attempt
events = ["worker_offline", "all_workers_offline"]   # default [] = all
```

| `event` | `severity` | Raised when |
|---|---|---|
| `worker_offline` | `error` | A worker becomes unreachable |
| `worker_degraded` | `warning` | A worker becomes degraded |
| `circuit_open` | `warning` | A worker's circuit breaker opens |
| `all_workers_offline` | `critical` | Every configured worker is unreachable |

```json
{
  "event": "worker_offline",
  "timestamp": "2026-12-07T09:31:21.128762+00:00",
  "severity": "error",
  "message": "Worker 'css' is offline: Connection failed: ...",
  "worker_id": "css",
  "details": { "alert_id": "e0a72564-2aac-4e81-910d-fdab423773f4" }
}
```

`worker_id` is omitted for `all_workers_offline`, and `timestamp` is when the
alert was first raised. The request carries `Content-Type: application/json`,
`User-Agent: rchd-alerts/1.0` and, when `secret` is set,
`X-Signature-256: sha256=<hex>`, the HMAC-SHA256 of the raw body keyed by the
secret. Timeouts, connection errors, HTTP 429 and 5xx are retried with
backoff starting at 100 ms; other errors are not.

Alerts are sent when raised, not when they clear, and the same alert is not
sent again within `suppress_duplicates_secs`. The secret is stored in the
config file. The body is RCH's own JSON, not a Slack or Discord message, so a
chat webhook URL needs a relay in between.

### Reliability verdict webhooks (`[doctor.webhooks]`)

`rch doctor --reliability --watch` re-runs the reliability checks every
`--watch-interval` seconds (default 5) and posts to each endpoint whose
`on_transitions` matches a change of verdict (`healthy`, `degraded`,
`failing`). Only the watch mode sends; a single `rch doctor` run does not.
The endpoints are read from `config.toml` when the watch starts.

```toml
[doctor.webhooks]
max_inflight = 16                  # default 16; deliveries over this are dropped

[[doctor.webhooks.endpoints]]
name = "ops"
url = "https://hooks.example.com/rch-doctor"
format = "generic_json"            # default; or "slack", "pagerduty"
on_transitions = ["any_to_failing", "any_to_healthy"]   # [] never fires
retry_max = 3                      # default 3
retry_backoff_ms = 200             # default 200, doubles per retry
timeout_ms = 5000                  # default 5000
enabled = true                     # default true
signing_secret_env = "RCH_DOCTOR_WEBHOOK_SECRET"   # optional
bearer_token_env = "RCH_DOCTOR_WEBHOOK_TOKEN"      # optional
# routing_key_env = "PD_ROUTING_KEY"               # required for "pagerduty"
```

The `*_env` fields name environment variables; the secrets themselves never
go in the config. If a named variable is unset, that endpoint is skipped and
the skip is logged; it is never sent unsigned. With `signing_secret_env` the
request carries `X-RCH-Signature: sha256=<hex>`, the HMAC-SHA256 of the raw
body. With `bearer_token_env` it carries `Authorization: Bearer <token>`.
HTTP 408, 429 and 5xx are retried.

The `generic_json` body:

```json
{
  "schema_version": "1.0.0",
  "ts": "2026-12-07T10:31:00.123456+00:00",
  "host": "dispatcher-1",
  "scope": ["all"],
  "transition": { "from": "healthy", "to": "degraded" },
  "verdict": "degraded",
  "summary": "RCH reliability healthy → degraded on dispatcher-1",
  "diagnostics": [
    { "code": "RCH-R007", "severity": "warning", "category": "topology", "message": "15/19 workers are healthy" }
  ]
}
```

`slack` sends a Block Kit message. `pagerduty` sends a PagerDuty Events API v2
event: `trigger` for `degraded` (severity `warning`) or `failing` (`critical`),
and `resolve` for `healthy`, deduplicated per host. A resolve is only sent if
`on_transitions` includes a transition to healthy. The full predicate list is
in the [monitoring guide](../guides/monitoring.md#reliability-verdict-webhooks).

## Not built

Earlier versions of this page documented the following. None of them exist in
RCH. The config sections among them load without an error, because RCH
ignores unknown keys, and do nothing.

- `[[hooks.pre_build]]`, `[[hooks.post_build]]` and `[[hooks.select_worker]]`,
  and the variables they were said to receive (`RCH_PROJECT`, `RCH_COMMAND`,
  `RCH_ESTIMATED_CORES`, `RCH_AVAILABLE_WORKERS`, `RCH_BUILD_SUCCESS`,
  `RCH_BUILD_ERROR`). RCH runs no user script before or after a build. Wrap
  the command instead, for example a script that runs
  `rch --json exec -- cargo build` and acts on the last line.
- A `[webhooks]` section with `build.started`, `build.completed`,
  `build.failed` and `worker.status_change` events and an `X-RCH-Timestamp`
  header. Build events are available from the
  [event stream](#daemon-event-stream); worker changes from the
  [alert webhooks](#worker-alert-webhooks-alertswebhook).
- A `BuildReporter` trait, `Daemon::with_reporters`, and `[[reporters]]`
  entries of type `datadog`, `statsd` or `file`. Use Prometheus or OTLP, or
  read the event stream.
- `[integrations.pagerduty]`. PagerDuty is a `format` of the
  [reliability verdict webhooks](#reliability-verdict-webhooks-doctorwebhooks).
- `RCH_LAST_BUILD_WORKER`. Read `worker_id` from `rch --json exec` instead.
- An `/alerts` endpoint for Prometheus Alertmanager to post to.
- `rch config set webhooks.endpoint`, `RCH_TEST_HOOK`, and an
  `integration_hooks` test suite.

To steer worker selection, use `[selection]` (`strategy` and `weights`),
`RCH_WORKER` / `RCH_WORKERS` to limit commands to named workers, or
`rch exec --worker ID` for one exact worker. See
[Worker Selection](custom-worker-selection.md).
