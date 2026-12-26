# Monitoring Guide

This guide covers monitoring RCH in production environments.

## Built-in Monitoring

### Status Commands

```bash
# Daemon, posture, worker and slot counts, build totals, alerts and issues
rch status

# Plus a row per worker: status, circuit state, slots, SpeedScore, pressure
rch status --workers

# Plus active builds and the 10 most recent builds
rch status --jobs

# Active builds and builds waiting for a worker
rch queue

# Desired vs. live fleet, the dominant problem, long-absent workers
rch status --fleet

# Operator remediation view: what needs a human, what is self-healing
rch status --remediation

# One-line verdict with an exit code (0 ready, 1 degraded, 2 not ready)
rch check
```

`rch status` already includes the build totals and success rate over the
daemon's retained history (the last 100 builds unless `rchd` was started with
a different `--history-capacity`). Circuit states are in the `--workers`
table.

### Fleet-wide Reliability

`rch doctor --reliability` checks the **local** machine. To assess the whole
fleet in one command, `rch fleet doctor --reliability` fans out over SSH to
every worker, runs the per-worker reliability doctor in parallel, and
aggregates the results. The fleet verdict is the **worst** per-worker verdict;
an unreachable worker counts as `failing` (you cannot prove a worker you could
not reach is healthy).

```bash
# Fleet-wide health (worst verdict wins)
rch fleet doctor --reliability

# Machine-readable envelope (per-worker drill-down under data.per_worker)
rch fleet doctor --reliability --json

# Narrow check across all workers
rch fleet doctor --reliability --scope pressure,topology

# Only specific workers
rch fleet doctor --reliability --workers css,bil

# Apply remediations fleet-wide (requires the confirmation gate)
rch fleet doctor --reliability --fix --fleet-confirm
```

Probes run with bounded concurrency (≤16 simultaneous SSH sessions) and a
per-worker timeout (`--worker-timeout`, default 10s); a stalled worker is
reported as `unreachable` rather than hanging the command. `--fix` is a
fleet-wide mutation and requires `--fleet-confirm`; without it the command
runs check-only.

### JSON Output

`rch status --json` (or `rch --json status`) prints the whole status in RCH's
JSON envelope. `--workers` and `--jobs` only change the human view; the JSON
always carries everything. Output from a live 19-worker fleet, cut to one
entry per list and a few fields per entry:

```json
{
  "api_version": "1.0",
  "timestamp": 1796711043,
  "command": "status",
  "success": true,
  "data": {
    "schema_version": "1.1.0",
    "posture": "degraded",
    "posture_description": "Some workers unavailable or pressure-blocked, partial remote capability",
    "daemon": {
      "daemon": {
        "pid": 57097, "uptime_secs": 75231, "version": "2.1.37",
        "workers_total": 19, "workers_healthy": 15,
        "slots_total": 51, "slots_available": 8
      },
      "workers": [
        { "id": "ts1", "status": "healthy", "circuit_state": "closed",
          "used_slots": 4, "total_slots": 4, "speed_score": 54.56,
          "pressure_state": "warning", "pressure_disk_free_gb": 125.69 }
      ],
      "active_builds": [
        { "id": 30142547074483668, "project_id": "o0-br-080-readiness-beads_rust-906d9015",
          "worker_id": "ts1", "command": "... test --locked --all-features ...",
          "started_at": "2026-12-08T06:23:43.166587+00:00", "slots": 2 }
      ],
      "queued_builds": [
        { "id": 9253514583929259566, "project_id": "rev-o0-fsqlite-deep-subquery-probe-a025dba5",
          "position": 1, "slots_needed": 3, "wait_time": "1h 10m" }
      ],
      "recent_builds": [
        { "worker_id": "trj", "command": "... cargo test --locked ...",
          "exit_code": 1, "duration_ms": 64197, "location": "remote" }
      ],
      "alerts": [
        { "kind": "worker_offline", "severity": "error", "worker_id": "hz4", "state": "active",
          "message": "Worker 'hz4' is offline: Health command deadline exceeded after 10s" }
      ],
      "issues": [
        { "severity": "error", "summary": "Worker 'hz4' is unreachable",
          "remediation": "rch workers probe hz4", "worker_id": "hz4" }
      ],
      "stats": { "total_builds": 100, "success_count": 3, "failure_count": 97,
                 "remote_count": 100, "local_count": 0, "avg_duration_ms": 357693 }
    },
    "remediation_hints": [
      { "reason_code": "partial_capacity", "severity": "warning",
        "message": "Operating at reduced capacity: 15/19 workers healthy, 2 pressure-blocked",
        "suggested_action": "Use rch status --workers --json pressure hints before retrying heavy builds" }
    ]
  }
}
```

| Value | jq path |
|---|---|
| Posture (`remote_ready`, `degraded`, `local_only`, `admission_closed` or `readiness_unknown`) | `.data.posture` |
| Healthy / configured workers | `.data.daemon.daemon.workers_healthy`, `.workers_total` |
| Slots, all workers / free on workers taking builds now | `.data.daemon.daemon.slots_total`, `.slots_available` |
| Slots in use | `[.data.daemon.workers[].used_slots] \| add` |
| Per worker | `.data.daemon.workers[]` (`id`, `status`, `circuit_state`, `used_slots`, `total_slots`, `speed_score`, `pressure_*`) |
| CPU slots other dispatchers' builds held at the worker's last report (after v2.1.51) | `.data.daemon.workers[].slots_held_elsewhere` |
| Running / queued builds | `.data.daemon.active_builds \| length`, `.data.daemon.queued_builds \| length` |
| Alerts (`state` is `active` or `cleared_pending_clean`) | `.data.daemon.alerts[]` |
| Build totals over the retained history | `.data.daemon.stats` |
| Suggested fixes | `.data.remediation_hints[]` |

Worker `status` is one of `healthy`, `degraded`, `unreachable`, `draining`,
`drained` or `disabled`; `circuit_state` is `closed`, `open` or `half_open`.
`total_slots` is after disk derating, so it can be below the configured
value. The stats are not time-windowed: they cover the builds the daemon
retains. If the daemon is not running, the command exits non-zero and prints
an error envelope (`.success` is `false`, details under `.error`) instead.

Check `.error.context.socket_path` first. A missing socket gives `RCH-E502`
and `socket_state: "missing"`. A refused connection gives `RCH-E500` and
`socket_state: "unresponsive"`. Confirm the configured path with
`rch config get general.socket_path`, then check `rch daemon logs` and
start a stopped daemon with `rch daemon start`.

`rch status --fleet --json` and `rch status --remediation --json` print their
own views (`command` is `status-fleet` or `status-remediation`).

### Daemon Logs

```bash
# Last 50 lines of the daemon log
rch daemon logs

# Last 500 lines
rch daemon logs -n 500
```

`rch daemon logs` prints the end of the log that the running daemon writes to.
It looks in `/tmp/rchd.log`, in `daemon.log` and `logs/daemon.log` in the config
directory, in `daemon.log` in the `rch` cache directory, and then in the user
and system journals. If none of them has a line of the running daemon, it prints
the newest log it found and first says, on stderr, how old it is. The usual
reason is a journal that your account can't read; the warning then names the
`sudo journalctl` command that can. `rch doctor` reports the same as
`daemon_log`.

With `--json`, `current` is `true` or `false`, or `null` when no daemon answers.
`newest_line_at`, `daemon_pid` and `daemon_started_at` show what it compared:

```bash
rch --json daemon logs | jq '.data | {current, newest_line_at, daemon_started_at, warning}'
```

The command has no level or time filter and does not follow; pipe it through
`grep`, or `tail -f` the file it names.


### Doctor: RUSTC_WRAPPER and one-time rebuilds

`rch doctor` reports the state of Cargo's compile-wrapper variables
(`RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`). Their rebuild semantics
differ, and the check explains exactly what each one does — verified
against current cargo by `rch/tests/rustc_wrapper_fingerprint_fixture.rs`:

| Variable | In Cargo fingerprints? | Effect of enable / change / remove |
|---|---|---|
| `RUSTC_WRAPPER` | No | Never forces a rebuild. The wrapper must still exec the real compiler. |
| `RUSTC_WORKSPACE_WRAPPER` | Yes (the value) | First use of a given value compiles the workspace once; reuse is incremental; removal falls back to previously valid artifacts without recompiling. |

What the check reports:

- **Pass** — no wrapper configured, a plain `RUSTC_WRAPPER` that resolves,
  or an unchanged `RUSTC_WORKSPACE_WRAPPER`.
- **Warning** — first observation of a `RUSTC_WORKSPACE_WRAPPER`, its value
  changed since the last doctor run, or the configured wrapper binary is
  missing/unreadable.

The one-time rebuild after enabling or changing a workspace wrapper is
expected behavior (Cargo fingerprints the wrapper value), not a regression.
Doctor persists a small identity marker in the `rch` cache directory
(`~/.cache/rch/` on Linux, `~/Library/Caches/rch/` on macOS) to distinguish
"first observation" from "unchanged" across runs.

```bash
# See the check in machine-readable form
rch doctor --json | jq '.data.checks[] | select(.name == "rustc_wrapper")'
```

## Health Check Script

Use the daemon's admission and capacity snapshot for a fleet check. Counting
unhealthy workers alone would report success for an empty pool or a healthy
fleet with admission closed. A busy pool can report `local_only` while all
slots are reserved. Check `rch queue` before treating that as an outage.

```bash
#!/bin/bash
# rch-health-check.sh

set -o pipefail
if ! posture=$(rch status --workers --json |
    jq -er 'select(.success == true) | .data.posture | strings | select(length > 0)'); then
    echo "CRITICAL: no usable RCH status"
    exit 2
fi

case "$posture" in
    remote_ready) echo "OK: remote workers ready"; exit 0 ;;
    degraded)     echo "WARNING: partial remote capacity"; exit 1 ;;
    *)            echo "CRITICAL: RCH posture $posture"; exit 2 ;;
esac
```

## Metrics Collection

### Prometheus Integration

The daemon serves Prometheus metrics on loopback, at
`http://127.0.0.1:9100/metrics` by default. Choose the port when starting it,
or pass `0` to turn the endpoint off:

```bash
rchd --metrics-port 9100   # the default
rchd --metrics-port 0      # no HTTP metrics or health endpoints
```

Metrics most useful for dashboards and alerts:

| Metric | Labels | Value |
|---|---|---|
| `rch_builds_total` | `result` (`success`, `failure`, `cancelled`), `location` | Completed builds |
| `rch_builds_active` | `location` | Builds running now |
| `rch_build_queue_depth` | | Builds waiting for a worker |
| `rch_build_duration_seconds` | `location` (`remote`) | Duration histogram of the remote builds `rch_builds_total` counts as `success` or `failure`, taken when the build is released |
| `rch_transfer_duration_seconds` | `direction` (`upload`, `download`) | Source upload and artifact download time of each completed remote build, as the hook reports it in the release |
| `rch_transfer_bytes_total` | `direction` (`upload`, `download`) | Bytes each completed remote run moved on the wire, as the hook reports them in the release: the source upload, and the artifacts and declared result directories it downloaded |
| `rch_transfer_files_total` | `direction` (`upload`, `download`) | Files those transfers moved, reported the same way |
| `rch_worker_status` | `worker`, `status` (always `current`) | 1 healthy, 2 degraded or draining, 0 otherwise |
| `rch_worker_state` | `worker` | Current pool at scrape time. 0 unreachable or bypassed, 1 healthy, 2 degraded, 3 draining, 4 drained, 5 disabled |
| `rch_worker_slots_total`, `rch_worker_slots_available` | `worker` | Slots per worker |
| `rch_worker_latency_ms` | `worker` | Health-check latency histogram |
| `rch_worker_last_seen_timestamp` | `worker` | Unix time of the last good health check |
| `rch_circuit_state` | `worker` | 0 closed, 1 half-open, 2 open |
| `rch_circuit_failures_total` | `worker` | Failures recorded against the worker's circuit |
| `rch_circuit_trips_total` | `worker` | Times the circuit opened |
| `rch_circuit_recoveries_total` | `worker` | Times the circuit closed again |
| `rch_decision_latency_seconds` | `decision_type` (`compilation`, `worker_selection`) | Decision latency histogram |
| `rch_decision_budget_violations_total` | `decision_type` | Decisions slower than their budget (5ms compilation, 10ms worker selection) |
| `rch_local_fallback_reason_total` | `reason` | Selections that found no worker (and queue timeouts), by reason |
| `rch_daemon_info` | `version` | Always 1; a scrape proves the daemon is up |
| `rch_daemon_uptime_seconds` | | Seconds since the daemon started, set at each scrape |
| `rch_daemon_connections_active` | | Open connections on the daemon socket, including event subscriptions |

`rch_circuit_state` is sampled at each health check, while the three circuit
counters count every failure and transition, whichever part of the daemon
caused it (health probes, command failures, recovery, admin actions). The
daemon adds them up when it is scraped.

The transfer byte and file counters grow when a remote build is released, by
everything that build moved, so their rate comes in steps. Byte counts are
what went over the wire, compressed by rsync. Releases from older `rch`
clients carry no counts and add nothing; the daemon accepts them as before.
(Compression ratio is not exported because `rch` reports wire bytes rather than
uncompressed payload sizes.)

Command classification happens in the hook, so the daemon has no per-tier
classification metrics: commands the hook rejects never reach it. For the
same reason there is no `decision_type="non_compilation"` latency.
`rch exec` classifies the command again before asking for a worker and sends
that time with the request; it is recorded in
`rch_decision_latency_seconds{decision_type="compilation"}`, once per
command, and the daemon's own worker selection time in
`decision_type="worker_selection"`. An `rch exec --job` is not classified and
sends no time, and neither does a retry on another worker. Older `rch`
clients sent a 0 with every request instead of a measurement; the daemon
ignores a 0.

When a worker selection takes longer than its budget, the daemon logs it, at
most once a minute. After v2.1.51, the field `waited_for` in that line names the
worker probes that it waited for, for example `toolchain check 312 ms`. It says
`no worker` if none took a millisecond.

The `reason` label of `rch_local_fallback_reason_total` is the selection
reason that left a build without a worker: `no_workers_configured`,
`all_workers_unreachable`, `all_circuits_open`, `no_workers_passed_health`,
`all_workers_failed_preflight`, `source_topology_incompatible`,
`all_workers_failed_convergence`, `no_admissible_workers`,
`no_matching_workers`, `no_workers_with_runtime` or `selection_error`; or
`queue_timeout` for a queued build whose wait ran out. Busy workers are not
counted: the build queues.

### OpenTelemetry (OTLP) Export

The doctor and request event metrics (`rch_doctor_*`,
`rch_request_duration_seconds`) are mirrored to an OpenTelemetry collector
over OTLP/gRPC when enabled. The Prometheus inventory remains the single
source of truth — OTLP carries the *same* metric names and labels, so both
exposition surfaces can run simultaneously.

Enable it with environment variables (no config-file change needed):

```bash
export RCH_OTEL_ENABLED=1
# Preferred RCH-specific endpoint var; falls back to the OTel standard
# OTEL_EXPORTER_OTLP_ENDPOINT if unset.
export RCH_OTEL_EXPORTER_OTLP_ENDPOINT="http://localhost:4317"
export OTEL_SERVICE_NAME="rch"               # resource service.name (default: rchd for the daemon, rch for the CLI)
export RCH_OTEL_EXPORT_INTERVAL_SECS=30      # periodic push cadence (default: 30)
```

Set them in the environment of `rchd` or of `rch doctor --reliability`.

Behavior:
- Export activates only when **both** `RCH_OTEL_ENABLED` is truthy **and** an
  endpoint is set. Otherwise the pipeline stays off (Prometheus-only).
- Fail-open: if the exporter cannot be built (bad endpoint, missing runtime),
  RCH logs `otlp.exporter.build_failed` and continues with Prometheus only.
- Histogram bucket boundaries match the Prometheus definitions
  (hook hot-path buckets stay sub-millisecond).

### Custom Metrics Script

Send a sample only when the status report contains all five counts. An
empty fleet uses zero slots. Missing worker rows leave usage unknown.

```bash
#!/bin/bash
# rch-metrics.sh - Run every minute via cron

set -o pipefail
sample=$(rch status --json | jq -er '
  def count: type == "number" and . >= 0 and . == floor;
  select(.success == true) | .data.daemon |
  select((.active_builds | type == "array") and
         (.queued_builds | type == "array") and
         (.workers | type == "array" and all(.[]; .used_slots | count)) and
         (.workers | length) == .daemon.workers_total and
         (.daemon.workers_healthy | count) and (.daemon.slots_total | count)) |
  [(.active_builds | length), (.queued_builds | length),
   .daemon.workers_healthy, .daemon.slots_total,
   ([.workers[].used_slots] | add // 0)] | @tsv') || exit 1
IFS=$'\t' read -r ACTIVE_BUILDS QUEUED_BUILDS HEALTHY_WORKERS TOTAL_SLOTS USED_SLOTS <<<"$sample"

# Send to your metrics system
curl --fail -X POST "https://metrics.example.com/api/v1/push" \
    -d "rch.builds.active=$ACTIVE_BUILDS" \
    -d "rch.builds.queued=$QUEUED_BUILDS" \
    -d "rch.workers.healthy=$HEALTHY_WORKERS" \
    -d "rch.slots.total=$TOTAL_SLOTS" \
    -d "rch.slots.used=$USED_SLOTS"
```

## Alerting

### Alert Conditions

| Condition | Severity | Recommended Action |
|-----------|----------|-------------------|
| Daemon not running | Critical | Auto-restart via systemd |
| All workers unreachable | Critical | Page on-call |
| Worker circuit open | Warning | Investigate, may self-recover |
| Worker degraded | Info | Monitor, check if persists |
| High build queue | Warning | Add workers or reduce load |
| Transfer failures | Warning | Check network |

### Webhook Alerts

The daemon can POST each worker alert it raises to one URL. It reads this at
startup, so restart `rchd` after changing it.

```toml
# ~/.config/rch/config.toml
[alerts.webhook]
url = "https://hooks.example.com/rch"
secret = "change-me"   # optional: adds X-Signature-256: sha256=<HMAC of body>
events = ["worker_offline", "circuit_open", "all_workers_offline"]  # [] = all
```

Events are `worker_offline`, `worker_degraded`, `circuit_open` and
`all_workers_offline`. The body is RCH's own JSON (`event`, `timestamp`,
`severity`, `message`, `worker_id`, `details.alert_id`), not a Slack message.
There is no alert for the daemon itself being down; check that from outside:
`rch daemon status` exits 1 when the daemon is not running, and
`rch --json daemon status` then reports `success: false` with the reason in
`error` (`RCH-E502` no socket, `RCH-E500` a socket nothing answers on). Payloads,
retries and defaults are in
[Integration Points](../extending/integration-hooks.md#worker-alert-webhooks-alertswebhook).

### Reliability Verdict Webhooks

`rch doctor --reliability --watch` continuously re-runs the reliability
probe suite and computes a tri-state verdict (`Healthy` / `Degraded` /
`Failing`). Configure webhooks to fire when the verdict *transitions*, so
on-call hears about it on the next sweep (every `--watch-interval` seconds,
default 5) instead of waiting on a log-shipper pipeline.

```toml
# ~/.config/rch/config.toml
[doctor.webhooks]
# Bound on concurrent in-flight deliveries (shared across endpoints).
# When exhausted, a delivery is dropped and journaled rather than queued
# unboundedly.
max_inflight = 16

[[doctor.webhooks.endpoints]]
name = "ops-slack"
url = "https://hooks.slack.com/services/T0/B0/..."
format = "slack"                 # slack | pagerduty | generic_json
on_transitions = ["healthy_to_degraded", "any_to_failing", "failing_to_healthy"]
retry_max = 3
retry_backoff_ms = 200           # doubles each retry (200, 400, 800, …)
timeout_ms = 5000
enabled = true
# Optional HMAC-SHA256 signing. The named env var holds the secret; the
# signature is sent as `X-RCH-Signature: sha256=<hex>`.
signing_secret_env = "RCH_WEBHOOK_HMAC"

[[doctor.webhooks.endpoints]]
name = "pagerduty-critical"
url = "https://events.pagerduty.com/v2/enqueue"
format = "pagerduty"
on_transitions = ["any_to_failing", "any_to_healthy"]   # the resolve is sent only on a listed transition
# Secrets are NEVER stored in config — only the NAME of the env var that
# holds them is. The runtime reads it at dispatch time.
routing_key_env = "RCH_PAGERDUTY_ROUTING_KEY"
enabled = true
```

**Transition predicates** (`on_transitions`): `healthy_to_degraded`,
`degraded_to_failing`, `any_to_failing`, `any_to_degraded`,
`failing_to_healthy`, `degraded_to_healthy`, `any_to_healthy`,
`any_to_any`. An empty list never fires; `enabled = false` is a
per-endpoint kill switch. The implicit baseline for the first sweep is
`Healthy`, so a watch session that starts in a bad state still pages.

Every delivery attempt (and its outcome) is journaled to the
`rch::doctor::webhook` tracing target for post-mortem audit. Webhook
dispatch is fail-open: a misconfigured or unreachable endpoint never
affects the watch loop's verdict or exit code.

### Email Alerts

```bash
#!/bin/bash
# rch-alert.sh

if ! rch daemon status >/dev/null 2>&1; then
    echo "RCH daemon is down on $(hostname)" | \
        mail -s "CRITICAL: RCH Daemon Down" oncall@example.com
fi
```

### PagerDuty Integration

```bash
#!/bin/bash
# Alert to PagerDuty on critical issues

PD_KEY="your-pagerduty-integration-key"

if ! rch daemon status >/dev/null 2>&1; then
    curl -X POST "https://events.pagerduty.com/v2/enqueue" \
        -H "Content-Type: application/json" \
        -d "{
            \"routing_key\": \"$PD_KEY\",
            \"event_action\": \"trigger\",
            \"payload\": {
                \"summary\": \"RCH daemon down on $(hostname)\",
                \"severity\": \"critical\",
                \"source\": \"$(hostname)\"
            }
        }"
fi
```

## Dashboards

### Grafana Dashboard

Import the provided Grafana dashboard from `docs/observability/grafana-dashboard.json`:

```bash
# Import via Grafana UI:
# 1. Go to Dashboards > Import
# 2. Upload the JSON file or paste its contents
# 3. Select your Prometheus data source
```

Key panels included:
1. **Overview** - Reachable workers and slot utilization per dispatcher, active builds, queue depth
2. **Build Metrics** - Throughput by result and of selections that found no worker, duration percentiles
3. **Worker Metrics** - Slots per worker, health check latency, status
4. **Decision Latency (SLA Critical)** - P95/P99 for worker selection (<10ms) and compilation (<5ms)
5. **Circuit Breaker** - State per worker, trip/recovery events
6. **Transfer Metrics** - Upload/download throughput and duration
7. **API Metrics** - Request rate by endpoint, active connections

The Build Throughput panel's "No Worker (local fallback)" series is
`rch_local_fallback_reason_total`: selections that found no worker, and
queued builds that timed out. Local runs the hook decides without asking the
daemon, such as when the daemon is unreachable, are not in it. The daemon
has no latency for non-compilation commands, which the hook decides alone
([Prometheus Integration](#prometheus-integration)).

### Prometheus AlertManager Rules

Give each dispatcher a distinct `(job, instance)` pair. Label each RCH
target at scrape time so even a failed first scrape identifies the
dispatcher. For a Prometheus process on the same host as one daemon, use
the following entry under `scrape_configs`.

```yaml
- job_name: rch
  static_configs:
    - targets: ["127.0.0.1:9100"]
      labels:
        rch_dispatcher: "true"
```

Check that each daemon exports `rch_worker_state` for its configured
workers before enabling the worker rules. The last-probe gauge
`rch_worker_status` combines several states and cannot identify deliberate
maintenance. The scrape reads pool membership even when probes skip a
disabled worker. Removed workers disappear on the next scrape. An empty
pool produces no worker series.

The **Reachable Workers** panel sums one or zero per worker using PromQL
`bool` comparisons. An in-service worker contributes one when healthy or
degraded. A bypassed or unreachable worker contributes zero. Draining,
drained and disabled workers contribute zero and stay outside the outage
and slot calculations. The alert takes the maximum state over the remaining
workers. A maximum of zero means every one of them is unreachable. With no
workers in service there is no maximum and no outage page. Check the
individual states in **Worker Status** to distinguish those cases.

| Alert | Condition for one dispatcher | Hold |
|---|---|---|
| `RchAllWorkersDown` | At least one in-service worker and none reachable | 2m |
| `RchWorkerDown` | One worker unreachable or bypassed | 5m |
| `RchWorkerDegraded` | One worker degraded | 10m |
| `RchDaemonDown` | Prometheus reports `up = 0` | 1m |
| `RchDaemonMetricsMissing` | Scrape succeeds but lacks `rch_daemon_uptime_seconds` | 1m |
| `RchDispatcherMissing` | Expected target has no current `up` series | 1m |

`rch:dispatcher_expected` remembers a labeled target or observed RCH uptime
for one hour. Disappearance timing starts once Prometheus considers the
series stale. A planned retirement can trigger the discovery warning during
that hour. Silence the retiring pair if appropriate. After an hour with no
observations the pair ages out. Permanent inventory monitoring requires
an external list of expected targets.

Check the rule syntax and evaluate outage, maintenance and recovery
examples with Prometheus's rule tester from the repository root.

```bash
promtool check rules docs/observability/prometheus-alerts.yaml
promtool test rules docs/observability/prometheus-alerts.test.yaml
```

Deploy the alert rules from `docs/observability/prometheus-alerts.yaml`:

```bash
# Add to your Prometheus alerting rules configuration:
cp docs/observability/prometheus-alerts.yaml /etc/prometheus/rules/rch-alerts.yaml

# Or include via prometheus.yml:
# rule_files:
#   - "rules/rch-alerts.yaml"
```

Alert groups:
- **rch-worker-health** - Worker offline, stale, degraded alerts
- **rch-circuit-breaker** - Circuit breaker open, high trip rate
- **rch-build-health** - Failure rate, queue depth alerts
- **rch-decision-latency-sla** - CRITICAL alerts for latency SLA breaches
- **rch-transfer** - Slow transfer warnings
- **rch-daemon** - Daemon down, high connection count
- **rch-slot-utilization** - Capacity planning alerts

There is no rule for the 1ms non-compilation budget, because the daemon never
sees those decisions (the hook handles pass-through locally).

### Terminal Dashboard

Use the built-in TUI:

```bash
rch dashboard
```

Or a simple watch:

```bash
watch -n 5 'rch status --workers'
```

## Log Analysis

### Key Log Patterns

```bash
# Errors and warnings in the last 2000 lines
rch daemon logs -n 2000 | grep -E 'ERROR|WARN'

# Circuit breaker events
rch daemon logs -n 2000 | grep -i circuit

# Everything about one worker
rch daemon logs -n 2000 | grep -w my-worker
```

To see why a worker was chosen, start `rchd` with
`RUST_LOG=rchd::selection=debug`; see
[Worker Selection](../extending/custom-worker-selection.md#seeing-the-decision).

### Log Shipping

Forward logs to your log aggregation system:

```bash
# For systemd journals
journalctl --user -u rchd -f | nc logstash.example.com 5000

# Or configure rsyslog/fluentd/filebeat
```

### Log Levels

The daemon takes its level from its environment: `RCH_LOG_LEVEL`
(`error`, `warn`, `info`, `debug`, `trace`; default `info`), or a full
`RUST_LOG` filter, which wins when set. `rchd --verbose` means `debug`.

```bash
RCH_LOG_LEVEL=debug rchd
RUST_LOG=info,rchd::selection=debug rchd
```

`[general] log_level` in `config.toml` sets the level for `rch` commands, not
for the daemon.

## Periodic Health Reports

Generate daily reports:

```bash
#!/bin/bash
# rch-daily-report.sh

echo "RCH Daily Report - $(date)"
echo "=========================="
echo

echo "Status, build totals and workers:"
rch status --workers --no-color

echo
echo "Recent errors:"
rch daemon logs -n 5000 | grep ERROR | tail -50
```

Schedule with cron:
```cron
0 9 * * * /path/to/rch-daily-report.sh | mail -s "RCH Daily Report" team@example.com
```

## Capacity Planning

### Track Usage Trends

```bash
# Every 5 minutes, one compact JSON line per sample
*/5 * * * * rch status --json | jq -c . >> /var/log/rch/metrics.jsonl
```

Analyze for patterns:
```bash
# Average slot utilization per hour
jq -r 'select(.success and .data.daemon.daemon.slots_total > 0)
       | [((.timestamp / 3600 | floor) * 3600 | todate),
          ([.data.daemon.workers[].used_slots] | add) / .data.daemon.daemon.slots_total]
       | @csv' /var/log/rch/metrics.jsonl | \
    datamash -t, groupby 1 mean 2
```

`timestamp` is Unix seconds, so the first column is the start of each hour.
Samples taken while the daemon was down have `success: false` and are
skipped.

### Scale Triggers

Consider adding workers when:
- Average slot utilization > 80%
- Build queue regularly > 0
- P95 build wait time > 30s

Consider reducing workers when:
- Average slot utilization < 30%
- Workers frequently idle
- Cost optimization needed
