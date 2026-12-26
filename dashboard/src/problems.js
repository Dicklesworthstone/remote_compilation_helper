/**
 * Fleet problems, derived ONCE and consumed everywhere.
 *
 * Plain JavaScript on purpose: this file is imported by the browser bundle
 * (`src/App.tsx`, via the sibling `problems.d.ts`) AND by `tools/llm-view.mjs`
 * (the `/api/fleet` function and the `npm run llm` CLI). The health/posture
 * classifiers are still duplicated between `src/derive.ts` and
 * `tools/llm-view.mjs` for historical reasons and kept in step by
 * `tests/parity.mjs`; everything built ON TOP of those verdicts lives here so a
 * problem an agent is told about is, by construction, the same problem an
 * operator sees on screen.
 *
 * The shape is written for an agent that reads nothing else:
 *
 *   severity  critical | warn         critical = builds are (or will be) landing
 *                                     locally, or capacity is silently gone
 *   kind      dotted, stable          branch on it: `dev.*` is a dev machine
 *                                     problem, `worker.*` a worker problem,
 *                                     `build.*` a hung build, `fleet.*` a
 *                                     fleet-wide root cause, `snapshot.*` this
 *                                     feed itself
 *   target    machine / worker / build id
 *   detail    one line, human and machine readable
 *   since     ISO time the daemon first raised it, when known ("" otherwise)
 *   action    the command to run to fix or confirm it ("" when none)
 *   on        WHERE to run `action`: a dev machine id, "collector" (the box that
 *             runs the snapshot), or "" when the action is informational
 *
 * Every field is always present (strings, never null) so the TOON tabular
 * encoding stays a fixed-width table and a consumer can index by column.
 */

export const SEVERITY_RANK = { critical: 0, warn: 1, info: 2 };

// CommandTimingBreakdown from rchd. The optional eighth build slot starts
// with a version so an unfamiliar layout never assigns a time to the wrong
// phase. Keep the order shared by the collector, browser and agent view.
const TIMING_V1 = [
  "classify", "select", "pre_sync", "sync_up", "pre_exec", "exec",
  "confirm", "sync_down", "cleanup", "total",
];
const measuredMs = (v) => Number.isSafeInteger(v) && v >= 0;

export function packBuildTiming(timing) {
  if (!timing || typeof timing !== "object" || Array.isArray(timing)) return null;
  const values = TIMING_V1.map((key) => measuredMs(timing[key]) ? timing[key] : null);
  return values.some(measuredMs) ? [1, ...values] : null;
}

export function buildTimingFields(slot) {
  if (!Array.isArray(slot) || slot[0] !== 1) return {};
  const timing_ms = {};
  TIMING_V1.forEach((key, i) => {
    if (measuredMs(slot[i + 1])) timing_ms[key] = slot[i + 1];
  });
  return Object.keys(timing_ms).length ? { timing_ms } : {};
}

// rchd carries its normalized cap in a reserved tag. A merged worker can
// contain another dispatcher's tags, including in pre-cap snapshots.
export function workerTags(tags) {
  return Array.isArray(tags)
    ? tags.filter((t) => typeof t === "string" && !t.startsWith("max_build_growth_gib:"))
    : [];
}

export function validGrowthCap(value) {
  return Number.isInteger(value) && value > 0 && value <= 0xffffffff;
}

// A merged worker with the same ID may name a different SSH endpoint.
export function growthCap(d, worker, endpoint) {
  const caps = d?.pool_growth_caps_v1;
  if (!d?.reachable || d.config_degraded || !worker || !caps || typeof caps !== "object" ||
      Array.isArray(caps) || !Object.hasOwn(caps, worker)) return null;
  const cap = caps[worker];
  if (!validGrowthCap(cap?.max_build_growth_gib) ||
      (cap.source !== "daemon" && cap.source !== "workers.toml") ||
      typeof cap.host !== "string" || !cap.host || typeof cap.user !== "string" || !cap.user ||
      (endpoint && (cap.host !== endpoint.host || cap.user !== endpoint.user))) return null;
  return { max_build_growth_gib: cap.max_build_growth_gib, source: cap.source };
}

// Administrative restrictions are local to the dispatching daemon. Neither
// a positive slot count nor the fleet-wide status establishes local policy.
export function placementHold(status) {
  const normalized = typeof status === "string" ? status.toLowerCase() : null;
  switch (normalized) {
    case "pinned_only":
    case "draining":
    case "drained":
    case "disabled":
      return normalized;
    default:
      return null;
  }
}

function poolHolds(d) {
  const holds = d?.pool_holds_v1;
  if (!d?.reachable || !holds || typeof holds !== "object" || Array.isArray(holds)) return null;
  const rows = [];
  for (const [worker, value] of Object.entries(holds)) {
    const hold = placementHold(value);
    if (!worker || !hold) return null;
    rows.push({ worker, hold });
  }
  return rows;
}

export function poolPolicy(d) {
  const worker_holds = poolHolds(d);
  const worker_conflicts = Array.isArray(d.pool_conflicts_v1)
    ? d.pool_conflicts_v1.filter((w) => typeof w?.id === "string" && w.id && w.caps && w.pressure &&
      (w.status == null || typeof w.status === "string"))
    : [];
  const growth_caps = [];
  for (const worker of Object.keys(d.pool_growth_caps_v1 ?? {})) {
    const cap = growthCap(d, worker);
    if (cap) growth_caps.push({ worker, ...cap });
  }
  const workers_pinned_only = worker_holds?.filter(({ hold }) => hold === "pinned_only").length ?? null;
  // A local-only verdict can also come from build history. Only explain it
  // as a reservation when the whole pool matches the same observation.
  const total = d.daemon?.workers_total;
  const reserved = d.posture === "local_only" && total > 0 && d.daemon.workers_healthy === 0 &&
    d.daemon.slots_available === 0 && workers_pinned_only === total && worker_holds?.length === total;
  return {
    worker_conflicts,
    worker_holds,
    growth_caps,
    workers_pinned_only,
    reservationReason: reserved ? "All workers are reserved for pinned jobs. Automatic placement is unavailable." : null,
  };
}

export function holdsByWorker(dispatchers) {
  const index = new Map();
  for (const d of dispatchers ?? []) {
    for (const { worker, hold } of poolHolds(d) ?? []) {
      if (!index.has(worker)) index.set(worker, new Map());
      index.get(worker).set(d.id, hold);
    }
  }
  return index;
}

export function pinReason(status, holds) {
  const observers = [];
  for (const [dev, hold] of holds ?? []) {
    if (hold === "pinned_only") observers.push(dev);
  }
  if (observers.length) {
    const first = observers.slice(0, 3).join(", ");
    const more = observers.length > 3 ? ` and ${observers.length - 3} more` : "";
    return `pinned only on ${first}${more} (automatic placement paused)`;
  }
  return status === "pinned_only" ? "pinned only (automatic placement paused)" : null;
}

export function mountLabel(mount) {
  if (!mount?.mount_point) return null;
  return mount.fs_type ? `${mount.mount_point} (${mount.fs_type})` : mount.mount_point;
}

/** Only complete, physically consistent pairs contribute to fleet capacity. */
export function diskUsagePct(sample) {
  const free = sample?.disk_free_gb;
  const total = sample?.disk_total_gb;
  if (!Number.isFinite(free) || !Number.isFinite(total) || total <= 0 || free < 0 || free > total) return null;
  return ((total - free) / total) * 100;
}

// Old collectors rounded free space to whole GiB and stored zero even if
// nobody reported. Only a matching snapshot can disambiguate its last point.
export function historyDiskFree(point, snap) {
  const free = point?.disk_free_gb;
  if (!Number.isFinite(free) || free < 0) return null;
  if (Object.hasOwn(point, "disk_reporting_workers")) {
    const n = point.disk_reporting_workers;
    return Number.isSafeInteger(n) && n > 0 && Number.isSafeInteger(point.workers) && n <= point.workers ? free : null;
  }
  if (free > 0) return free;
  return point.t && point.t === snap.generated_at && diskUsagePct(snap.totals) != null
    ? snap.totals.disk_free_gb : null;
}

// Only the legacy percentage-based classifier knows the capacity disk
// caused the verdict. The daemon can also flag /tmp, memory or disk IO.
export function pressureReason(pressure, diskUsedPct, fallback) {
  const reason = pressure.reason ? `pressure: ${pressure.reason}` : null;
  if (!pressure.state && diskUsedPct != null) {
    return reason ?? `disk ${diskUsedPct.toFixed(0)}% full`;
  }
  const trigger = mountLabel(pressure.mounts_v1?.trigger);
  return trigger ? `${reason ?? fallback} on ${trigger}` : reason ?? fallback;
}

/** A cancellation target must be an exact decimal u64, never a rounded JSON
 * number. Large strings from old active-build snapshots also lack provenance:
 * their collectors used String(number), which cannot restore lost digits. */
export function exactBuildId(value, exactText = false) {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? String(value) : null;
  }
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(value)) return null;
  const id = BigInt(value);
  if (id > 18446744073709551615n || (!exactText && id > BigInt(Number.MAX_SAFE_INTEGER))) return null;
  return value;
}

// Only retain the bounded fields from BuildCancellationMetadata. The daemon
// can preserve a confirmed command failure while cancelling the abandoned
// wrapper, and a bare exit 130 does not establish a cancellation.
const cancelOrigins = ["user", "timeout", "stuck_detector", "queue_eviction"];
const cancelReasons = [...cancelOrigins, "phantom_build_forgotten"];
const forgetOrigins = ["operator", "automatic"];
function cancellationSummary(c) {
  if (!c || !cancelReasons.includes(c.reason_code)) return null;
  const origins = c.reason_code === "phantom_build_forgotten" ? forgetOrigins : cancelOrigins;
  return {
    reason_code: c.reason_code,
    ...(origins.includes(c.origin) && { origin: c.origin }),
    ...(["completed", "failed", "forgotten"].includes(c.final_state) && { final_state: c.final_state }),
    ...(["none", "term", "remote_kill", "sigkill"].includes(c.escalation_stage) &&
      { escalation_stage: c.escalation_stage }),
    ...(typeof c.remote_kill_attempted === "boolean" && { remote_kill_attempted: c.remote_kill_attempted }),
    ...(typeof c.cleanup_ok === "boolean" && { cleanup_ok: c.cleanup_ok }),
  };
}

export function packBuildCompletion(record) {
  const id = exactBuildId(record?.id, true);
  const cancellation = cancellationSummary(record?.cancellation);
  if (cancellation) return [1, id, cancellation];
  return id === null ? null : [1, id];
}

export function buildCompletionFields(slot) {
  if (!Array.isArray(slot) || slot[0] !== 1) return {};
  const id = exactBuildId(slot[1], true);
  const cancellation = cancellationSummary(slot[2]);
  return { ...(id !== null && { id }), ...(cancellation && { cancellation }) };
}

// Match rch_common::job_identity::canonical_wrapper exactly. Never trim,
// truncate or case-fold an identifier used to select a local journal.
export function canonicalWrapper(value) {
  return typeof value === "string" && value.length === 41 &&
    /^rchw-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value) ? value : null;
}

export function orphanStatus(tuple, exactIds) {
  if (!Array.isArray(tuple) || tuple[8] !== false || tuple[16] == null) return null;
  return tuple[16] === "orphaned" && exactBuildId(tuple[0], exactIds) !== null
    ? "orphaned" : "unverified";
}

export function orphanNotice(row) {
  if (row.orphan_status === "orphaned") {
    return "The daemon marked this build orphaned. Restart skips it and preserves ownership. The command may still be running on the worker.";
  }
  if (row.orphan_status === "unverified") {
    return "The snapshot could not match this build to restart admission. Check the live daemon.";
  }
  return null;
}

export function jobInspection(row) {
  const id = canonicalWrapper(row?.local_wrapper_id);
  if (id) return `rch jobs show ${id}`;
  return row?.orphan_status ? "rch daemon admission status --json" : null;
}

// SelectionBlocker groups belong to one queue row. Preserve the daemon's
// order and exact worker IDs, including workers missing from a later poll.
// Only copy complete groups and the two public fields into the snapshot.
function queueLabel(value) {
  return typeof value === "string" && value.trim() !== "" && !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(value);
}

export function queueBlockers(value) {
  if (!Array.isArray(value)) return [];
  const groups = [];
  for (const group of value) {
    const workers = group?.workers;
    if (!queueLabel(group?.cause) || !Array.isArray(workers) || !workers.length || !workers.every(queueLabel)) continue;
    groups.push({ cause: group.cause, workers: [...workers] });
  }
  return groups;
}

// Follow rch queue's stale_slot_warning. A snapshot can suggest checking
// delivery, but only the local journal can establish that it is pending.
export function jobRecoveryHint(b) {
  const id = canonicalWrapper(b?.local_wrapper_id);
  const slots = b?.detector_slots_owned;
  if (!id || !isHookDead(b) || b.heartbeat_stale !== true || b.progress_stale !== true ||
      !Number.isInteger(slots) || slots < 1 || slots > 0xffffffff || b.slots !== slots) return null;
  return `If the wrapper has stopped and delivery is still pending, run rch jobs recover ${id}.`;
}

/**
 * Catalogue of every `kind` this module can emit, with what it means and what
 * fixes it. Served verbatim by `/api/fleet?view=help` so an agent can learn the
 * vocabulary from the endpoint itself instead of from this file.
 */
export const PROBLEM_KINDS = {
  "snapshot.stale": {
    severity: "critical",
    meaning: "This feed is over an hour old; nothing below can be trusted as current.",
    fix: "Re-run the collector on the box that publishes the dashboard.",
  },
  "snapshot.timestamp_unreadable": {
    severity: "critical",
    meaning: "The snapshot's generated_at is not a valid timestamp; treat the feed as untrusted.",
    fix: "Inspect the collector output; republish.",
  },
  "fleet.degraded": {
    severity: "warn",
    meaning:
      "Two or more dev machines report partial remote capability for the SAME worker-side reason. One root cause, not N machine problems — fix the listed workers.",
    fix: "Act on the worker.* rows; the dev machines recover on their own.",
  },
  "dev.unreachable": {
    severity: "critical",
    meaning:
      "The collector could not get `rch status` from this dev machine (ssh failed, rch missing, or rchd down). Its builds may be running locally with nobody watching.",
    fix: "`ssh <id> true` if the transport failed; otherwise `rch daemon start` on the box.",
  },
  "dev.local-only": {
    severity: "critical",
    meaning:
      "Automatic placement is unavailable, or under half of this machine's recent builds went to the pool.",
    fix: "Check reservations with `rch status --workers`. A pinned-only pool still accepts a single explicit pin subject to normal checks. Use `rch doctor` to investigate other failures.",
  },
  "dev.degraded": {
    severity: "warn",
    meaning:
      "This dev machine sees partial remote capability (some workers unavailable or pressure-blocked) for a reason not shared fleet-wide.",
    fix: "Read its remediation hints (`rch status --json` on the box).",
  },
  "dev.admission-closed": {
    severity: "warn",
    meaning: "The daemon is accepting no new remote builds, even if workers are healthy. Builds may be waiting or refused; this does not imply local compilation.",
    fix: "Inspect the admission blocker with `rch status --json` before changing maintenance or ownership state.",
  },
  "dev.hook_missing": {
    severity: "critical",
    meaning:
      "Claude Code's PreToolUse hook is NOT installed on this dev machine. Critical when no working cargo shim is installed either (nothing is intercepted); warn when the shim still covers cargo (only bun/gcc/make/nix builds from agents run locally).",
    fix: "`rch hook install` on the box.",
  },
  "dev.shim_missing": {
    severity: "warn",
    meaning:
      "The cargo shim is not installed, so builds started by scripts/Makefiles (not via a hooked tool call) run locally.",
    fix: "`rch shim install` on the box.",
  },
  "dev.shim_stale": {
    severity: "warn",
    meaning: "The cargo shim is installed but out of date or shadowed by another cargo on PATH.",
    fix: "`rch shim install` on the box (re-installs and re-orders PATH).",
  },
  "dev.unmanaged_local_builds": {
    severity: "critical",
    meaning:
      "A recent Linux dispatcher scan found Cargo or rustc processes without an rch ancestor or a managed fallback marker.",
    fix: "Run `rch shim status --json` on the dispatcher and check hook coverage and PATH order.",
  },
  "dev.daemon_version_skew": {
    severity: "warn",
    meaning: "This dev machine runs a different rch version from the rest of the fleet.",
    fix: "`rch update` on the box (or `rch update --fleet` from any box).",
  },
  "dev.doctor_failed": {
    severity: "critical",
    meaning:
      "`rch doctor` reports FAILED checks on this dev machine (hook, daemon socket, config, SSH keys...).",
    fix: "`rch doctor --fix` when a failing check is fixable; otherwise `rch doctor` and read the message.",
  },
  "dev.doctor_warnings": {
    severity: "warn",
    meaning: "`rch doctor` reports warnings on this dev machine.",
    fix: "`rch doctor` on the box.",
  },
  "dev.collection_error": {
    severity: "warn",
    meaning:
      "The box answered `rch status` but one of the other probes failed (metrics endpoint, workers list, doctor, shim, hook). Some columns for this machine are UNKNOWN, not fine.",
    fix: "`rch doctor` on the box; the detail names the probe that failed.",
  },
  "dev.worker_conflict": {
    severity: "warn",
    meaning: "Dispatchers report different SSH hosts or users for the same worker ID. Fleet totals exclude that ID.",
    fix: "Compare `rch workers list --json` on the reporting machines. Use a distinct worker ID for each endpoint.",
  },
  "dev.active_incomplete": {
    severity: "warn",
    meaning: "The active build list or its worker attribution is incomplete. Build counts are lower bounds.",
    fix: "Inspect `rch queue --json` on the reporting dev machine.",
  },
  "worker.offline": {
    severity: "critical",
    meaning:
      "A dispatcher reports the worker unreachable or its circuit open, or no dispatcher has seen it for over an hour. Other dispatchers may still have slots.",
    fix: "Compare slots by dev machine and run `rch workers probe <id>` from the affected machine.",
  },
  "worker.critical": {
    severity: "critical",
    meaning:
      "A dispatcher reported critical pressure, or disk usage reached 95% without a pressure verdict. Dispatchers decide admission independently.",
    fix: "Compare slots by dev machine and check `rch status --workers` on the affected machine. For disk pressure, check the trigger mount with `df -h` on the worker.",
  },
  "worker.warn": {
    severity: "warn",
    meaning:
      "Pressure warning, disk ≥88%, load ≥2× cores, recent failures, half-open circuit, a drain or pinned-only reservation, or stale telemetry.",
    fix: "Check the reported cause. A pinned-only worker requires a single explicit worker pin. Leave intentional reservations in place.",
  },
  "worker.convergence_drift": {
    severity: "warn",
    meaning:
      "This worker is missing repositories that a dev machine's builds depend on (repo convergence not ready).",
    fix: "`rch doctor --reliability` on the dev machine that reported it.",
  },
  "build.hook_dead": {
    severity: "critical",
    meaning:
      "The daemon reported a stopped hook for a build it still listed as active.",
    fix: "Inspect the local journal with `rch jobs show <wrapper-id>` on the reporting dev machine. Check `rch daemon admission status --json` for orphaned builds and `rch -v queue` for current slot ownership.",
  },
  "build.stalled": {
    severity: "warn",
    meaning:
      "An active build has stopped heartbeating and progressing, or has made no progress for 30+ minutes with the daemon's stall detector fairly confident.",
    fix: "Inspect the journal and `rch -v queue` on the reporting dev machine. A quiet build with a fresh heartbeat may still be working.",
  },
};

const s = (v) => (v == null ? "" : String(v));

/**
 * The stall rules, in ONE place. The dev-machine card, the drawer, the
 * diagnose view and the problem list all ask these, and a build the agent is
 * told is stalled must be the build the card flags.
 */
export function isHookDead(b) {
  return b?.hook_alive === false;
}
export function isStalledBuild(b) {
  if (!b || isHookDead(b)) return false;
  if (b.heartbeat_stale === true && b.progress_stale === true) return true;
  return b.progress_stale === true && (b.build_age_secs ?? 0) > 1800 && (b.confidence ?? 0) >= 0.5;
}

// Old collectors sent only the first 40 details. Those snapshots cannot
// establish the health of the missing tail. Never infer a cancellation ID
// for a counted problem that has no retained detail.
export function activeCounts(d, worker = null) {
  const all = d.active_records ?? [];
  const summary = d.active_summary;
  const records = worker == null ? all : all.filter((b) => b.worker_id === worker);
  const count = worker == null ? null : summary?.by_worker?.find(([id]) => id === worker);
  const observed = worker == null ? summary?.observed : count?.[1];
  const dead = worker == null ? summary?.hook_dead : count?.[2];
  const stalled = worker == null ? summary?.stalled : count?.[3];
  const visibleDead = records.filter(isHookDead).length;
  const visibleStalled = records.filter(isStalledBuild).length;
  const complete = summary?.complete ?? ((d.active_builds ?? 0) <= all.length);
  const unattributed = summary?.unattributed ?? all.filter((b) => !b.worker_id).length;
  return {
    observed: Math.max(observed ?? 0, records.length),
    hook_dead: Math.max(dead ?? 0, visibleDead),
    stalled: Math.max(stalled ?? 0, visibleStalled),
    complete: complete && (worker == null || !unattributed),
    unattributed,
    hidden_dead: Math.max(0, (dead ?? 0) - visibleDead),
    hidden_stalled: Math.max(0, (stalled ?? 0) - visibleStalled),
  };
}

// Build rows are already scoped by worker or dispatcher before expansion,
// including problems beyond the detail limit. Snapshot health applies to all.
function problemTouches(p, id) {
  if (p.kind.startsWith("build.") || p.kind.startsWith("snapshot.") || p.kind === "dev.active_incomplete") {
    return true;
  }
  const lc = id.toLowerCase();
  const t = p.target.toLowerCase();
  if (t === lc || t.startsWith(`${lc}:`) || p.on.toLowerCase() === lc) return true;
  // Match a whole root-cause worker ID so w1 does not claim w10's row.
  if (p.kind === "fleet.degraded") {
    const named = (p.detail.split("— fix ")[1] ?? "").split(",").map((x) => x.trim().toLowerCase());
    return named.includes(lc);
  }
  return false;
}

/** The survey has its own clock. Refreshing /status never refreshes /proc. */
export function compilerSurvey(d, now = Date.now()) {
  const s = d.compiler_survey;
  const count = (n) => Number.isSafeInteger(n) && n >= 0 ? n : null;
  const timestamp = (n) => count(n) && n <= 8.64e15 ? n : null;
  const observed = timestamp(s?.observed_unix_ms);
  const age = observed == null ? null : now - observed;
  const attributed = s?.source === "linux_proc" && s.scope === "unmanaged_dispatcher_compilers";
  const refresh = ["fresh", "cached", "failed"].includes(s?.refresh) ? s.refresh : "unknown";
  const raw = count(s ? s.raw_count : d.shim?.local_builds_running);
  let reason = null;
  if (!d.reachable || refresh === "failed") reason = "refresh_failed";
  else if (!attributed) reason = raw == null ? "unavailable" : "unattributed";
  else if (s.reason != null) {
    // Keep diagnostics bounded. Never copy a probe's stderr or a private path.
    reason = ["unsupported_platform", "not_dispatcher", "role_unknown", "scan_failed",
      "stale", "clock_skew", "invalid_sample"].includes(s.reason) ? s.reason : "invalid_sample";
  } else if (age == null || refresh === "unknown" || count(s.count) == null) reason = "invalid_sample";
  else if (age < -30_000) reason = "clock_skew";
  else if (age >= 900_000) reason = "stale";

  const last = attributed && count(s.count) != null && (reason == null || reason === "stale") && observed
    ? s : s?.last_success;
  return {
    source: attributed ? "linux_proc" : raw == null ? null : "legacy",
    scope: attributed ? "unmanaged_dispatcher_compilers" : null,
    observed_unix_ms: observed,
    age_seconds: age == null ? null : Math.floor(Math.max(0, age) / 1000),
    refresh, reason, count: reason ? null : s.count, raw_count: raw,
    last_success: count(last?.count) != null && timestamp(last.observed_unix_ms)
      ? { count: last.count, observed_unix_ms: last.observed_unix_ms } : null,
  };
}

/** A partial survey can establish a lower bound, but never a clean fleet. */
export function compilerTotals(devs, now = Date.now()) {
  let known = 0, running = 0;
  for (const d of devs) {
    const { count } = compilerSurvey(d, now);
    if (count != null) {
      known++;
      running += count;
    }
  }
  return {
    local_builds_running: running || (known && known === devs.length ? 0 : null),
    compiler_surveys_known: known,
    compiler_surveys_total: devs.length,
  };
}

export function recordLocation(value) {
  const location = typeof value === "string" ? value.toLowerCase() : "";
  return location === "remote" || location === "local" ? location : "unknown";
}

// One dispatcher's retained history, newest first. Other workers and rows
// without a confirmed remote location must not consume this worker's slots.
export function recentWorkerBuilds(builds, workerId) {
  return builds
    .filter((b) => b.worker_id === workerId && recordLocation(b.location) === "remote")
    .slice(0, 5);
}

// Sum only the retained counters. Each dispatcher can have a different
// oldest completion, so this sum has no common elapsed-time denominator.
export function retainedCoverage(devs) {
  let reporting = 0, complete = 0, remote = 0, local = 0, unknown = 0;
  for (const dev of devs) {
    if (!dev.reachable || !dev.build_stats) continue;
    const records = buildWindow({ build_stats: dev.build_stats });
    reporting++;
    if (records.complete) complete++;
    remote += records.remote;
    local += records.local;
    unknown += records.unknown;
  }
  return { reporting, complete, remote, local, unknown };
}

/**
 * The share of commands that got their result from a worker, by the rule of
 * `rch status`: nobody waits any more for a command that was cancelled or
 * stopped while it waited, and a running one still may get its result. Rounded
 * down, so 100 means all of them.
 */
export function commandShare(c) {
  const owed = c ? c.answered + c.ran_here + c.refused + c.no_result + c.client_lost : 0;
  return { owed, pct: owed > 0 ? Math.floor((c.answered * 100) / owed) : null };
}

/** `commandShare` in words, with what became of the other commands. */
export function commandSummary(c) {
  if (!c) {
    return { share: "Unavailable. Either rch is older than 2.1.51 or its status did not answer.", others: null };
  }
  const { owed, pct } = commandShare(c);
  const others = [
    [c.ran_here, "ran locally"],
    [c.refused, "refused"],
    [c.no_result, "ended without a result"],
    [c.client_lost, "lost their client on a worker"],
    [c.left_waiting, "stopped while they waited for a worker"],
    [c.cancelled, "cancelled"],
    [c.running, "running or waiting"],
  ].filter(([count]) => count > 0).map(([count, what]) => `${count} ${what}`);
  return {
    share: pct != null
      ? `${c.answered} of ${owed} got their result from a worker (${pct}%)`
      : others.length ? "None has ended yet." : "No counted commands in the last 24 hours.",
    others: others.length ? others.join(" · ") : null,
  };
}

/** The fleet's counts. A machine that does not report could have run anything
 * locally, so the percentage waits until all of them do. */
export function commandCoverage(devs) {
  const total = { answered: 0, ran_here: 0, refused: 0, no_result: 0, client_lost: 0 };
  const windows = new Set();
  let reporting = 0;
  for (const d of devs) {
    if (!d.reachable || !d.commands) continue;
    reporting++;
    if (d.commands.window_hours != null) windows.add(d.commands.window_hours);
    for (const key of Object.keys(total)) total[key] += d.commands[key];
  }
  const { owed, pct } = commandShare(total);
  const complete = reporting > 0 && reporting === devs.length && windows.size <= 1;
  return { reporting, complete, owed, ...total, pct: complete ? pct : null };
}

// Each tuple is a completion record. A retry can add another record, while
// a refusal can leave none. Neither window measures unique submitted commands.
export function buildWindow(d) {
  const rows = Array.isArray(d.builds) ? d.builds : [];
  const recent = rows.length > 0;
  const count = (n) => Number.isSafeInteger(n) && n >= 0;
  const s = d.build_stats;
  let remote = 0, local = 0, dated = 0, first = Infinity, last = -Infinity;
  for (const row of rows) {
    if (!Array.isArray(row)) continue;
    const location = recordLocation(row[2]);
    if (location === "remote") remote++;
    if (location === "local") local++;
    const ms = typeof row[6] === "string" ? Date.parse(row[6]) : NaN;
    if (Number.isFinite(ms)) {
      dated++;
      first = Math.min(first, ms);
      last = Math.max(last, ms);
    }
  }
  if (!recent) {
    remote = count(s?.remote) ? s.remote : 0;
    local = count(s?.local) ? s.local : 0;
  }
  const known = remote + local;
  const total = recent ? rows.length : Math.max(known, count(s?.total) ? s.total : 0);
  const complete = recent ? known === total : Boolean(s && s.locations_complete !== false &&
    count(s.remote) && count(s.local) && count(s.total) && known === s.total);
  const scope = recent ? "recent" : s ? "retained" : null;
  return {
    scope, remote, local, total, unknown: total - known, complete, dated,
    first_ms: dated ? first : null,
    last_ms: dated ? last : null,
    remotePct: complete && total > 0 ? (remote / total) * 100 : null,
  };
}

/** Is anything on this box intercepting cargo without the hook? */
function shimCovers(d) {
  return d?.shim?.installed === true && d.shim.on_path !== false;
}

/** Does an ssh/transport failure explain an unreachable machine, or did rch itself fail? */
function isTransportError(msg) {
  return /(^|[\s:])ssh[:\s]|command failed: ssh|route to host|connection refused|connection reset|connection timed out|timed out|permission denied|host key|killed by/i.test(
    msg,
  );
}

function row(severity, kind, target, detail, extra = {}) {
  return {
    severity,
    kind,
    target: s(target),
    detail: s(detail),
    since: s(extra.since),
    action: s(extra.action),
    on: s(extra.on),
  };
}

function fmtSecs(sec) {
  if (sec == null || !Number.isFinite(sec)) return "?";
  const n = Math.max(0, Math.round(sec));
  if (n < 60) return `${n}s`;
  if (n < 3600) return `${Math.round(n / 60)}m`;
  return `${Math.round(n / 360) / 10}h`;
}

/** The most common daemon version among reachable dev machines, and who is off it. */
export function fleetVersion(devs) {
  const counts = new Map();
  for (const d of devs) {
    const v = d?.daemon?.version;
    if (d?.reachable && v) counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  let modal = null;
  let best = -1;
  // Ties break on the HIGHER version so a half-rolled fleet flags the machines
  // that have NOT been updated yet, never the ones that have. Compared as
  // numeric segments: "1.0.60" is newer than "1.0.9", whatever string order says.
  const seg = (v) =>
    String(v)
      .split(/[.\-+]/)
      .map((x) => (Number.isFinite(Number(x)) ? Number(x) : 0));
  const newer = (a, b) => {
    const sa = seg(a),
      sb = seg(b);
    for (let i = 0; i < Math.max(sa.length, sb.length); i++) {
      const d = (sa[i] ?? 0) - (sb[i] ?? 0);
      if (d !== 0) return d;
    }
    return 0;
  };
  for (const [v, n] of [...counts.entries()].sort((a, b) => b[1] - a[1] || newer(b[0], a[0]))) {
    if (n > best) {
      modal = v;
      best = n;
    }
  }
  const off = devs
    .filter((d) => d?.reachable && d?.daemon?.version && d.daemon.version !== modal)
    .map((d) => `${d.id}@${d.daemon.version}`);
  return {
    version: modal,
    machines: best < 0 ? 0 : [...counts.values()].reduce((a, b) => a + b, 0),
    off_version: off,
  };
}

/**
 * @param input.workers  merged workers, each carrying its classifier verdict
 *                       as `health` and `reason` (llm-view) or `healthReason`
 *                       (derive.ts)
 * @param input.devs     dispatchers, each carrying `level` and `reason` /
 *                       `levelReason`, plus the EXPANDED records the wire
 *                       tuples decode to: `remediation_hints`,
 *                       `alert_records`, `issue_records`, `active_records`
 * @param input.snapshotValid  false when generated_at was unparseable
 * @param input.ageSeconds     snapshot age from the caller's clock
 * @param input.staleAfter     seconds after which the snapshot is a problem
 */
export function buildProblems({
  workers,
  devs,
  now = Date.now(),
  snapshotValid = true,
  ageSeconds = 0,
  staleAfter = 3600,
  target = null,
}) {
  let problems = [];
  let hiddenDead = 0, hiddenStalled = 0;
  const reachable = devs.filter((d) => d.reachable);
  const wReason = (w) => w.reason ?? w.healthReason ?? "";
  const dReason = (d) => d.reason ?? d.levelReason ?? "";

  // --- what rch itself knows about each worker: advice, and since when ------
  // hints: worker -> {action, on}, most severe first, first reporter wins
  const HINT_RANK = { critical: 0, error: 0, warning: 1, warn: 1, info: 2 };
  const adviceFor = new Map();
  for (const d of reachable) {
    for (const h of d.remediation_hints ?? []) {
      if (!h?.worker_id || !h.suggested_action) continue;
      const rank = HINT_RANK[String(h.severity ?? "").toLowerCase()] ?? 3;
      const prev = adviceFor.get(h.worker_id);
      if (!prev || rank < prev.rank)
        adviceFor.set(h.worker_id, { rank, action: h.suggested_action, on: d.id });
    }
  }
  // Typed issue scope is authoritative; regex fallback is only for old tuples.
  for (const d of reachable) {
    for (const i of d.issue_records ?? []) {
      const worker = Object.hasOwn(i, "worker_id")
        ? i.worker_id : /Worker '([^']+)'/.exec(i?.summary ?? "")?.[1];
      if (!worker || !i.remediation || adviceFor.has(worker)) continue;
      adviceFor.set(worker, { rank: 9, action: i.remediation, on: d.id });
    }
  }
  // alerts: worker -> earliest first_seen among ACTIVE alerts
  const sinceFor = new Map();
  for (const d of reachable) {
    for (const a of d.alert_records ?? []) {
      if (!a?.worker_id || !a.first_seen) continue;
      if (a.state && String(a.state).toLowerCase() !== "active") continue;
      const prev = sinceFor.get(a.worker_id);
      if (!prev || a.first_seen < prev) sinceFor.set(a.worker_id, a.first_seen);
    }
  }

  // --- snapshot itself ------------------------------------------------------
  if (!snapshotValid) {
    problems.push(
      row(
        "critical",
        "snapshot.timestamp_unreadable",
        "snapshot",
        "generated_at is not a valid timestamp; treat this snapshot as untrusted",
        { action: "scripts/deploy-vercel.sh", on: "collector" },
      ),
    );
  } else if (ageSeconds > staleAfter) {
    problems.push(
      row(
        "critical",
        "snapshot.stale",
        "snapshot",
        `snapshot is ${Math.round(ageSeconds / 60)}m old; re-run the collector`,
        { action: "scripts/deploy-vercel.sh", on: "collector" },
      ),
    );
  }

  // --- workers --------------------------------------------------------------
  // The workers that can actually put a dev machine into a degraded posture:
  // rch derives that posture from workers it counts as unhealthy or
  // pressure-blocked, never from a mere warning (high load, a half-open
  // circuit). A planned reservation or drain alone calls for no repair.
  // Independent evidence of a fault on the same worker still counts.
  const rootCauseWorkers = workers.filter(
    (w) =>
      w.health === "critical" ||
      w.health === "offline" ||
      (w.status && !placementHold(w.status) && !["healthy", "busy"].includes(String(w.status).toLowerCase())),
  );
  for (const w of workers) {
    if (w.health !== "critical" && w.health !== "offline" && w.health !== "warn") continue;
    const advice = adviceFor.get(w.id);
    let detail = wReason(w);
    if (w.recovery_in_secs != null && w.recovery_in_secs > 0)
      detail += ` — circuit retries in ${fmtSecs(w.recovery_in_secs)}`;
    if (w.bypass) detail += ` — bypass ${w.bypass}`;
    if (w.pressure?.confidence && w.pressure.confidence !== "high" && w.health !== "offline") {
      detail += ` (${w.pressure.confidence} confidence)`;
    }
    const action = advice?.action ?? (w.health === "offline" ? `rch workers probe ${w.id}` : "");
    problems.push(
      row(w.health === "warn" ? "warn" : "critical", `worker.${w.health}`, w.id, detail, {
        since: sinceFor.get(w.id),
        action,
        // `on` names a machine only when there is something to run there.
        on: action ? (advice?.on ?? reachable[0]?.id ?? "") : "",
      }),
    );
  }

  // --- dev machines ---------------------------------------------------------
  const degraded = reachable.filter((d) => d.level === "degraded");
  // One root cause, not N: when several machines are degraded FOR THE SAME
  // REASON and the pool itself has workers that can cause it, the machines are
  // SYMPTOMS. Emit a single fleet-level row naming the workers to fix, instead
  // of one warning per machine that all say the same thing. Machines degraded
  // for different reasons keep their own rows — collapsing those would hide a
  // distinct fault behind a generic one.
  const sameReason =
    degraded.length >= 2 && degraded.every((d) => dReason(d) === dReason(degraded[0]));
  const collapseDegraded = sameReason && rootCauseWorkers.length > 0;
  if (collapseDegraded) {
    problems.push(
      row(
        "warn",
        "fleet.degraded",
        "fleet",
        `${degraded.length} of ${reachable.length} dev machines see partial remote capability; ` +
          `root cause is worker-side — fix ${rootCauseWorkers.map((w) => w.id).join(", ")}`,
        { action: "", on: "" },
      ),
    );
  }

  for (const d of devs) {
    const errs = Array.isArray(d.collection_errors) ? d.collection_errors : [];
    if (d.level === "unreachable") {
      const first = errs[0] ?? "";
      const transport = isTransportError(first);
      // rch answered but rchd did not -> start it; anything else on the box is
      // a doctor question, not a guess.
      const daemonDown = /daemon|not running|socket|E_DAEMON/i.test(first);
      problems.push(
        row("critical", "dev.unreachable", d.id, dReason(d), {
          action: transport ? `ssh ${d.id} true` : daemonDown ? "rch daemon start" : "rch doctor",
          on: transport ? "collector" : d.id,
        }),
      );
      continue;
    }
    if (d.level === "admission-closed") {
      problems.push(
        row("warn", "dev.admission-closed", d.id, dReason(d), { action: "rch status --json", on: d.id }),
      );
    } else if (d.level === "local-only") {
      problems.push(
        row("critical", "dev.local-only", d.id, dReason(d), {
          action: d.reservationReason ? "rch status --workers" : "rch doctor", on: d.id,
        }),
      );
    } else if (d.level === "degraded" && !collapseDegraded) {
      problems.push(
        row("warn", "dev.degraded", d.id, dReason(d), { action: "rch status --json", on: d.id }),
      );
    }

    if (d.hook && d.hook.claude_code === false) {
      // Without the hook, only the cargo shim can intercept. If the shim is
      // installed and first on PATH, cargo is still covered and only non-cargo
      // commands (bun test, gcc, make, nix) run locally: a warning. With no
      // working shim either, nothing is intercepted: critical.
      const covered = shimCovers(d);
      problems.push(
        row(
          covered ? "warn" : "critical",
          "dev.hook_missing",
          d.id,
          covered
            ? "Claude Code PreToolUse hook is not installed — the cargo shim still intercepts cargo, but bun/gcc/make/nix builds from agents run locally"
            : "Claude Code PreToolUse hook is not installed and no working cargo shim — nothing is intercepted on this box",
          { action: "rch hook install", on: d.id },
        ),
      );
    }
    if (d.shim) {
      if (d.shim.installed === false) {
        problems.push(
          row(
            "warn",
            "dev.shim_missing",
            d.id,
            "cargo shim not installed — script/Makefile builds run locally",
            { action: "rch shim install", on: d.id },
          ),
        );
      } else if (
        d.shim.installed === true &&
        (d.shim.up_to_date === false || d.shim.on_path === false)
      ) {
        const why =
          d.shim.up_to_date === false ? "out of date" : "shadowed by another cargo on PATH";
        problems.push(
          row("warn", "dev.shim_stale", d.id, `cargo shim ${why}`, {
            action: "rch shim install",
            on: d.id,
          }),
        );
      }
      const { count: n, age_seconds: age } = compilerSurvey(d, now);
      if (n > 0) {
        problems.push(
          row(
            "critical",
            "dev.unmanaged_local_builds",
            d.id,
            `${n} compiler process${n === 1 ? "" : "es"} outside rch at the last scan (${age}s ago)`,
            { action: "rch shim status --json", on: d.id },
          ),
        );
      }
    }
    if (d.doctor) {
      const failing = d.doctor.failing ?? [];
      const named = failing
        .slice(0, 3)
        .map((c) => `${c[0]}: ${c[2] ?? c[1]}`)
        .join("; ");
      const more = failing.length > 3 ? ` (+${failing.length - 3} more)` : "";
      const fixable = failing.some((c) => c[3] === true);
      if (d.doctor.failed > 0) {
        problems.push(
          row(
            "critical",
            "dev.doctor_failed",
            d.id,
            `${d.doctor.failed} doctor check${d.doctor.failed === 1 ? "" : "s"} failed — ${named}${more}`,
            { action: fixable ? "rch doctor --fix" : "rch doctor", on: d.id },
          ),
        );
      } else if (d.doctor.warnings > 0) {
        problems.push(
          row(
            "warn",
            "dev.doctor_warnings",
            d.id,
            `${d.doctor.warnings} doctor warning${d.doctor.warnings === 1 ? "" : "s"} — ${named}${more}`,
            { action: "rch doctor", on: d.id },
          ),
        );
      }
    }
    for (const w of d.worker_conflicts ?? []) {
      const critical = w.health === "critical" || w.health === "offline";
      const reason = wReason(w);
      problems.push(row(
        critical ? "critical" : "warn", "dev.worker_conflict", d.id,
        `${w.id} points to ${w.user || "?"}@${w.host || "?"} here and differs on another dispatcher. ` +
          `Fleet totals exclude this ID. Local status is ${w.health}${reason && reason !== w.health ? ` (${reason})` : ""}.`,
        { action: "rch workers list --json", on: d.id },
      ));
    }
    if (errs.length > 0) {
      problems.push(
        row(
          "warn",
          "dev.collection_error",
          d.id,
          `probe failed: ${errs.slice(0, 3).join("; ")}${errs.length > 3 ? ` (+${errs.length - 3} more)` : ""} — those columns are unknown, not fine`,
          { action: "rch doctor", on: d.id },
        ),
      );
    }
    // Scope first. A worker may have a dead build beyond another worker's
    // forty retained rows, even when none of its own details fit.
    const owner = !target || (target.type !== "worker" && d.id === target.id);
    if (!owner && target.type === "dev_machine") continue;
    const worker = owner ? null : target.worker_id ?? target.id;
    const counts = activeCounts(d, worker);
    hiddenDead += counts.hidden_dead;
    hiddenStalled += counts.hidden_stalled;
    if (!counts.complete) {
      problems.push(row(
        "warn", "dev.active_incomplete", d.id,
        "Some active builds could not be inspected or attributed. Check the live queue.",
        { action: "rch queue --json", on: d.id },
      ));
    }
    for (const b of d.active_records ?? []) {
      if (worker != null && b.worker_id !== worker) continue;
      const id = exactBuildId(b.id, true);
      const inspect = jobInspection(b);
      const who = `${b.project ?? "?"} on ${b.worker_id ?? "?"}`;
      if (isHookDead(b)) {
        const notice = orphanNotice(b);
        const recovery = jobRecoveryHint(b);
        const held = b.slots != null ? ` (${b.slots} ${b.slots === 1 ? "slot" : "slots"} reported)` : "";
        problems.push(
          row(
            "critical",
            "build.hook_dead",
            `${d.id}:${id ?? b.project ?? "?"}`,
            `${who} had a stopped hook at build age ${fmtSecs(b.build_age_secs)}${held}.` +
              (notice ? ` ${notice}` : "") +
              (recovery ? ` ${recovery}` : ""),
            {
              since: b.started_at,
              action: inspect ?? (id ? `rch cancel ${id}` : "rch queue --json"),
              on: d.id,
            },
          ),
        );
      } else if (isStalledBuild(b)) {
        problems.push(
          row(
            "warn",
            "build.stalled",
            `${d.id}:${id ?? b.project ?? "?"}`,
            `${who} last reported a heartbeat ${fmtSecs(b.heartbeat_age_secs)} ago and progress ${fmtSecs(b.progress_age_secs)} ago` +
              ` (phase ${b.phase ?? "?"}, age ${fmtSecs(b.build_age_secs)}).` +
              (!inspect && id && b.heartbeat_stale === true ? ` If confirmed hung, run rch cancel ${id}.` : ""),
            { since: b.started_at, action: inspect ?? "rch queue --json", on: d.id },
          ),
        );
      }
    }
  }

  // Version skew across the fleet.
  const fv = fleetVersion(devs);
  if (fv.version && fv.off_version.length > 0) {
    for (const d of reachable) {
      if (d.daemon?.version && d.daemon.version !== fv.version) {
        problems.push(
          row(
            "warn",
            "dev.daemon_version_skew",
            d.id,
            `rch ${d.daemon.version}, fleet is on ${fv.version}`,
            { action: "rch update", on: d.id },
          ),
        );
      }
    }
  }

  // Convergence drift, deduped per worker (first reporting machine wins).
  const drifted = new Set();
  for (const d of reachable) {
    for (const cw of d.convergence?.workers ?? []) {
      const id = cw?.[0];
      if (!id || drifted.has(id)) continue;
      drifted.add(id);
      const state = cw[1] ?? "not ready";
      const missing = cw[2] ?? 0;
      problems.push(
        row(
          "warn",
          "worker.convergence_drift",
          id,
          `${state}, ${missing} repo${missing === 1 ? "" : "s"} missing as seen from ${d.id}`,
          { action: "rch doctor --reliability", on: d.id },
        ),
      );
    }
  }

  if (target) problems = problems.filter((p) => problemTouches(p, target.id));
  problems.sort(
    (a, b) =>
      (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
      a.kind.localeCompare(b.kind) ||
      a.target.localeCompare(b.target),
  );

  // Cap both consumers and their commands together. The count includes
  // problems omitted from the wire as well as the final fleet-wide cut.
  const total = problems.length + hiddenDead + hiddenStalled;
  const critical = problems.filter((p) => p.severity === "critical").length + hiddenDead;
  problems = problems.slice(0, 40);

  // --- what to run, grouped by where ---------------------------------------
  const byCmd = new Map();
  for (const p of problems) {
    if (!p.action) continue;
    const key = `${p.on}\x00${p.action}`;
    const prev = byCmd.get(key);
    if (prev) {
      if (!prev.fixes.includes(p.target)) prev.fixes.push(p.target);
      if ((SEVERITY_RANK[p.severity] ?? 9) < (SEVERITY_RANK[prev.severity] ?? 9))
        prev.severity = p.severity;
    } else {
      byCmd.set(key, { severity: p.severity, on: p.on, run: p.action, fixes: [p.target] });
    }
  }
  const next_actions = [...byCmd.values()]
    .sort(
      (a, b) =>
        (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
        a.on.localeCompare(b.on),
    )
    .map((a) => ({ ...a, fixes: a.fixes.join("|") }));

  return {
    problems, next_actions, fleet_version: fv,
    problems_total: total, problems_critical: critical, problems_omitted: total - problems.length,
  };
}
