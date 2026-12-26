/**
 * Parity test: the browser classifier (src/derive.ts) and the LLM/agent
 * classifier (tools/llm-view.mjs) must agree.
 *
 * The two exist separately because one is TypeScript compiled into the browser
 * bundle and the other is plain Node used by the CLI and the serverless
 * function. Duplicated thresholds rot silently, so this transpiles derive.ts
 * with esbuild and runs BOTH over the same fixture matrix, asserting identical
 * health verdicts. If you change a threshold in one and not the other, this
 * fails.
 *
 * Usage: npm run test:llm
 */

import { isDeepStrictEqual } from "node:util";
import { build } from "esbuild";
import { decode as decodeToon } from "@toon-format/toon";
import {
  computeTotals, dispatcherFromProbe, historyPoint, mergeWorkers, projectDispatchers, sectionsFromApi,
} from "../tools/snapshot.mjs";
import { reportScaling } from "../tools/scaling.mjs";
import { buildProblems, commandCoverage, commandSummary, compilerSurvey, compilerTotals, historyDiskFree, PROBLEM_KINDS, recentWorkerBuilds } from "../src/problems.js";
import { PROBLEMS_RENDER_CAP, verifyProblemCountConsistency } from "./prod-check.mjs";
import {
  buildLlmView,
  classifyDev,
  classifyWorker,
  encodeView,
  expandActive,
  expandAlerts,
  expandBuilds,
  expandHints,
  expandIssues,
  expandQueued,
  seenByColumns,
  UnknownTarget,
} from "../tools/llm-view.mjs";

const bundle = await build({
  entryPoints: ["src/derive.ts"],
  write: false,
  bundle: true,
  format: "esm",
  platform: "neutral",
  logLevel: "silent",
});
const derive = await import(`data:text/javascript;base64,${Buffer.from(bundle.outputFiles[0].contents).toString("base64")}`);

let fails = 0;
const chk = (name, ok, note = "") => {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${note ? " — " + note : ""}`);
  if (!ok) fails++;
};

const SNAP_MS = Date.parse("2026-08-26T12:00:00.000Z");
const SNAP_S = SNAP_MS / 1000;

/** Minimal worker with overridable fields. */
const w = (over = {}) => ({
  id: "w",
  host: "h",
  user: "u",
  status: "healthy",
  circuit_state: "closed",
  used_slots: 0,
  total_slots: 8,
  speed: 50,
  last_error: null,
  consecutive_failures: 0,
  failure_history: [],
  pressure: {
    state: "healthy",
    reason: null,
    disk_free_gb: 500,
    disk_total_gb: 1000,
    disk_io_util_pct: 0,
    memory_pressure: 0,
    telemetry_age_secs: 5,
    telemetry_fresh: true,
  },
  latency_ms: 10,
  last_seen_unix: SNAP_S - 30,
  priority: 100,
  caps: {
    num_cpus: 8,
    load_avg_1: 1,
    load_avg_5: 1,
    load_avg_15: 1,
    cpu_microarch_level: 3,
    rustc_version: "1.87.0",
    bun_version: null,
    node_version: null,
    go_version: null,
    zig_version: null,
    projects_root_ok: true,
  },
  tags: [],
  ...over,
});

// Boundary matrix — each row targets one threshold, including both sides of it.
const cases = [
  ["baseline healthy", w()],
  ["disabled via status", w({ status: "disabled" })],
  ["status down", w({ status: "down" })],
  ["circuit open", w({ circuit_state: "open" })],
  ["circuit half_open", w({ circuit_state: "half_open" })],
  ["draining", w({ status: "draining" })],
  // Real WorkerStatus variants (rch-common/src/types.rs) that both classifiers
  // used to fall through on, rendering a slow or drained worker as healthy.
  ["degraded (responding slowly)", w({ status: "degraded" })],
  ["drained (accepting nothing)", w({ status: "drained" })],
  ["degraded while busy", w({ status: "degraded", used_slots: 4 })],
  ["drained while busy", w({ status: "drained", used_slots: 2 })],
  ["stale just under 1h", w({ last_seen_unix: SNAP_S - 3599 })],
  ["stale just over 1h", w({ last_seen_unix: SNAP_S - 3601 })],
  [
    "disk 94.9% (under crit)",
    w({ pressure: { ...w().pressure, disk_free_gb: 51, disk_total_gb: 1000 } }),
  ],
  [
    "disk 95.1% (crit)",
    w({ pressure: { ...w().pressure, disk_free_gb: 49, disk_total_gb: 1000 } }),
  ],
  [
    "disk 88.1% (warn)",
    w({ pressure: { ...w().pressure, disk_free_gb: 119, disk_total_gb: 1000 } }),
  ],
  [
    "disk 87.9% (under warn)",
    w({ pressure: { ...w().pressure, disk_free_gb: 121, disk_total_gb: 1000 } }),
  ],
  [
    "pressure critical flag",
    w({ pressure: { ...w().pressure, state: "critical", reason: "disk_free_below_critical_gb" } }),
  ],
  [
    "pressure warning flag",
    w({ pressure: { ...w().pressure, state: "warning", reason: "disk_io_high" } }),
  ],
  ["load exactly 2x", w({ caps: { ...w().caps, load_avg_1: 16, num_cpus: 8 } })],
  ["load just under 2x", w({ caps: { ...w().caps, load_avg_1: 15.9, num_cpus: 8 } })],
  ["one consecutive failure (singular)", w({ consecutive_failures: 1 })],
  ["consecutive failures", w({ consecutive_failures: 3 })],
  ["busy", w({ used_slots: 4 })],
  ["projects root bad", w({ caps: { ...w().caps, projects_root_ok: false } })],
  // A broken projects root used to be unreachable whenever the worker was busy,
  // i.e. exactly when a build was running on the broken root.
  [
    "projects root bad WHILE busy",
    w({ used_slots: 4, caps: { ...w().caps, projects_root_ok: false } }),
  ],
  // rch's fourth pressure state. Ranked below healthy in the old merge and
  // matched by neither classifier, so "I have no telemetry" rendered green.
  ["pressure telemetry_gap", w({ pressure: { ...w().pressure, state: "telemetry_gap" } })],
  [
    "pressure telemetry_gap with reason",
    w({ pressure: { ...w().pressure, state: "telemetry_gap", reason: "pressure_telemetry_gap" } }),
  ],
  // Pressure events that carry no disk numbers used to render the literal
  // string "disk undefined% full".
  [
    "critical pressure, no disk numbers",
    w({
      pressure: {
        ...w().pressure,
        state: "critical",
        reason: null,
        disk_free_gb: null,
        disk_total_gb: null,
      },
    }),
  ],
  [
    "warning pressure, no disk numbers",
    w({
      pressure: {
        ...w().pressure,
        state: "warning",
        reason: null,
        disk_free_gb: null,
        disk_total_gb: null,
      },
    }),
  ],
  // Healthy-looking verdict derived from stale readings.
  [
    "stale telemetry, otherwise healthy",
    w({ pressure: { ...w().pressure, telemetry_fresh: false, telemetry_age_secs: 900 } }),
  ],
  [
    "stale telemetry, no age",
    w({ pressure: { ...w().pressure, telemetry_fresh: false, telemetry_age_secs: null } }),
  ],
  [
    "stale telemetry while busy",
    w({
      used_slots: 3,
      pressure: { ...w().pressure, telemetry_fresh: false, telemetry_age_secs: 120 },
    }),
  ],
  [
    "no telemetry at all",
    w({
      last_seen_unix: null,
      caps: { ...w().caps, load_avg_1: null, num_cpus: null },
      pressure: { ...w().pressure, disk_free_gb: null, disk_total_gb: null },
    }),
  ],
];

for (const [name, worker] of cases) {
  const a = derive.classify(worker, SNAP_MS);
  const b = classifyWorker(worker, SNAP_MS);
  chk(`worker: ${name}`, a.health === b.health, `derive=${a.health} llm=${b.health}`);
  // Compare reasons unconditionally. Skipping the healthy case (and only
  // reporting on mismatch) meant a passing reason check was invisible and
  // healthy-path drift went unnoticed entirely.
  chk(
    `worker reason: ${name}`,
    a.healthReason === b.reason,
    `derive="${a.healthReason}" llm="${b.reason}"`,
  );
  // A reason must never interpolate a missing number into the text.
  chk(
    `worker reason well-formed: ${name}`,
    !/undefined|NaN|null/.test(a.healthReason),
    `derive="${a.healthReason}"`,
  );
}

for (const [name, facts, expected, evidence] of [
  ["idle", {}, "warn", "automatic placement paused"],
  ["in use", { used_slots: 2 }, "warn", "2/8 slots in use"],
  ["circuit open", { circuit_state: "open" }, "offline", "circuit breaker open"],
  ["critical pressure", { pressure: { state: "critical", reason: "disk" } }, "critical", "pressure: disk"],
  ["stale", { last_seen_unix: SNAP_S - 7200 }, "offline", "not seen"],
]) {
  const worker = w({ status: "pinned_only", ...facts });
  const browser = derive.classify(worker, SNAP_MS);
  const agent = classifyWorker(worker, SNAP_MS);
  chk(
    `pinned-only worker: ${name}`,
    browser.health === expected && agent.health === expected &&
      browser.healthReason === agent.reason &&
      agent.reason.includes("pinned only") && agent.reason.includes(evidence),
    `${agent.health} / ${agent.reason}`,
  );
}

for (const [state, expected] of [
  ["healthy", "healthy"],
  ["warning", "warn"],
  ["critical", "critical"],
  ["telemetry_gap", "warn"],
  ["unknown_future_state", "warn"],
  [null, "critical"],
]) {
  const largeDisk = w({
    pressure: { ...w().pressure, state, disk_free_gb: 30, disk_total_gb: 900 },
  });
  chk(
    `backend pressure ${state ?? "absent"} governs a large build disk above the free-space cap`,
    derive.classify(largeDisk, SNAP_MS).health === expected &&
      classifyWorker(largeDisk, SNAP_MS).health === expected,
  );
}

// Dev-machine parity.
const d = (over = {}) => ({
  id: "d",
  reachable: true,
  posture: "remote_ready",
  posture_description: "ok",
  daemon: {
    version: "1",
    uptime_secs: 60,
    pid: 1,
    workers_total: 2,
    workers_healthy: 2,
    slots_total: 10,
    slots_available: 10,
  },
  build_stats: { total: 10, remote: 10, local: 0, success: 10, failure: 0, avg_duration_ms: 100 },
  saved_time_ms: 0,
  active_builds: 0,
  queued_builds: 0,
  // The wire shape the collector actually emits: positional tuples, not objects
  // — `worker_slots` as `[used, total]`, `builds` as
  // `[project, command, location, worker_id, duration_ms, exit_code, completed_at, timing?, completion?]`
  // and `hints` as `[worker_id, severity, message, suggested_action, reason_code]`.
  // `issues`/`alerts` are gone entirely: nothing ever read them.
  builds: [],
  hints: [],
  collection_errors: [],
  config_degraded: false,
  worker_slots: [],
  ...over,
});

/** Build a wire build tuple from named parts, so the cases below stay readable. */
const bt = (o = {}) => [
  o.project ?? "proj",
  o.command ?? "cargo build",
  Object.hasOwn(o, "location") ? o.location : "Remote",
  o.worker_id ?? "w1",
  o.duration_ms ?? 1000,
  o.exit_code ?? 0,
  o.completed_at ?? "2026-08-26T11:59:00.000Z",
];

const devCases = [
  ["offloading", d()],
  ["unreachable", d({ reachable: false })],
  ["posture degraded", d({ posture: "degraded", posture_description: "partial" })],
  ["posture local_only", d({ posture: "local_only", posture_description: "no workers" })],
  ["posture admission_closed", d({ posture: "admission_closed", posture_description: "new remote builds are waiting or refused" })],
  ["admission closure without a description", d({ posture: "admission_closed", posture_description: null })],
  ["admission closure overrides local history", d({ posture: "admission_closed", builds: [bt({ location: "Local" })] })],
  ["unreachable overrides cached admission closure", d({ reachable: false, posture: "admission_closed" })],
  ["legacy snapshot without posture", d({ posture: null, posture_description: null })],
  [
    "idle (no builds)",
    d({
      build_stats: { total: 0, remote: 0, local: 0, success: 0, failure: 0, avg_duration_ms: null },
    }),
  ],
  [
    "mostly local",
    d({
      build_stats: {
        total: 10,
        remote: 2,
        local: 8,
        success: 10,
        failure: 0,
        avg_duration_ms: 100,
      },
    }),
  ],
  ["no build_stats", d({ build_stats: null })],
  // The RECENT-window basis, which nothing exercised before the builds array
  // moved to tuples. It is the branch that decides `local-only`, and it reads
  // `location` out of a fixed tuple position — a misread index would count
  // every build as local and paint the whole fleet red.
  ["recent window: all remote", d({ builds: [bt(), bt(), bt()] })],
  [
    "recent window: all local",
    d({ builds: [bt({ location: "Local" }), bt({ location: "Local" })] }),
  ],
  ["recent window: 50/50 (on the threshold)", d({ builds: [bt(), bt({ location: "Local" })] })],
  [
    "recent window: 1 of 3 remote",
    d({ builds: [bt(), bt({ location: "Local" }), bt({ location: "Local" })] }),
  ],
  [
    "recent window beats lifetime counters",
    d({
      builds: [bt({ location: "Local" }), bt({ location: "Local" })],
      build_stats: {
        total: 100,
        remote: 100,
        local: 0,
        success: 100,
        failure: 0,
        avg_duration_ms: 100,
      },
    }),
  ],
  ["recent window with a null location", d({ builds: [bt({ location: null }), bt()] })],
];

for (const [name, dev] of devCases) {
  const a = derive.classifyDispatcher(dev);
  const b = classifyDev(dev);
  chk(`dev: ${name}`, a.level === b.level, `derive=${a.level} llm=${b.level}`);
  // Compare the whole verdict, not just the label. The reason string embeds the
  // measured percentage AND the window size ("only 33% of the last 3 builds
  // went remote"), so this is what actually catches a classifier that counts a
  // different number of builds than the other one.
  chk(
    `dev reason: ${name}`,
    a.levelReason === b.reason,
    `derive="${a.levelReason}" llm="${b.reason}"`,
  );
  chk(
    `dev remotePct: ${name}`,
    a.remotePct === b.remotePct,
    `derive=${a.remotePct} llm=${b.remotePct}`,
  );
  chk(
    `dev basis: ${name}`,
    a.remoteBasis === b.remoteBasis && a.remoteCounted === b.remoteCounted,
    `derive=${a.remoteBasis}/${a.remoteCounted} llm=${b.remoteBasis}/${b.remoteCounted}`,
  );
}

{
  const closed = d({
    posture: "admission_closed",
    posture_description: "Daemon admission is closed; new remote builds are waiting or refused",
    builds: [bt(), bt()],
  });
  const browser = derive.classifyDispatcher(closed);
  const agent = { ...closed, ...classifyDev(closed) };
  chk(
    "closed admission stays distinct from local compilation and partial availability",
    browser.level === "admission-closed" && agent.level === "admission-closed" &&
      browser.remotePct === 100 && agent.remotePct === 100,
  );
  const browserProblems = buildProblems({ workers: [], devs: [browser] });
  const agentProblems = buildProblems({ workers: [], devs: [agent] });
  chk(
    "browser and agent both surface closed admission with a read-only diagnostic",
    JSON.stringify(browserProblems) === JSON.stringify(agentProblems) &&
      browserProblems.problems.some((p) => p.kind === "dev.admission-closed" && p.action === "rch status --json") &&
      !browserProblems.problems.some((p) => p.kind === "dev.local-only" || p.kind === "dev.degraded"),
    JSON.stringify(browserProblems),
  );

  for (const [id, exact, expected] of [
    ["30071436022382747", true, "30071436022382747"],
    ["18446744073709551615", true, "18446744073709551615"],
    ["30071436022382748", false, null],
    [Number("30071436022382747"), true, null],
    ["18446744073709551616", true, null],
    ["7; false", true, null],
    ["42", false, "42"],
  ]) {
    const active = [[id, "retained-project", "w", "cargo check", "2026-08-26T11:00:00Z", 900, 900, "execute", false, true, true, 0.9, 4, 3600]];
    const source = d({ active, active_ids_exact: exact });
    const browser = derive.classifyDispatcher(source);
    const agent = { ...source, ...classifyDev(source), active_records: expandActive(active, exact) };
    const bp = buildProblems({ workers: [], devs: [browser] });
    const ap = buildProblems({ workers: [], devs: [agent] });
    const hook = bp.problems.find((p) => p.kind === "build.hook_dead");
    chk(
      `active ID ${String(id)} (${exact ? "exact collector" : "legacy collector"}) preserves the job and safe command`,
      browser.active_records.length === 1 && browser.active_records[0].id === expected &&
        browser.active_records[0].project === "retained-project" &&
        agent.active_records[0].id === expected && JSON.stringify(bp) === JSON.stringify(ap) &&
        hook?.action === (expected === null ? "rch queue --json" : `rch cancel ${expected}`),
      JSON.stringify(hook),
    );
  }

  const typedIssue = derive.classifyDispatcher(d({
    issues: [["error", "Worker 'other' is mentioned", "rch workers probe w", "w"]],
  }));
  const scoped = buildProblems({
    workers: [derive.classify(w({ status: "unreachable" }), SNAP_MS)],
    devs: [typedIssue],
  });
  chk(
    "typed issue worker scope survives browser expansion and drives the matching remediation",
    typedIssue.issue_records[0].worker_id === "w" &&
      scoped.problems.some((p) => p.target === "w" && p.action === "rch workers probe w"),
    JSON.stringify(scoped),
  );
}

// ------------------------------------------------- per-dispatcher slot view
//
// The collector stopped duplicating a full worker record per dispatcher (it was
// 54.6% of the snapshot payload and every field was already in the merged
// `workers[]`). What survives is the one genuinely per-dispatcher fact — this
// machine's derated `[used, total]` reading — which classifyDispatcher expands
// back into `workers` for the dev-machine drawer. The drawer sums those and
// counts the zero-slot entries to answer "is this box about to go local-only?",
// so an expansion that dropped or reordered a pair would silently change that
// verdict.
{
  const pairs = [
    [0, 16],
    [4, 8],
    [null, null],
    [2, 0],
  ];
  const dv = derive.classifyDispatcher(d({ worker_slots: pairs }));
  chk(
    "slot pairs expand one-for-one",
    dv.workers.length === pairs.length,
    `${dv.workers.length} of ${pairs.length}`,
  );
  chk(
    "slot pairs keep their order and values",
    JSON.stringify(dv.workers) ===
      JSON.stringify(pairs.map(([used, total]) => ({ used_slots: used, total_slots: total }))),
    JSON.stringify(dv.workers),
  );
  // The drawer's three numbers, computed exactly as DevMachineDrawer does.
  const ws = dv.workers;
  chk(
    "derated totals survive the round trip",
    ws.reduce((n, x) => n + (x.total_slots ?? 0), 0) === 24 &&
      ws.reduce((n, x) => n + (x.used_slots ?? 0), 0) === 6,
    `total=${ws.reduce((n, x) => n + (x.total_slots ?? 0), 0)} used=${ws.reduce((n, x) => n + (x.used_slots ?? 0), 0)}`,
  );
  // A worker derated to 0 slots is invisible to this machine — the exact
  // condition the drawer exists to surface, and the one `|| null` instead of
  // `?? null` in the expander would erase.
  chk(
    "zero-slot workers stay countable",
    ws.filter((x) => (x.total_slots ?? 0) === 0).length === 2,
    `${ws.filter((x) => (x.total_slots ?? 0) === 0).length} of 2`,
  );
  chk(
    "a dispatcher with no slot view yields no workers",
    derive.classifyDispatcher(d()).workers.length === 0,
  );
  // An older snapshot cached in a browser tab has no `worker_slots` at all.
  const legacy = d();
  delete legacy.worker_slots;
  chk(
    "a pre-projection snapshot renders instead of throwing",
    derive.classifyDispatcher(legacy).workers.length === 0,
  );
}

// ------------------------------------ the (dispatcher x worker) slot matrix
//
// The slot readings used to be on the wire THREE times — `worker_slots` per
// dispatcher, plus `seen_by` and `slots_by_dispatcher` per worker — three
// encodings of one d x w structure, the only thing in the snapshot whose size
// is the PRODUCT of both fleet counts. `tools/scaling.mjs` measured it at 91%
// of a 500-dispatcher payload. It is now emitted once, as `pool_slots`: one row
// per dispatcher, aligned to `Snapshot.workers`, `null` where that machine has
// no such worker. Everything below is a way that reconstruction could be wrong
// and produce a WRONG NUMBER rather than an error.
{
  // `null` means "this machine has no such worker"; `[0, 0]` means "derated to
  // zero", which is the alarm the drawer exists to raise. Conflating them is
  // the central failure mode of the row encoding.
  const row = [[0, 16], null, [4, 8], null, [2, 0]];
  const dv = derive.classifyDispatcher(d({ pool_slots: row }));
  chk(
    "pool_slots drops the nulls rather than expanding them",
    dv.workers.length === 3,
    `${dv.workers.length} of 3`,
  );
  chk(
    "pool_slots keeps order and values across the gaps",
    JSON.stringify(dv.workers) ===
      JSON.stringify([
        { used_slots: 0, total_slots: 16 },
        { used_slots: 4, total_slots: 8 },
        { used_slots: 2, total_slots: 0 },
      ]),
    JSON.stringify(dv.workers),
  );
  chk(
    "a null is never counted as a zero-slot worker",
    dv.workers.filter((x) => (x.total_slots ?? 0) === 0).length === 1,
    `${dv.workers.filter((x) => (x.total_slots ?? 0) === 0).length} of 1`,
  );
  chk(
    "drawer aggregates match the surviving pairs",
    dv.workers.reduce((n, x) => n + (x.total_slots ?? 0), 0) === 24 &&
      dv.workers.reduce((n, x) => n + (x.used_slots ?? 0), 0) === 6,
  );
  // Trailing nulls are trimmed by the collector, so a dispatcher that sees only
  // the first workers of a large fleet ships a SHORT row. Reading past its end
  // must yield "not seen", never a zero reading.
  chk(
    "a short row is read as absence, not as zeroes",
    derive.classifyDispatcher(d({ pool_slots: [[1, 2]] })).workers.length === 1,
  );
  // Both encodings can be in flight at once: a tab holding an older bundle, a
  // stale published file. `pool_slots` is authoritative when present.
  chk(
    "pool_slots wins over a legacy worker_slots on the same record",
    derive.classifyDispatcher(
      d({
        pool_slots: [[9, 9]],
        worker_slots: [
          [1, 1],
          [2, 2],
        ],
      }),
    ).workers.length === 1,
  );
}

// `seen_by` is the same matrix read by COLUMN, and the browser and the LLM view
// derive it independently — the exact shape of drift this file exists to catch.
{
  const workers = [w({ id: "wa" }), w({ id: "wb" }), w({ id: "wc" })];
  const dispatchers = [
    d({ id: "dev-1", pool_slots: [[1, 8], null, [3, 8]] }),
    d({
      id: "dev-2",
      pool_slots: [
        [2, 4],
        [5, 5],
      ],
    }),
  ];
  const snapM = {
    schema: "x",
    label: "l",
    generated_at: new Date(SNAP_MS).toISOString(),
    totals: {},
    dispatchers,
    workers,
    history: [],
  };
  const views = derive.classifyAll(snapM);
  const cols = seenByColumns(snapM);
  const expected = [["dev-1", "dev-2"], ["dev-2"], ["dev-1"]];
  for (let i = 0; i < workers.length; i++) {
    chk(
      `seen_by column ${i} is read from the rows`,
      JSON.stringify(views[i].seen_by) === JSON.stringify(expected[i]),
      JSON.stringify(views[i].seen_by),
    );
    chk(
      `seen_by column ${i} agrees between derive and llm-view`,
      JSON.stringify(views[i].seen_by) === JSON.stringify(cols[i]),
      `derive=${JSON.stringify(views[i].seen_by)} llm=${JSON.stringify(cols[i])}`,
    );
  }
  // Dispatcher order is the contract: the drawer lists machines in it, and the
  // collector built the old inline copy by iterating dispatchers outermost.
  chk(
    "slots_by_dispatcher is keyed in dispatcher order",
    JSON.stringify(Object.keys(views[0].slots_by_dispatcher)) ===
      JSON.stringify(["dev-1", "dev-2"]),
    JSON.stringify(Object.keys(views[0].slots_by_dispatcher)),
  );
  chk(
    "slots_by_dispatcher carries the per-observer readings",
    JSON.stringify(views[0].slots_by_dispatcher) ===
      JSON.stringify({ "dev-1": { used: 1, total: 8 }, "dev-2": { used: 2, total: 4 } }),
    JSON.stringify(views[0].slots_by_dispatcher),
  );
  // Lazily materialised, so it must survive every way a consumer might read it.
  // Serialise ONCE and read the result back, rather than round-tripping as a
  // clone: what is under test is exactly what a consumer receives after the
  // view has been through JSON, so the serialized form is the subject, not an
  // incidental copy.
  const serializedView = JSON.stringify(views[0]);
  chk(
    "the lazy slot record survives a spread and JSON round-trip",
    JSON.stringify({ ...views[0] }.slots_by_dispatcher) ===
      JSON.stringify(views[0].slots_by_dispatcher) &&
      JSON.parse(serializedView).slots_by_dispatcher["dev-2"].total === 4,
  );
  chk(
    "a worker no dispatcher reports keeps both fields absent",
    derive.classifyAll({ ...snapM, workers: [...workers, w({ id: "wd" })] })[3].seen_by ===
      undefined,
  );
  // A snapshot written before the matrix was de-duplicated carries the columns
  // inline; its `worker_slots` index a DIFFERENT space, so re-deriving them
  // would attribute readings to the wrong machines. It must be left alone.
  const legacySnap = {
    ...snapM,
    dispatchers: [d({ id: "dev-1", worker_slots: [[1, 8]] })],
    workers: [
      w({ id: "wa", seen_by: ["dev-9"], slots_by_dispatcher: { "dev-9": { used: 7, total: 7 } } }),
    ],
  };
  chk(
    "a legacy snapshot keeps its own seen_by",
    JSON.stringify(derive.classifyAll(legacySnap)[0].seen_by) === JSON.stringify(["dev-9"]),
  );
  chk(
    "a legacy snapshot keeps its own slots_by_dispatcher",
    derive.classifyAll(legacySnap)[0].slots_by_dispatcher["dev-9"].total === 7,
  );
}

// ------------------------------------------------ build + hint tuple expansion
//
// `recent_builds[]` and `remediation_hints[]` moved to the wire as positional
// tuples: every value in them is rendered, but the repeated key names were
// 16.7KB of a 92.3KB payload. The dev-machine drawer reads the EXPANDED records
// (`DispatcherView.recent_builds` / `.remediation_hints`), so a wrong index or a
// dropped element is invisible to the type-checker and shows up only as a
// mislabelled build row on a live fleet. Assert the expansion element-wise, in
// both the browser classifier and the LLM one.
{
  const builds = [
    ["rch", "cargo build -p rch", "Remote", "worker-a", 12345, 0, "2026-08-26T11:58:00.000Z"],
    // exit_code 0 and duration_ms 0 are the readings `|| null` would erase:
    // 0 means the build SUCCEEDED, not "no exit code".
    ["beads", "cargo test", "Local", null, 0, 0, "2026-08-26T11:59:00.000Z"],
    ["x", null, null, null, null, 101, null],
  ];
  const dv = derive.classifyDispatcher(d({ builds }));
  chk(
    "build tuples expand one-for-one",
    dv.recent_builds.length === builds.length,
    `${dv.recent_builds.length} of ${builds.length}`,
  );
  chk(
    "build tuples keep order and every field",
    JSON.stringify(dv.recent_builds) ===
      JSON.stringify(
        builds.map(
          ([project, command, location, worker_id, duration_ms, exit_code, completed_at]) => ({
            project,
            command,
            location,
            worker_id,
            duration_ms,
            exit_code,
            completed_at,
          }),
        ),
      ),
    JSON.stringify(dv.recent_builds),
  );
  chk(
    "build expansion agrees between derive and llm-view",
    JSON.stringify(dv.recent_builds) === JSON.stringify(expandBuilds(builds)),
  );
  chk(
    "a zero exit code survives as 0, not null",
    dv.recent_builds[1].exit_code === 0 && dv.recent_builds[1].duration_ms === 0,
    `exit=${dv.recent_builds[1].exit_code} ms=${dv.recent_builds[1].duration_ms}`,
  );
  chk("a failing build keeps its exit code", dv.recent_builds[2].exit_code === 101);

  const hints = [
    ["worker-b", "critical", "disk 96% full", "run sbh reclaim", "disk_free_below_critical_gb"],
    ["worker-c", "warn", "telemetry stale", null, null],
  ];
  const hv = derive.classifyDispatcher(d({ hints }));
  chk(
    "hint tuples expand one-for-one",
    hv.remediation_hints.length === hints.length,
    `${hv.remediation_hints.length} of ${hints.length}`,
  );
  chk(
    "hint tuples keep order and every field",
    JSON.stringify(hv.remediation_hints) ===
      JSON.stringify(
        hints.map(([worker_id, severity, message, suggested_action, reason_code]) => ({
          worker_id,
          severity,
          message,
          suggested_action,
          reason_code,
        })),
      ),
    JSON.stringify(hv.remediation_hints),
  );
  chk(
    "hint expansion agrees between derive and llm-view",
    JSON.stringify(hv.remediation_hints) === JSON.stringify(expandHints(hints)),
  );
  // DevMachineCard prints this count, DevMachineDrawer keys each row off
  // `worker_id|reason_code|message` — so reason_code has to survive the wire
  // even though it is never displayed.
  chk(
    "hint reason_code survives for the drawer's row keys",
    hv.remediation_hints[0].reason_code === "disk_free_below_critical_gb",
  );

  // A snapshot written before this projection, still cached in a browser tab.
  const old = d();
  delete old.builds;
  delete old.hints;
  const ov = derive.classifyDispatcher(old);
  chk(
    "a pre-tuple snapshot renders instead of throwing",
    ov.recent_builds.length === 0 && ov.remediation_hints.length === 0,
  );
  chk(
    "...and falls back to the lifetime counters for its verdict",
    ov.remoteBasis === "lifetime" && ov.level === "offloading",
    `${ov.remoteBasis}/${ov.level}`,
  );
}

// ------------------------------------------------------ snapshot string table
//
// Most of the strings left in those tuples repeat across dispatchers — every
// box reports the same remediation advice about the same shared worker, so 113
// hints carry 30 distinct messages and 20 distinct suggested actions. The
// collector folds them into ONE snapshot-level `strings[]` and writes an index
// in their place (-24,415B, -31.7% of the payload).
//
// The expansion now lives in two places that must agree exactly — `internedStr`
// in src/derive.ts and its mirror in tools/llm-view.mjs — and an index resolved
// against the wrong table, or a `null` mistaken for entry 0, is invisible to
// the type checker and shows up only as the wrong text on a live fleet.
{
  const strings = ["cargo build -p rch", "disk 96% full", "run sbh reclaim", "worker-b", "rch"];
  //                     0                      1                 2            3     4

  // Interned form and literal form of the SAME data. The interned tuples put an
  // index in slots 0/1/3 of a build and 0/2/3/4 of a hint; `location` (2) and
  // `severity` (1) stay literal because they are never interned.
  const internedBuilds = [
    [4, 0, "Remote", 3, 12345, 0, "2026-08-26T11:58:00.000Z"],
    // The null/empty row. `null` must stay null and `""` must stay "": neither
    // may be read as `strings[0]`, which is what a `|| `-style fallback or a
    // truthiness test would do.
    [null, "", "Local", null, 0, 0, "2026-08-26T11:59:00.000Z"],
  ];
  const literalBuilds = [
    ["rch", "cargo build -p rch", "Remote", "worker-b", 12345, 0, "2026-08-26T11:58:00.000Z"],
    [null, "", "Local", null, 0, 0, "2026-08-26T11:59:00.000Z"],
  ];
  const internedHints = [
    [3, "critical", 1, 2, 1],
    [null, "warn", 1, null, ""],
  ];
  const literalHints = [
    ["worker-b", "critical", "disk 96% full", "run sbh reclaim", "disk 96% full"],
    [null, "warn", "disk 96% full", null, ""],
  ];

  const iv = derive.classifyDispatcher(
    d({ builds: internedBuilds, hints: internedHints }),
    strings,
  );
  const lv = derive.classifyDispatcher(d({ builds: literalBuilds, hints: literalHints }));

  chk(
    "interned builds expand to the literal records",
    JSON.stringify(iv.recent_builds) === JSON.stringify(lv.recent_builds),
    JSON.stringify(iv.recent_builds),
  );
  chk(
    "interned hints expand to the literal records",
    JSON.stringify(iv.remediation_hints) === JSON.stringify(lv.remediation_hints),
    JSON.stringify(iv.remediation_hints),
  );
  chk(
    "build interning agrees between derive and llm-view",
    JSON.stringify(iv.recent_builds) === JSON.stringify(expandBuilds(internedBuilds, strings)),
  );
  chk(
    "hint interning agrees between derive and llm-view",
    JSON.stringify(iv.remediation_hints) === JSON.stringify(expandHints(internedHints, strings)),
  );

  // The trap this pass was warned about: a missing value must not collapse into
  // table entry 0. Entry 0 here is "cargo build -p rch", so a `null` project
  // read as an index would render every unnamed build as that command.
  chk(
    "a null interned slot stays null, never entry 0",
    iv.recent_builds[1].project === null &&
      iv.recent_builds[1].worker_id === null &&
      iv.remediation_hints[1].worker_id === null &&
      iv.remediation_hints[1].suggested_action === null,
    JSON.stringify([iv.recent_builds[1].project, iv.remediation_hints[1].suggested_action]),
  );
  chk(
    "an empty interned slot stays the empty string",
    iv.recent_builds[1].command === "" && iv.remediation_hints[1].reason_code === "",
    JSON.stringify([iv.recent_builds[1].command, iv.remediation_hints[1].reason_code]),
  );
  // One index may be referenced from several slots and several dispatchers —
  // that IS the saving — so resolution must be by value, not consumed.
  chk(
    "one table entry serves several slots",
    iv.remediation_hints[0].message === "disk 96% full" &&
      iv.remediation_hints[0].reason_code === "disk 96% full" &&
      iv.remediation_hints[1].message === "disk 96% full",
  );

  // Version skew, both directions.
  //
  // NEW code + OLD snapshot: no table at all, literal strings in every slot.
  // `internedStr` dispatches on the wire type, so these pass straight through —
  // unlike pass 3's key rename, this needs no fallback and loses nothing.
  const noTable = derive.classifyDispatcher(
    d({ builds: literalBuilds, hints: literalHints }),
    undefined,
  );
  chk(
    "a pre-table snapshot expands unchanged with no table",
    JSON.stringify(noTable.recent_builds) === JSON.stringify(lv.recent_builds) &&
      JSON.stringify(noTable.remediation_hints) === JSON.stringify(lv.remediation_hints),
  );
  // ...and interned tuples with the table MISSING must degrade to empty values,
  // never to `undefined` rendered as the string "undefined".
  const lost = derive.classifyDispatcher(d({ builds: internedBuilds, hints: internedHints }));
  chk(
    'interned tuples with no table degrade to null, not "undefined"',
    lost.recent_builds[0].project === null && lost.remediation_hints[0].message === null,
    JSON.stringify([lost.recent_builds[0].project, lost.remediation_hints[0].message]),
  );
  // A truncated or corrupt table must not throw or leak `undefined` either.
  const short = derive.classifyDispatcher(d({ builds: internedBuilds, hints: internedHints }), [
    "only-one",
  ]);
  chk(
    "an out-of-range index yields null rather than undefined",
    short.recent_builds[0].project === null && short.recent_builds[0].command === "only-one",
    JSON.stringify([short.recent_builds[0].project, short.recent_builds[0].command]),
  );
  chk(
    "out-of-range agrees between derive and llm-view",
    JSON.stringify(short.recent_builds) ===
      JSON.stringify(expandBuilds(internedBuilds, ["only-one"])),
  );

  // `App.tsx` calls `snap.dispatchers.map(classifyDispatcher)`, so the second
  // argument it actually receives is the element INDEX. A number must never be
  // mistaken for a table, or every interned slot in the browser would resolve
  // to null.
  const mapped = [d({ builds: internedBuilds, hints: internedHints })].map(
    derive.classifyDispatcher,
  );
  chk(
    "a .map() index is not mistaken for a string table",
    JSON.stringify(mapped[0].recent_builds) === JSON.stringify(lost.recent_builds),
  );

  // The browser never resolves indices in `classifyDispatcher` at all:
  // src/crypto.ts calls `rehydrateStrings()` on the decrypted snapshot, because
  // the table belongs to the snapshot and `.map(classifyDispatcher)` has no
  // argument to carry it. The two paths must produce identical records.
  const wire = {
    schema: "x",
    label: "l",
    generated_at: new Date(SNAP_MS).toISOString(),
    totals: {},
    workers: [],
    history: [],
    strings,
    dispatchers: [
      d({ builds: structuredClone(internedBuilds), hints: structuredClone(internedHints) }),
    ],
  };
  const rehydrated = derive.rehydrateStrings(wire);
  const rv = derive.classifyDispatcher(rehydrated.dispatchers[0]);
  chk(
    "rehydrateStrings matches per-call table resolution",
    JSON.stringify(rv.recent_builds) === JSON.stringify(iv.recent_builds) &&
      JSON.stringify(rv.remediation_hints) === JSON.stringify(iv.remediation_hints),
    JSON.stringify(rv.recent_builds),
  );
  // Idempotent: the tuples now hold strings, and a second pass must leave them
  // alone rather than re-reading a string as an index.
  const twice = derive.classifyDispatcher(derive.rehydrateStrings(rehydrated).dispatchers[0]);
  chk(
    "rehydrateStrings is idempotent",
    JSON.stringify(twice.recent_builds) === JSON.stringify(iv.recent_builds) &&
      JSON.stringify(twice.remediation_hints) === JSON.stringify(iv.remediation_hints),
  );
  // And it must leave the never-interned slots exactly as they were: `location`
  // drives the offload verdict through `.toLowerCase()`, and `severity` picks
  // the alarm colour.
  chk(
    "rehydrateStrings leaves location and severity untouched",
    rehydrated.dispatchers[0].builds[0][2] === "Remote" &&
      rehydrated.dispatchers[0].hints[0][1] === "critical",
  );
  chk(
    "a snapshot with no table survives rehydration",
    derive.rehydrateStrings({ dispatchers: [d()] }) != null && derive.rehydrateStrings({}) != null,
  );

  // The verdict itself must be unaffected: `location` is not interned, so the
  // offload share is computed from the same values either way.
  chk(
    "the offload verdict is identical with and without interning",
    iv.level === lv.level && iv.levelReason === lv.levelReason && iv.remotePct === lv.remotePct,
    `${iv.level}/${iv.levelReason} vs ${lv.level}/${lv.levelReason}`,
  );
  chk(
    "classifyDev reads location off the raw tuple regardless of interning",
    classifyDev(d({ builds: internedBuilds })).remotePct ===
      classifyDev(d({ builds: literalBuilds })).remotePct,
  );
}

// The stale-clock regression: classifyAll must ignore the caller's clock.
const snap = {
  schema: "x",
  label: "l",
  generated_at: new Date(SNAP_MS).toISOString(),
  totals: {},
  dispatchers: [],
  workers: [w()],
  history: [],
};
const wayLater = SNAP_MS + 6 * 60 * 60 * 1000;
chk(
  "classifyAll ignores reader clock",
  derive.classifyAll(snap, wayLater)[0].health === "healthy",
  "a 6h-old snapshot must not mark a freshly-seen worker offline",
);

// The dispatcher reports newest first. A worker diagnosis must first filter
// by worker, then take that worker's newest five records from each dispatcher.
{
  const builds = Array.from({ length: 8 }, (_, i) =>
    bt({ project: `p${8 - i}`, worker_id: i === 1 ? "elsewhere" : "w1", duration_ms: 80498 }));
  builds[0].push([1, 0, 1400, 26300, 6700, 4500, 12000, 153, 10000, null, 61053]);
  builds[2].push([2, 99]);
  builds[3].push([1, -3, "15", 10.1, null, null, 0]);
  builds[4].push({ exec: 80 });
  const expected = {
    classify: 0, select: 1400, pre_sync: 26300, sync_up: 6700, pre_exec: 4500,
    exec: 12000, confirm: 153, sync_down: 10000, total: 61053,
  };
  const input = { ...snap, dispatchers: [d({ builds })], workers: [w({ id: "w1" })] };
  const browser = derive.classifyDispatcher(input.dispatchers[0]).recent_builds;
  chk("minute-scale build and pipeline durations remain distinguishable",
    derive.fmtDuration(80498) === "1m 20s" && derive.fmtDuration(61053) === "1m 1s" &&
    derive.fmtDuration(119999) === "2m 0s" && derive.fmtDuration(0) === "0ms");
  chk("browser and agent readers retain zero, skip invalid phases and ignore unknown versions",
    isDeepStrictEqual(browser, expandBuilds(builds)) &&
    isDeepStrictEqual(browser[0].timing_ms, expected) && browser[0].duration_ms === 80498 &&
    isDeepStrictEqual(browser[3].timing_ms, { exec: 0 }) &&
    [1, 2, 4, 5].every((i) => !("timing_ms" in browser[i])));
  const dev = buildLlmView(input, { view: "diagnose", target: "dev:d", now: SNAP_MS });
  const worker = buildLlmView(input, { view: "diagnose", target: "worker:w1", now: SNAP_MS });
  const full = buildLlmView(input, { view: "full", now: SNAP_MS });
  chk("dispatcher detail keeps phase times separate from the recorded build duration",
    isDeepStrictEqual(full.dev_detail[0].recent_builds, dev.detail.recent_builds) &&
    isDeepStrictEqual(dev.detail.recent_builds[0].timing_ms, expected) &&
    dev.detail.recent_builds[0].ms === 80498);
  for (const [format, result] of [["JSON", worker], ["TOON", decodeToon(encodeView(worker))]]) {
    const rows = result.recent_builds_here;
    chk(`${format} worker diagnosis keeps the newest five matching jobs and their own phases`,
      rows.map((row) => row.project).join(",") === "p8,p6,p5,p4,p3" &&
      isDeepStrictEqual(rows[0].timing_ms, expected) &&
      !("timing_ms" in rows[1]) && isDeepStrictEqual(rows[2].timing_ms, { exec: 0 }));
  }
}

// Worker IDs on their own do not prove execution location. Build IDs are
// scoped to a dispatcher, including when two machines issue the same ID.
{
  const id = "18446744073709551615";
  const dispatchers = ["dev-a", "dev-b"].map((from, i) => d({
    id: from,
    builds: [
      bt({ location: "Local" }), bt({ location: null }), bt({ worker_id: "elsewhere" }),
      [...bt({ project: from, location: "remote", exit_code: 101 }),
        [1, null, null, i * 26300], [1, id, { reason_code: "timeout" }]],
      ...Array.from({ length: 5 }, (_, j) => bt({ project: `${from}-${j}` })),
    ],
  }));
  const input = { ...snap, dispatchers, workers: [w({ id: "w1" })] };
  const result = buildLlmView(input, { view: "diagnose", target: "worker:w1", now: SNAP_MS });
  for (const [i, source] of dispatchers.entries()) {
    const history = derive.classifyDispatcher(source).recent_builds;
    const rows = recentWorkerBuilds(history, "w1");
    chk(`worker drawer selects only remote jobs from ${source.id} without changing dev history`,
      history.length === 9 && isDeepStrictEqual(rows, history.slice(3, 8)) &&
      recentWorkerBuilds(history, "missing").length === 0);
    for (const [format, view] of [["JSON", result], ["TOON", decodeToon(encodeView(result))]]) {
      const here = view.recent_builds_here.filter((row) => row.from === source.id);
      chk(`${format} keeps the five rows and timings attributed to ${source.id}`,
        isDeepStrictEqual(here.map((b) => b.project), rows.map((b) => b.project)) &&
        here[0].id === id && here[0].timing_ms?.pre_sync === i * 26300 &&
        here[0].exit === 101 && here[0].cancellation?.reason_code === "timeout" &&
        !("timing_ms" in here[1]));
    }
  }
}

// A confirmed worker failure and a subsequent daemon cancellation are
// compatible. Exit 130 on its own says nothing about cancellation.
{
  const cancelled = {
    reason_code: "stuck_detector", origin: "stuck_detector", final_state: "completed",
    cleanup_ok: false, escalation_stage: "sigkill", remote_kill_attempted: true,
  };
  const forgotten = {
    reason_code: "phantom_build_forgotten", origin: "automatic", final_state: "forgotten",
    cleanup_ok: true, escalation_stage: "none", remote_kill_attempted: false,
  };
  const builds = [
    [...bt({ exit_code: 101 }), null, [1, "30123817040871425", cancelled]],
    [...bt({ exit_code: 101 }), [1, 0], [1, "30123817040871426"]],
    [...bt({ exit_code: 130 }), null, [1, "18446744073709551615", forgotten]],
    bt({ exit_code: 130 }),
    [...bt({ exit_code: 130 }), null, [2, "78", cancelled]],
    [...bt({ exit_code: 101 }), null, [1, Number.MAX_SAFE_INTEGER + 1, { ...cancelled, origin: "/private/path" }]],
    [...bt({ exit_code: 101 }), null, [1, "18446744073709551616", { reason_code: "not_known" }]],
  ];
  const input = { ...snap, dispatchers: [d({ builds })], workers: [w({ id: "w1" })] };
  const browser = derive.classifyDispatcher(input.dispatchers[0]).recent_builds;
  chk("recent history validates identity and cancellation independently on both readers",
    isDeepStrictEqual(browser, expandBuilds(builds)) &&
    isDeepStrictEqual(browser[0].cancellation, cancelled) && isDeepStrictEqual(browser[2].cancellation, forgotten) &&
    [3, 4, 6].every((i) => !("cancellation" in browser[i]) && !("id" in browser[i])) &&
    browser[5].id === undefined && browser[5].cancellation?.origin === undefined &&
    browser[5].cancellation?.reason_code === "stuck_detector");
  const full = buildLlmView(input, { view: "full", now: SNAP_MS });
  const dev = buildLlmView(input, { view: "diagnose", target: "dev:d", now: SNAP_MS });
  const worker = buildLlmView(input, { view: "diagnose", target: "worker:w1", now: SNAP_MS });
  for (const format of ["json", "toon"]) {
    const read = (view) => (format === "json" ? JSON.parse : decodeToon)(encodeView(view, format));
    const rows = read(dev).detail.recent_builds;
    const here = read(worker).recent_builds_here;
    chk(`${format} preserves exact IDs, exits and cancellation in full, dev and worker detail`,
      isDeepStrictEqual(rows, read(full).dev_detail[0].recent_builds) && here.length === 5 &&
      [rows, here].every(([first, second, third, fourth, fifth]) =>
        first.id === "30123817040871425" && first.exit === 101 && isDeepStrictEqual(first.cancellation, cancelled) &&
        second.id === "30123817040871426" && second.exit === 101 && !second.cancellation && second.timing_ms.classify === 0 &&
        third.id === "18446744073709551615" && third.exit === 130 && isDeepStrictEqual(third.cancellation, forgotten) &&
        !fourth.cancellation && !fifth.cancellation && !fifth.id));
  }
}

// One dispatcher can report two invocations of the very same command. Only
// the journal on the individual row identifies the build or the waiter.
{
  const owner = "rchw-11111111-2222-4333-8444-555555555555";
  const waiter = "rchw-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const busy = "rchw-66666666-7777-4888-8999-aaaaaaaaaaaa";
  const active = ["42", "p", "w", "cargo test", null, 220, 310, "execute",
    false, true, true, 0.9, 3, 500, owner, 3];
  const live = ["44", "p", "w", "cargo test", null, 3, 1900, "execute",
    true, false, true, 0.9, 3, 2000, busy, 3];
  const queued = ["9223372036854775809", "p", "cargo test", 1, 3, "2m", waiter];
  const source = d({ id: "dev-a", active_builds: 2, active: [active, live], queued: [queued], queued_builds: 1 });
  const input = { ...snap, dispatchers: [source] };
  const browser = derive.classifyDispatcher(source);
  const dev = buildLlmView(input, { view: "diagnose", target: "dev-a", now: SNAP_MS });
  const worker = buildLlmView(input, { view: "diagnose", target: "worker:w", now: SNAP_MS });
  const inspect = `rch jobs show ${owner}`;
  const recover = `rch jobs recover ${owner}`;
  chk("browser preserves the active journal separately from the waiter",
    browser.active_records[0].local_wrapper_id === owner && browser.queued_records[0].local_wrapper_id === waiter &&
    browser.active_records[0].detector_slots_owned === 3);
  for (const [format, result] of [["JSON", dev], ["TOON", decodeToon(encodeView(dev))]]) {
    const [first, second] = result.detail.active_builds;
    const [pending] = result.detail.queued_builds;
    chk(`${format} keeps exact job and wait identities in diagnosis`,
      first.local_wrapper_id === owner && second.local_wrapper_id === busy &&
      pending.local_wrapper_id === waiter && pending.id === queued[0] &&
      pending.inspect === `rch jobs show ${waiter}` && !pending.recovery_hint);
    chk(`${format} makes inspection the action and limits recovery to a conditional hint`,
      first.inspect === inspect && first.recovery_hint?.includes(recover) && !second.recovery_hint &&
      result.next_actions.some((a) => a.on === "dev-a" && a.run === inspect) &&
      !result.next_actions.some((a) => /rch (cancel|jobs recover)/.test(a.run)));
  }
  const hook = dev.problems.find((p) => p.kind === "build.hook_dead");
  const stalled = dev.problems.find((p) => p.kind === "build.stalled");
  chk("a quiet live job and a dead hook lead to separate inspections",
    hook?.action === inspect && hook.detail.includes(recover) &&
    stalled?.action === `rch jobs show ${busy}` && !/cancel|recover/.test(stalled.detail));
  chk("worker diagnosis identifies the dispatcher and owner without borrowing the waiter",
    worker.builds_running_here.some((b) => b.from === "dev-a" && b.local_wrapper_id === owner &&
      b.inspect === inspect) && !JSON.stringify(worker).includes(waiter));
  const checkAdmission = "rch daemon admission status --json";
  const orphan = [...active.with(14, null).with(15, null), "orphaned"];
  const other = { ...source, id: "dev-b", active: [active], active_builds: 1 };
  const reported = { ...source, active: [orphan, live], active_ids_exact: true };
  const fleet = { ...snap, dispatchers: [reported, other] };
  const problem = (result) => result.problems.find((p) => p.kind === "build.hook_dead" && p.target === "dev-a:42");
  const human = buildProblems({ devs: [derive.classifyDispatcher(reported)], workers: [] });
  const full = buildLlmView(fleet, { view: "full", now: SNAP_MS });
  chk("the same id on another dispatcher cannot inherit an orphan verdict or supply its journal",
    isDeepStrictEqual(problem(human), problem(full)) && problem(full)?.action === checkAdmission &&
    problem(full).detail.includes("preserves ownership") && !problem(full).detail.includes(recover) &&
    full.dev_detail.find((d) => d.id === "dev-b").active_builds[0].inspect === inspect);
  const scoped = buildLlmView(fleet, { view: "diagnose", target: "worker:w", now: SNAP_MS });
  for (const [format, result] of [["JSON", scoped], ["TOON", decodeToon(encodeView(scoped))]]) {
    const here = result.builds_running_here.filter((b) => b.id === "42");
    chk(`${format} worker diagnosis keeps orphan inspection local and read-only`,
      here.length === 2 && here.some((b) => b.from === "dev-a" && b.orphan_status === "orphaned" &&
        b.inspect === checkAdmission && !b.recovery_hint) &&
      here.some((b) => b.from === "dev-b" && b.orphan_status === null && b.inspect === inspect) &&
      !result.next_actions.some((a) => /rch (cancel|jobs forget)/.test(a.run)));
  }
  for (const row of [orphan.with(16, "unverified"), orphan.with(16, "bad"), orphan.with(0, "18446744073709551616")]) {
    const record = { ...reported, active: [row], active_builds: 1 };
    const browser = derive.classifyDispatcher(record);
    const view = buildLlmView({ ...snap, dispatchers: [record] }, { view: "diagnose", target: "dev-a", now: SNAP_MS });
    chk("uncertain admission evidence cannot claim ownership or suggest cancellation",
      browser.active_records[0].orphan_status === "unverified" &&
      view.detail.active_builds[0].orphan_status === "unverified" &&
      view.problems.some((p) => p.kind === "build.hook_dead" && p.action === checkAdmission &&
        !p.detail.includes("preserves ownership")));
  }
  for (const [index, value] of [[9, false], [10, false], [8, true], [8, null], [12, null], [15, null], [15, 2]]) {
    const changed = active.with(index, value);
    const row = { ...source, active_builds: 1, active: [changed] };
    const full = buildLlmView({ ...snap, dispatchers: [row] }, { view: "full", now: SNAP_MS });
    const [detail] = full.dev_detail[0].active_builds;
    chk(`no recovery suggestion with incomplete or conflicting ownership (${index}=${value})`,
      detail.inspect === inspect && !detail.recovery_hint && !JSON.stringify(full).includes(recover));
  }
  for (const slots of [0, -1, 3.5, 4294967296, "3"]) {
    const row = { ...source, active_builds: 1, active: [active.with(12, slots).with(15, slots)] };
    const full = buildLlmView({ ...snap, dispatchers: [row] }, { view: "full", now: SNAP_MS });
    chk(`matching invalid slot counts never authorize recovery (${slots})`,
      full.dev_detail[0].active_builds[0].inspect === inspect && !JSON.stringify(full).includes(recover));
  }
  const invalid = active.with(14, owner + " extra");
  const bad = { ...source, active: [invalid], queued: [queued.with(6, waiter.toUpperCase())] };
  const rejected = buildLlmView({ ...snap, dispatchers: [bad] }, { view: "full", now: SNAP_MS });
  chk("readers reject noncanonical journals even on already collected rows",
    !derive.classifyDispatcher(bad).active_records[0].local_wrapper_id &&
    !JSON.stringify(rejected).includes(owner) && !JSON.stringify(rejected).includes(waiter.toUpperCase()));
}

// Worker names are local to the dispatcher's inventory. A collision can
// leave no fleet column even though both dev machines still have capacity.
{
  const east = w({ id: "builder", host: "east", total_slots: 8, used_slots: 1 });
  const west = w({
    id: "builder", host: "west", total_slots: 2, status: "pinned_only",
    pressure: { state: "critical", disk_source: "build", disk_free_gb: 0.5, disk_total_gb: 30,
      mounts_v1: { trigger: { mount_point: "/west", fs_type: "xfs" } } },
  });
  const observers = [east, west].map((worker) => d({
    id: "dev-" + worker.host, workers: [worker],
    daemon: { ...d().daemon, workers_total: 1 },
    pool_growth_caps_v1: {
      builder: { host: worker.host, user: worker.user, source: "daemon",
        max_build_growth_gib: worker === west ? 2 : 20 },
    },
  }));
  const workers = mergeWorkers(observers);
  const dispatchers = projectDispatchers(observers, workers);
  const input = { ...snap, workers, dispatchers, totals: computeTotals(workers, observers) };
  const devs = dispatchers.map((row) => derive.classifyDispatcher(row, undefined, SNAP_MS));
  const human = buildProblems({ devs, workers: derive.classifyAll(input), now: SNAP_MS });
  const full = buildLlmView(input, { view: "full", now: SNAP_MS });
  const conflicts = (p) => p.problems.filter((row) => row.kind === "dev.worker_conflict");
  chk("endpoint conflicts stay out of fleet totals without hiding the affected machine",
    full.summary.workers === 0 && full.summary.slots_total === 0 && full.summary.disk_free_gb === null &&
    isDeepStrictEqual(conflicts(human), conflicts(full)) && conflicts(full).length === 2 &&
    conflicts(full).some((p) => p.on === "dev-west" && p.severity === "critical" && p.detail.includes("/west")) &&
    conflicts(full).some((p) => p.on === "dev-east" && p.severity === "warn" && !p.detail.includes("/west")));
  chk("each dispatcher sees just its own slots, holds and growth limit",
    devs[0].workers.length === 1 && devs[0].workers[0].total_slots === 8 &&
    devs[1].workers.length === 1 && devs[1].workers[0].total_slots === 2 &&
    devs[1].worker_conflicts[0]?.health === "critical" && devs[0].worker_conflicts[0]?.health === "busy" &&
    devs[1].workers_pinned_only === 1 && devs[0].workers_pinned_only === 0 &&
    devs[0].growth_caps[0]?.max_build_growth_gib === 20);
  const diagnosis = buildLlmView(input, { view: "diagnose", target: "dev:dev-west", now: SNAP_MS });
  for (const format of ["json", "toon"]) {
    const encoded = encodeView(diagnosis, format);
    const result = format === "json" ? JSON.parse(encoded) : decodeToon(encoded);
    const local = result.detail.worker_conflicts?.[0];
    const slots = result.pool_as_seen_here?.[0];
    chk(`dev diagnosis names only the local endpoint with its own disk and cap (${format})`,
      local?.id === "builder" && local.host === "west" && local.pressure_trigger_mount === "/west" &&
      local.disk_free_gb === 0.5 && slots?.health === "critical" && slots.total === 2 &&
      slots.hold === "pinned_only" && slots.max_build_growth_gib === 2);
  }
  let rejected;
  try {
    buildLlmView(input, { view: "diagnose", target: "worker:builder", now: SNAP_MS });
  } catch (error) {
    rejected = error;
  }
  chk("a disputed name cannot direct a worker diagnosis to an arbitrary host", rejected instanceof UnknownTarget);
  const stale = { ...dispatchers[0], pool_conflicts_v1: [{ ...east, last_seen_unix: SNAP_S - 3601 }] };
  chk("both readers use the snapshot time to age a disputed worker",
    derive.classifyDispatcher(stale, undefined, SNAP_MS).worker_conflicts[0]?.health === "offline" &&
    classifyDev(stale, SNAP_MS).worker_conflicts[0]?.health === "offline");
}

// The same command can be queued twice with different placement constraints.
// Only the latest round for that particular request explains its wait.
{
  const waiter = "rchw-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const blocked = [
    { cause: "disk_headroom_reserved", workers: ["w1", "w10"] },
    { cause: "slots.insufficient", workers: ["w"] },
  ];
  const fenced = [{ cause: "project.source_fenced", workers: ["w10"] }];
  const first = ["9223372036854775809", "p", "cargo test", 1, 3, "5m", waiter, blocked];
  const second = ["9223372036854775810", "p", "cargo test", 2, 3, "2m", null, fenced];
  const old = ["43", "p", "cargo test", 3, 3, "1s"];
  const queued = [first, second, old];
  const source = d({ id: "dev-a", queued, queued_builds: 4 });
  const input = { ...snap, dispatchers: [source] };
  const browser = derive.classifyDispatcher(source).queued_records;
  chk("browser and agent keep the exact groupings, including a waiter without a journal",
    isDeepStrictEqual(browser, expandQueued(queued)) &&
    isDeepStrictEqual(browser.map((q) => q.blocked_by), [blocked, fenced, []]) &&
    browser[1].local_wrapper_id === null);
  for (const mode of ["diagnose", "full"]) {
    const view = buildLlmView(input, { view: mode, target: "dev:dev-a", now: SNAP_MS });
    for (const format of ["json", "toon"]) {
      let result;
      try {
        const encoded = encodeView(view, format);
        result = format === "json" ? JSON.parse(encoded) : decodeToon(encoded);
      } catch (error) {
        chk(`decode queue causes in ${mode} ${format}`, false, String(error));
        continue;
      }
      const dev = mode === "full" ? result.dev_machines[0] : result.dev_machine;
      const detail = mode === "full" ? result.dev_detail[0] : result.detail;
      const [a, b, legacy] = detail.queued_builds;
      chk(`${mode} ${format} keeps disk and slot waits separate from project exclusion`,
        a.id === first[0] && a.inspect === `rch jobs show ${waiter}` && isDeepStrictEqual(a.blocked_by, blocked) &&
        b.id === second[0] && !b.inspect && isDeepStrictEqual(b.blocked_by, fenced) &&
        !legacy.blocked_by && !b.recovery_hint);
      chk(`${mode} ${format} distinguishes uncollected waiters from missing blocker evidence`,
        dev.queued === 4 && dev.queued_omitted === 1 && detail.queued_builds.length === 3);
    }
  }
  const damaged = [
    null, { cause: " ", workers: ["w1"] }, { cause: "a\nb", workers: ["w"] },
    { cause: "bad", workers: "w" }, { cause: "bad", workers: [null, 1, ""] },
    { cause: "bad", workers: [] }, { ...blocked[0], unexpected: "private" },
  ];
  const rows = [first.with(7, damaged), second.with(7, { cause: "bad" })];
  for (const expand of [derive.expandQueued, expandQueued]) {
    chk("readers keep valid sibling groups and drop malformed or unrecognized data",
      isDeepStrictEqual(expand(rows).map((q) => q.blocked_by), [[blocked[0]], []]));
  }
}

// Growth caps come from a dispatcher's inventory. A fleet merge used to
// advertise whichever reserved tag arrived first as a property of the host.
{
  const identity = { id: "nitro", host: "h", user: "dev" };
  const daemon = {
    daemon: { workers_total: 1, workers_healthy: 1, slots_total: 4, slots_available: 4 },
    workers: [{ ...identity, total_slots: 4, used_slots: 0, status: "healthy" }],
    active_builds: [],
  };
  const config = (cap) => ({ workers: [{
    ...identity, tags: ["small", `max_build_growth_gib:${cap}`], max_build_growth_gib: cap,
  }] });
  const ok = (body) => ({ ok: true, text: JSON.stringify(body) });
  const section = (data) => ({ rc: 0, text: JSON.stringify({ success: true, data }) });
  const east = dispatcherFromProbe("east", sectionsFromApi({ status: ok(daemon), config: ok(config(12)) }, null));
  const west = dispatcherFromProbe("west", { sections: new Map([
    ["s", section({ daemon })], ["l", section(config(24))],
  ]) });
  for (const raw of [[east, west], [west, east]]) {
    const workers = mergeWorkers(raw);
    const dispatchers = projectDispatchers(raw, workers);
    const input = { ...snap, workers, dispatchers };
    const diagnose = (target) => buildLlmView(input, { view: "diagnose", target, now: SNAP_MS });
    const worker = diagnose("worker:nitro");
    const slots = derive.classifyAll(input)[0].slots_by_dispatcher;
    chk("growth caps follow each dispatcher through browser slot expansion in either order",
      isDeepStrictEqual(slots.east.growth_cap, { max_build_growth_gib: 12, source: "daemon" }) &&
      isDeepStrictEqual(slots.west.growth_cap, { max_build_growth_gib: 24, source: "workers.toml" }) &&
      slots.east.total === 4 && slots.west.total === 4);
    chk("worker diagnosis never promotes one growth cap to fleet health or tags",
      worker.worker.health === "healthy" && worker.worker.tags === "small" &&
      worker.growth_caps?.length === 2 &&
      worker.growth_caps.some((r) => r.dev === "west" && r.max_build_growth_gib === 24 && r.source === "workers.toml") &&
      worker.growth_caps.some((r) => r.dev === "east" && r.max_build_growth_gib === 12 && r.source === "daemon") &&
      isDeepStrictEqual(decodeToon(encodeView(worker)).growth_caps, worker.growth_caps));
    const full = buildLlmView(input, { view: "full", now: SNAP_MS });
    for (const [id, cap, source] of [["east", 12, "daemon"], ["west", 24, "workers.toml"]]) {
      const dev = diagnose(id);
      const browser = derive.classifyDispatcher(dispatchers.find((d) => d.id === id));
      const pool = decodeToon(encodeView(dev)).pool_as_seen_here[0];
      chk(`dev ${id} retains its own growth cap and source in browser and agent views`,
        pool.max_build_growth_gib === cap && pool.growth_cap_source === source &&
        browser.growth_caps?.[0]?.worker === "nitro" && browser.growth_caps[0].max_build_growth_gib === cap &&
        isDeepStrictEqual(browser.growth_caps, full.dev_detail.find((d) => d.id === id).growth_caps));
    }
  }
  const workers = mergeWorkers([east]);
  const [projected] = projectDispatchers([east], workers);
  for (const patch of [{ host: "different" }, { user: "other" }, { source: "tag" }, { max_build_growth_gib: -1 }]) {
    const changed = { ...east.pool_growth_caps_v1.nitro, ...patch };
    const dispatchers = [{ ...projected, pool_growth_caps_v1: { nitro: changed } }];
    const input = { ...snap, workers, dispatchers };
    const worker = buildLlmView(input, { view: "diagnose", target: "worker:nitro", now: SNAP_MS });
    chk(`worker diagnosis rejects unrelated or malformed cap evidence (${Object.keys(patch)[0]})`,
      !worker.growth_caps.length && !derive.classifyAll(input)[0].slots_by_dispatcher.east.growth_cap);
  }
  const legacy = { ...snap, workers: [{ ...w({ id: "nitro" }), tags: ["rust", "max_build_growth_gib:24"] }] };
  const old = buildLlmView(legacy, { view: "diagnose", target: "worker:nitro", now: SNAP_MS });
  chk("merged tags in an old snapshot cannot identify a growth cap",
    old.worker.tags === "rust" && !old.growth_caps?.length &&
    derive.classifyAll(legacy)[0].tags.join() === "rust");
}

// The same two workers have identical slot readings on each dispatcher.
// Only the local pin identifies which worker accepts ordinary jobs there.
{
  const observe = (id, reserved, ssh) => {
    const workers = ["bench-b", "bench-a"].map((worker) => ({
      id: worker, host: worker, user: "build", total_slots: 8, used_slots: 0,
      circuit_state: "closed", status: worker === reserved ? "pinned_only" : "healthy",
    }));
    const daemon = {
      daemon: { workers_total: 2, workers_healthy: 1, slots_total: 16, slots_available: 8 },
      workers, active_builds: [],
    };
    const probe = ssh
      ? { sections: new Map([["s", { rc: 0, text: JSON.stringify({ success: true, data: { daemon } }) }]]) }
      : sectionsFromApi({ status: { ok: true, text: JSON.stringify(daemon) } }, null);
    return dispatcherFromProbe(id, probe);
  };
  for (const [here, there] of [["bench-a", "bench-b"], ["bench-b", "bench-a"]]) {
    const observations = [observe("east", here, false), observe("west", there, true)];
    const workers = mergeWorkers(observations);
    const dispatchers = projectDispatchers(observations, workers);
    const fixture = { ...snap, dispatchers, workers };
    const diagnose = (target) => buildLlmView(fixture, { view: "diagnose", target, now: SNAP_MS });
    const dev = diagnose("east");
    const local = dev.pool_as_seen_here.find((entry) => entry.worker === here);
    const peer = dev.pool_as_seen_here.find((entry) => entry.worker === there);
    const { worker, detail } = diagnose(here);
    const browser = derive.classifyAll(fixture).find((v) => v.id === here);
    const slots = browser.slots_by_dispatcher;
    chk(`API and CLI report opposite reservations for ${here} with equal slot readings`,
      dev.dev_machine.workers_pinned_only === 1 && local.hold === "pinned_only" &&
      peer.hold === null && local.total === 8 && peer.total === 8 &&
      diagnose("west").pool_as_seen_here.find((entry) => entry.worker === there).hold === "pinned_only");
    chk(`browser and agent identify the dispatcher requiring a pin on ${here}`,
      slots.east.hold === "pinned_only" && !slots.west.hold &&
      browser.healthReason === worker.reason && worker.reason.includes("pinned only on east") &&
      detail.holds_by_dev === "east=pinned_only" && detail.slots_by_dev === "east=0/8|west=0/8");
    const decoded = decodeToon(encodeView(dev));
    chk(`TOON names the reserved worker and retains the slot table for ${here}`,
      decoded.detail.worker_holds?.[0]?.worker === here &&
      decoded.pool_as_seen_here.find((entry) => entry.worker === here).hold === "pinned_only");
    const { problems } = buildLlmView(fixture, { view: "problems", now: SNAP_MS });
    chk("intentional reservations alone never produce a fleet repair instruction",
      !problems.some((p) => p.kind === "fleet.degraded") &&
      problems.some((p) => p.target === here && p.detail.includes("pinned only on east")));
    const legacy = { ...fixture, dispatchers: dispatchers.map(({ pool_holds_v1, ...d }) => d) };
    const old = buildLlmView(legacy, { view: "diagnose", target: "east", now: SNAP_MS });
    chk("older snapshots never infer local reservations from merged worker status",
      old.dev_machine.workers_pinned_only === null && old.detail.worker_holds === null &&
      old.pool_as_seen_here.every((row) => row.hold === null));
  }
  const east = observe("east", "bench-a", false);
  const west = observe("west", "bench-b", true);
  for (const worker of east.workers) worker.status = "pinned_only";
  east.posture = "local_only";
  east.posture_description = "No workers available for automatic remote placement";
  east.daemon.workers_healthy = 0;
  east.daemon.slots_available = 0;
  const blocked = west.workers.find((v) => v.id === "bench-a");
  blocked.status = "drained";
  blocked.pressure.state = "critical";
  blocked.pressure.reason = "disk";
  const workers = mergeWorkers([east, west]);
  const dispatchers = projectDispatchers([east, west], workers);
  const fixture = { ...snap, dispatchers, workers };
  const full = buildLlmView(fixture, { view: "full", now: SNAP_MS });
  const pinned = full.problems.find((p) => p.kind === "dev.local-only");
  const drawer = derive.classifyDispatcher(dispatchers[0]);
  chk("a fully reserved pool explains automatic placement and keeps zero free slots",
    full.dev_machines[0].slots_free === 0 && full.dev_machines[0].workers_pinned_only === 2 &&
    drawer.workers_pinned_only === 2 && drawer.levelReason === pinned?.detail &&
    pinned?.detail.includes("reserved for pinned jobs") && pinned.action === "rch status --workers");
  const closed = {
    ...dispatchers[0], posture: "admission_closed", posture_description: "Maintenance in progress",
  };
  chk("a fully reserved pool cannot mask an admission barrier",
    derive.classifyDispatcher(closed).levelReason === "Maintenance in progress" &&
    classifyDev(closed).reason === "Maintenance in progress");
  const critical = full.problems.find((p) => p.kind === "worker.critical");
  chk("a full drain and independent pressure remain visible alongside a reservation",
    critical?.target === "bench-a" && critical.detail.includes("pressure: disk") &&
    critical.detail.includes("pinned only on east") &&
    full.worker_detail.find((r) => r.id === "bench-a").holds_by_dev === "east=pinned_only|west=drained");
  blocked.circuit_state = "open";
  const { worker: offline } = buildLlmView({ ...fixture, workers: mergeWorkers([east, west]) },
    { view: "diagnose", target: "bench-a", now: SNAP_MS });
  chk("an open circuit still takes precedence over a pin on another dispatcher",
    offline.health === "offline" && offline.reason.includes("circuit breaker open") &&
    offline.reason.includes("pinned only on east"));
  const bad = { ...dispatchers[0], pool_holds_v1: { "bench-a": "something_new" } };
  chk("a malformed hold cannot establish that the pool has zero reservations",
    derive.classifyDispatcher(bad).worker_holds === null &&
    buildLlmView({ ...fixture, dispatchers: [bad] }, { now: SNAP_MS }).dev_machines[0].workers_pinned_only === null);
}

// A tmpfs floor can fire while a third filesystem has the lowest free
// percentage. A capability refresh may even see a different mount at /tmp.
{
  const pressure = {
    ...w().pressure,
    state: "critical", reason: "tmp_free_below_floor",
    disk_source: "build", disk_free_gb: 50, disk_total_gb: 100,
    tightest_disk_free_gb: 136, tightest_disk_total_gb: 387,
    mounts_v1: {
      trigger: { mount_point: "/tmp", fs_type: "tmpfs" },
      build: { mount_point: "/scratch", fs_type: "xfs" },
      tightest: { mount_point: "/data", fs_type: "ext4" },
    },
  };
  const row = w({
    pressure,
    caps: {
      ...w().caps, tmp_disk_free_gb: 1.5, tmp_disk_total_gb: 2,
      tmp_disk_mount: { mount_point: "/", fs_type: "ext4" },
    },
  });
  const input = { ...snap, workers: [row] };
  const diagnose = buildLlmView(input, { view: "diagnose", target: row.id, now: SNAP_MS });
  const full = buildLlmView(input, { view: "full", now: SNAP_MS });
  const browser = derive.classify(row, SNAP_MS);
  const reason = "pressure: tmp_free_below_floor on /tmp (tmpfs)";
  chk("trigger alone explains pressure in the browser, worker and problem rows",
    browser.healthReason === reason && diagnose.worker.reason === reason &&
    diagnose.problems.find((p) => p.kind === "worker.critical")?.detail === reason &&
    full.workers[0].reason === reason);
  const detail = diagnose.detail;
  chk("agent detail separates capacity, trigger, lowest free ratio and capability probe",
    detail.pressure_trigger_mount === "/tmp" && detail.pressure_trigger_fs_type === "tmpfs" &&
    detail.build_disk_mount === "/scratch" && detail.build_disk_fs_type === "xfs" &&
    diagnose.worker.disk_source === "build" && diagnose.worker.disk_free_gb === 50 &&
    detail.disk_total_gb === 100 && diagnose.worker.disk_pct === 50 &&
    detail.tightest_disk_mount === "/data" && detail.tightest_disk_fs_type === "ext4" &&
    detail.tightest_disk_free_gb === 136 && detail.tightest_disk_total_gb === 387 &&
    detail.tmp_disk_mount === "/" && detail.tmp_disk_fs_type === "ext4" &&
    diagnose.worker.tmp_disk_free_gb === 1.5 && detail.tmp_disk_total_gb === 2);
  const toon = encodeView(full);
  chk("worker detail preserves mount fields in a flat TOON table",
    toon.includes("worker_detail[1]{") && isDeepStrictEqual(full.worker_detail[0], detail) &&
    isDeepStrictEqual(decodeToon(toon).worker_detail[0], detail));
  // Both dispatchers name the same refusal. One knows the build disk,
  // the other saw a fuller /tmp in its independent capability probe.
  const tmpFree = 0.125;
  const modern = { id: "west", workers: [row] };
  const legacy = { id: "east", workers: [w({
    pressure: {
      ...pressure, disk_source: "tightest", disk_free_gb: 0.1, disk_total_gb: 2,
      tightest_disk_free_gb: 0.1, tightest_disk_total_gb: 2,
      mounts_v1: { trigger: pressure.mounts_v1.trigger, tightest: pressure.mounts_v1.trigger },
    },
    caps: {
      ...w().caps, tmp_disk_free_gb: tmpFree, tmp_disk_total_gb: 2,
      tmp_disk_mount: pressure.mounts_v1.trigger,
    },
  })] };
  for (const pair of [[legacy, modern], [modern, legacy]]) {
    const workers = mergeWorkers(pair);
    const totals = computeTotals(workers, pair);
    const history = [historyPoint(snap.generated_at, totals)];
    const merged = { ...snap, workers, totals, history };
    const [ui] = derive.classifyAll(merged, SNAP_MS);
    const order = `with ${pair[0].id} first`;
    chk(`browser keeps the build disk and trigger ${order}`,
      ui?.healthReason === reason && ui.diskUsedPct === 50 &&
      isDeepStrictEqual(ui.pressure.mounts_v1, pressure.mounts_v1) && historyDiskFree(history[0], merged) === 50);
    chk(`browser keeps the independent /tmp probe ${order}`,
      ui?.caps.tmp_disk_free_gb === tmpFree && ui.caps.tmp_disk_total_gb === 2 &&
      isDeepStrictEqual(ui.caps.tmp_disk_mount, pressure.mounts_v1.trigger));
    const view = buildLlmView(merged, { view: "full", now: SNAP_MS });
    for (const format of ["json", "toon"]) {
      let result;
      try {
        const encoded = encodeView(view, format);
        result = format === "json" ? JSON.parse(encoded) : decodeToon(encoded);
      } catch (error) {
        chk(`decode merged disk readings in ${format} ${order}`, false, String(error));
        continue;
      }
      const disk = result.worker_detail?.[0];
      const worker = result.workers?.[0];
      chk(`${format} keeps build capacity and history ${order}`,
        result.summary?.disk_free_gb === 50 && result.summary.disk_reporting_workers === 1 &&
        worker?.disk_source === "build" && worker.disk_free_gb === 50 &&
        disk?.build_disk_mount === "/scratch" && result.history?.[0]?.disk_free_gb === 50);
      chk(`${format} keeps the pressure trigger and independent /tmp probe ${order}`,
        disk?.pressure_trigger_mount === "/tmp" && disk.tmp_disk_mount === "/tmp" &&
        disk.tmp_disk_fs_type === "tmpfs" && disk.tmp_disk_total_gb === 2 && worker?.tmp_disk_free_gb === tmpFree);
    }
  }
  for (const [patch, expected] of [
    [{ reason: null }, "critical pressure on /tmp (tmpfs)"],
    [{ reason: null, mounts_v1: { build: pressure.mounts_v1.build } }, "critical pressure"],
    [{ mounts_v1: undefined }, "pressure: tmp_free_below_floor"],
    [{ state: "warning", reason: null, mounts_v1: { trigger: { mount_point: "/cache disk" } } },
      "pressure warning on /cache disk"],
    [{ state: null, reason: null, disk_free_gb: 4, mounts_v1: undefined }, "disk 96% full"],
  ]) {
    const worker = w({ pressure: { ...pressure, ...patch } });
    chk(`pressure labels respect missing and legacy readings (${expected})`,
      derive.classify(worker, SNAP_MS).healthReason === expected &&
      classifyWorker(worker, SNAP_MS).reason === expected);
  }
  const unnamed = [null, 0].map((free, i) => w({
    id: `legacy-${i}`, pressure: { ...w().pressure, disk_free_gb: free, disk_total_gb: null },
  }));
  const mixed = buildLlmView({ ...snap, workers: unnamed }, { view: "full", now: SNAP_MS });
  for (const [reporting, expected] of [[0, null], [1, 0]]) {
    const totals = { disk_reporting_workers: reporting, disk_free_gb: 0, disk_total_gb: reporting * 100 };
    const { summary } = buildLlmView({ ...snap, totals }, { now: SNAP_MS });
    chk(`fleet summary distinguishes a full disk from unknown capacity (${reporting} reporting)`,
      summary.disk_reporting_workers === reporting && summary.disk_free_gb === expected &&
      summary.disk_used_pct === (reporting ? 100 : null));
  }
  for (const [format, result] of [["JSON", mixed], ["TOON", decodeToon(encodeView(mixed))]]) {
    chk(`missing disk readings stay distinct from measured zero in ${format}`,
      result.workers.find((r) => r.id === "legacy-0").disk_free_gb === null &&
      result.workers.find((r) => r.id === "legacy-1").disk_free_gb === 0 &&
      result.worker_detail.every((r) => r.disk_total_gb === null && r.pressure_trigger_mount === ""));
  }
}

// A stale or missing probe used to plot the same zero as a genuinely full
// filesystem. Old samples also rounded away the last fraction of a GiB.
{
  const free = 1 / 64;
  const history = [
    { disk_free_gb: 0 },
    { disk_free_gb: 8 },
    { disk_free_gb: 0, disk_reporting_workers: 0 },
    { disk_free_gb: 0, disk_reporting_workers: 1 },
    { disk_free_gb: free, disk_reporting_workers: 1 },
    { disk_free_gb: 7, disk_reporting_workers: 3 },
    { disk_free_gb: 0 },
  ].map((point, i) => ({ t: new Date(SNAP_MS - (6 - i) * 300_000).toISOString(), workers: 2, ...point }));
  const input = {
    ...snap, history,
    totals: { workers: 2, disk_reporting_workers: 1, disk_free_gb: free, disk_total_gb: 20 },
    workers: [w({
      pressure: { ...w().pressure, disk_free_gb: free, disk_total_gb: 20, tightest_disk_free_gb: free },
      caps: { ...w().caps, tmp_disk_free_gb: free },
    })],
  };
  const expected = [null, 8, null, 0, free, null, free];
  chk("browser preserves gaps and recovers a matching legacy point from the same snapshot",
    isDeepStrictEqual(history.map((h) => historyDiskFree(h, input)), expected));
  const view = buildLlmView(input, { view: "full", now: SNAP_MS });
  for (const format of ["json", "toon"]) {
    let result;
    try {
      const encoded = encodeView(view, format);
      result = format === "json" ? JSON.parse(encoded) : decodeToon(encoded);
    } catch (error) {
      chk(`decode mixed legacy and current disk history in ${format}`, false, String(error));
      continue;
    }
    chk(`disk history preserves gaps, zero and small positive values in ${format}`,
      isDeepStrictEqual(result.history.map((h) => h.disk_free_gb), expected) &&
      result.history[4].disk_reporting_workers === 1 && result.summary.disk_free_gb === free &&
      result.workers[0].disk_free_gb === free && result.workers[0].tmp_disk_free_gb === free &&
      result.worker_detail[0].tightest_disk_free_gb === free);
  }
  chk("reading old history leaves the original samples untouched", history[6].disk_free_gb === 0);
  for (const [name, disk_free_gb, disk_total_gb] of [
    ["negative free", -1, 100], ["over capacity", 101, 100], ["missing free", null, 100], ["empty volume", 0, 0],
  ]) {
    const pair = { disk_free_gb, disk_total_gb };
    const worker = w({ pressure: { ...w().pressure, ...pair } });
    const summary = buildLlmView({ ...snap, totals: pair }, { view: "summary", now: SNAP_MS }).summary;
    chk(`invalid disk pair cannot produce a usage percentage (${name})`,
      derive.classify(worker, SNAP_MS).diskUsedPct === null && classifyWorker(worker, SNAP_MS).diskUsedPct === null &&
      summary.disk_used_pct === null && summary.disk_free_gb === null);
  }
  for (const [value, display] of [[null, "—"], [0, "0 GiB"], [1 / 2048, "<1 MiB"], [free, "16 MiB"], [10, "10 GiB"], [1024, "1.0 TiB"]]) {
    chk(`binary disk units for ${value} GiB`, derive.fmtGiB(value) === display);
  }
}

// Keep outcomes per dispatcher. A memory window and stored history can
// overlap, and a refusal is already counted once in the failure total.
{
  const tests = {
    total_runs: 20, passed_runs: 8, failed_runs: 12,
    scope: { source: "recent_memory", max_records: 30 },
    failures_by_reason: {
      worker_refused: 6, tests_failed: 2, build_failed: 1, killed: 1, timed_out: 1, failed: 1,
    },
    worker_refusals_by_code: { "RCH-E330": 4, RCH_SOURCE_LOCK_UNAVAILABLE: 1, unknown: 1 },
  };
  const collect = (id, test_stats) => {
    const body = { daemon: d().daemon, workers: [], test_stats };
    return dispatcherFromProbe(id, sectionsFromApi({ status: { ok: true, text: JSON.stringify(body) } }, null));
  };
  const dispatchers = projectDispatchers([
    collect("dev-a", tests),
    collect("dev-b", { total_runs: 3, passed_runs: 2, failed_runs: 1 }),
  ], []);
  const input = { ...snap, dispatchers, workers: [] };
  const browser = derive.classifyDispatcher(dispatchers[0]);
  const diagnosis = buildLlmView(input, { view: "diagnose", target: "dev-a", now: SNAP_MS });
  const full = buildLlmView(input, { view: "full", now: SNAP_MS });
  const expected = {
    runs: 20, passed: 8, failed: 12, scope: tests.scope,
    failures_by_reason: tests.failures_by_reason,
    worker_refusals_by_code: tests.worker_refusals_by_code,
  };
  for (const [format, read] of [
    ["browser", () => browser.tests],
    ["full view", () => full.dev_detail.find((row) => row.id === "dev-a")?.tests],
    ["JSON", () => JSON.parse(encodeView(diagnosis, "json")).detail.tests],
    ["TOON", () => decodeToon(encodeView(diagnosis)).detail.tests],
  ]) {
    const name = `${format} retains the test failure evidence`;
    try {
      const actual = read();
      chk(name, isDeepStrictEqual(actual, expected), JSON.stringify(actual));
    } catch (error) {
      chk(name, false, error.message);
    }
  }
  const older = full.dev_detail.find((row) => row.id === "dev-b")?.tests;
  chk(
    "an older dispatcher keeps its own counts without borrowing causes or scope",
    older?.failed === 1 && older.scope.source === "unknown" &&
      !older.failures_by_reason && !older.worker_refusals_by_code,
  );
  const without = dispatchers.map(({ tests, ...rest }) => rest);
  const baseline = buildLlmView({ ...input, dispatchers: without }, { view: "full", now: SNAP_MS });
  chk(
    "recorded test failures never change current fleet problems or dispatcher health",
    browser.level === derive.classifyDispatcher(without[0]).level &&
      JSON.stringify(full.problems) === JSON.stringify(baseline.problems) &&
      JSON.stringify(full.dev_machines) === JSON.stringify(baseline.dev_machines),
  );
}

// ------------------------------------------ the re-added daemon facts
//
// alerts / issues / active / queued were dropped from the wire as unread and
// are back WITH consumers (src/problems.js, the dev-machine drawer). Same
// contract as the other tuples: both expanders agree, a snapshot without them
// yields empty arrays, and 0/false survive.
{
  const alerts = [
    [
      "worker_offline",
      "error",
      "w1",
      "Worker 'w1' is offline",
      "2026-08-26T10:00:00.000Z",
      "2026-08-26T11:00:00.000Z",
      "active",
    ],
  ];
  const issues = [["error", "Worker 'w1' is unreachable", "rch workers probe w1"]];
  const active = [
    [
      "1",
      "proj",
      "w1",
      "cargo build",
      "2026-08-26T11:30:00.000Z",
      4,
      394,
      "sync_up",
      true,
      false,
      true,
      0.25,
      8,
      395,
    ],
  ];
  const queued = [["2", "proj", "cargo test", 0, 4, "2m"]];
  const dv = derive.classifyDispatcher(d({ alerts, issues, active, queued }));
  chk(
    "alerts expand identically on both paths",
    JSON.stringify(dv.alert_records) === JSON.stringify(expandAlerts(alerts)) &&
      dv.alert_records[0].first_seen === "2026-08-26T10:00:00.000Z" &&
      dv.alert_records[0].state === "active",
  );
  chk(
    "issues expand identically on both paths",
    JSON.stringify(dv.issue_records) === JSON.stringify(expandIssues(issues)) &&
      dv.issue_records[0].remediation === "rch workers probe w1",
  );
  chk(
    "active builds expand identically, keeping false and 0.25",
    JSON.stringify(dv.active_records) === JSON.stringify(expandActive(active)) &&
      dv.active_records[0].hook_alive === true &&
      dv.active_records[0].heartbeat_stale === false &&
      dv.active_records[0].progress_stale === true &&
      dv.active_records[0].confidence === 0.25 &&
      dv.active_records[0].id === "1",
  );
  chk(
    "queued builds expand identically, keeping position 0",
    JSON.stringify(dv.queued_records) === JSON.stringify(expandQueued(queued)) &&
      dv.queued_records[0].position === 0,
  );
  const old = derive.classifyDispatcher(d());
  chk(
    "a snapshot without the new arrays yields empty records, not a crash",
    old.alert_records.length === 0 &&
      old.issue_records.length === 0 &&
      old.active_records.length === 0 &&
      old.queued_records.length === 0 &&
      expandAlerts(undefined).length === 0 &&
      expandActive(undefined).length === 0,
  );

  // An unreachable machine now says WHICH failure, on both paths.
  const un = d({
    reachable: false,
    collection_errors: ["status: ssh: connect to host x port 22: Connection refused"],
  });
  const a = derive.classifyDispatcher(un);
  const b = classifyDev(un);
  chk(
    "unreachable reason names the first collection error on both paths",
    a.levelReason === b.reason && b.reason.includes("Connection refused"),
    `derive="${a.levelReason}" llm="${b.reason}"`,
  );
}

// -------------------------------------------------- problems parity
//
// src/problems.js is ONE module, but it is fed by two classifier paths. This
// runs both — derive.ts verdicts (browser) and llm-view verdicts (endpoint) —
// through it over a fixture that trips every new rule, and asserts the rows
// are byte-identical. It is also the only place the new rules are pinned.
{
  const alerts = [
    [
      "worker_offline",
      "error",
      "w1",
      "down",
      "2026-08-26T10:00:00.000Z",
      "2026-08-26T11:00:00.000Z",
      "active",
    ],
  ];
  const issues = [["error", "Worker 'w1' is unreachable", "rch workers probe w1"]];
  const hints = [
    ["w1", "critical", "Worker w1 unreachable", "ssh w1 'echo ok'", "worker_unreachable"],
  ];
  const hookDead = [
    "7",
    "proj",
    "w2",
    "cargo test",
    "2026-08-26T11:00:00.000Z",
    900,
    900,
    "execute",
    false,
    true,
    true,
    0.9,
    8,
    3600,
  ];
  const stalled = [
    "8",
    "proj2",
    "w2",
    "cargo test",
    "2026-08-26T11:00:00.000Z",
    900,
    900,
    "execute",
    true,
    true,
    true,
    0.9,
    4,
    3600,
  ];
  const fine = [
    "9",
    "proj3",
    "w2",
    "cargo test",
    "2026-08-26T11:50:00.000Z",
    3,
    20,
    "execute",
    true,
    false,
    false,
    0.1,
    4,
    60,
  ];
  const daemon = (version) => ({
    version,
    uptime_secs: 60,
    pid: 1,
    workers_total: 2,
    workers_healthy: 1,
    slots_total: 10,
    slots_available: 8,
  });
  const snapFx = {
    schema: "rch.dashboard.snapshot.v2",
    label: "fx",
    generated_at: new Date(SNAP_MS).toISOString(),
    totals: {
      workers: 2,
      slots: 16,
      slots_used: 0,
      cores: 16,
      disk_free_gb: 1000,
      disk_total_gb: 2000,
      dispatchers_total: 3,
      dispatchers_reachable: 2,
      dispatchers_remote_ready: 0,
      builds_remote: 20,
      builds_local: 0,
      active_builds: 3,
    },
    dispatchers: [
      d({
        id: "dev-a",
        posture: "degraded",
        posture_description: "partial",
        daemon: daemon("1.0.60"),
        hints,
        alerts,
        issues,
        active: [hookDead, stalled, fine],
        hook: {
          claude_code: false,
          agents: [
            ["ClaudeCode", false],
            ["CodexCli", true],
          ],
        },
        compiler_survey: {
          source: "linux_proc", scope: "unmanaged_dispatcher_compilers",
          observed_unix_ms: SNAP_MS, count: 2, reason: null, refresh: "fresh",
        },
        shim: {
          installed: true,
          up_to_date: false,
          on_path: true,
          interception: "direct",
          local_builds_running: 2,
          toolchains_wrapped: 1,
          toolchains_total: 1,
        },
        doctor: {
          total: 3,
          passed: 2,
          warnings: 0,
          failed: 1,
          failing: [["daemon_socket", "fail", "Daemon not accepting connections", false]],
        },
        convergence: {
          status: "drifting",
          ready: 1,
          drifting: 1,
          converging: 0,
          failed: 0,
          stale: 0,
          workers: [["w2", "drifting", 2]],
        },
        pool_slots: [
          [0, 0],
          [2, 8],
        ],
      }),
      d({
        id: "dev-b",
        posture: "degraded",
        posture_description: "partial",
        daemon: daemon("1.0.59"),
        collection_errors: ["metrics: no response from 127.0.0.1:9100"],
        pool_slots: [
          [0, 8],
          [0, 8],
        ],
      }),
      d({
        id: "dev-c",
        reachable: false,
        posture: null,
        daemon: null,
        collection_errors: ["status: ssh: connect to host 10.0.0.3 port 22: No route to host"],
      }),
    ],
    workers: [
      w({
        id: "w1",
        status: "unreachable",
        circuit_state: "open",
        recovery_in_secs: 240,
        bypass: "RCH-I004 10.0.0.1",
      }),
      w({ id: "w2" }),
    ],
    history: [],
  };

  // Browser path.
  const bw = derive.classifyAll(snapFx);
  const bd = snapFx.dispatchers.map((x) => derive.classifyDispatcher(x));
  const browser = buildProblems({
    workers: bw,
    devs: bd,
    now: SNAP_MS,
    snapshotValid: true,
    ageSeconds: 0,
    staleAfter: 3600,
  });
  // Endpoint path.
  const api = buildLlmView(snapFx, { view: "problems", now: SNAP_MS });

  const history = (over) => buildLlmView({
    ...snapFx,
    dispatchers: [d(over)],
  }, { view: "full", now: SNAP_MS });
  const records = Array.from({ length: 12 }, (_, i) => bt({
    project: `p${12 - i}`, location: i < 10 ? "Remote" : "Local",
    completed_at: new Date(Date.UTC(2026, 0, 1, 0, 0, 1 - i)).toISOString(),
  }));
  const detail = history({ builds: records });
  const measured = detail.dev_machines[0];
  const mixed = buildLlmView({ ...snapFx, dispatchers: [
    d({ id: "busy", builds: records }),
    d({ id: "partial", build_stats: { total: 4, local: 1, remote: 1 } }),
    d({ id: "lost", reachable: false }),
    d({ id: "legacy", build_stats: null }),
  ] }, { now: SNAP_MS }).summary;
  chk("fleet totals use retained observations and disclose partial and missing dispatchers",
    mixed.builds_remote === 11 && mixed.builds_local === 1 && mixed.unknown_location === 2 &&
    mixed.history_dispatchers === 2 && mixed.history_dispatchers_complete === 1 &&
    mixed.basis === "retained_per_dispatcher" && mixed.offload_pct === null);
  const absent = history({ build_stats: null, builds: [] }).summary;
  chk("no retained reports leaves fleet counts unknown",
    absent.builds_remote === null && absent.builds_local === null &&
    absent.history_dispatchers === 0 && absent.offload_coverage === "unavailable");
  chk("recent counts and timestamps cover all 12 records across midnight",
    measured.basis === "recent:12" && measured.remote_builds === 10 && measured.local_builds === 2 &&
    measured.first_completion_ms === Date.UTC(2025, 11, 31, 23, 59, 50) &&
    measured.last_completion_ms === Date.UTC(2026, 0, 1, 0, 0, 1) && measured.records_dated === 12);
  chk("ten detail rows start at the newest end",
    detail.dev_detail[0].recent_builds.length === 10 &&
    detail.dev_detail[0].recent_builds[0].project === "p12" &&
    detail.dev_detail[0].recent_builds[9].project === "p3");
  for (const [name, over, basis, rem, loc, unknown] of [
    ["two attempts for the same project", { builds: [bt(), bt()] }, "recent:2", 2, 0, 0],
    ["unknown locations", { builds: [bt(), bt({ location: null }), bt({ location: 42 })] }, "recent:3", 1, 0, 2],
    ["retained fallback", { builds: [] }, "retained:10", 10, 0, 0],
    ["short counts", { builds: [], build_stats: { total: 3, remote: 1, local: 1 } }, "retained:3", 1, 1, 1],
    ["empty", { builds: [], build_stats: { total: 0, remote: 0, local: 0 } }, "retained:0", 0, 0, 0],
    ["missing", { builds: [], build_stats: null }, "", null, null, null],
  ]) {
    const view = history(over);
    const dev = view.dev_machines[0];
    const browser = derive.classifyDispatcher(d(over));
    chk(`${name}: no command rate inferred from retained or recent attempts`,
      dev.offload_pct === null && view.summary.offload_pct === null &&
      dev.basis === basis && dev.remote_builds === rem && dev.local_builds === loc &&
      dev.unknown_location === unknown && (!unknown || (browser.remotePct === null &&
        browser.records.unknown === unknown && !dev.locations_complete && browser.level !== "local-only")));
  }

  // The share of commands. Each expectation is counted by hand from the row.
  const commands = (over) => ({
    window_hours: 24, first_started_unix_ms: SNAP_MS - 3_600_000, as_of_unix_ms: SNAP_MS,
    answered: 0, ran_here: 0, refused: 0, no_result: 0, client_lost: 0,
    left_waiting: 0, cancelled: 0, running: 0, ...over,
  });
  const none = commands({ window_hours: null, first_started_unix_ms: null });
  for (const [name, counts, pct, owed, share, others] of [
    ["all answered", commands({ answered: 5 }), 100, 5, "5 of 5 got their result from a worker (100%)", null],
    ["one of 200 ran locally", commands({ answered: 199, ran_here: 1 }), 99, 200,
      "199 of 200 got their result from a worker (99%)", "1 ran locally"],
    ["refused, failed and lost", commands({ answered: 1, refused: 1, no_result: 1, client_lost: 1 }), 25, 4,
      "1 of 4 got their result from a worker (25%)",
      "1 refused · 1 ended without a result · 1 lost their client on a worker"],
    ["only refused", commands({ refused: 3 }), 0, 3, "0 of 3 got their result from a worker (0%)", "3 refused"],
    ["nobody waits for these", commands({ answered: 1, left_waiting: 6, cancelled: 2, running: 3 }), 100, 1,
      "1 of 1 got their result from a worker (100%)",
      "6 stopped while they waited for a worker · 2 cancelled · 3 running or waiting"],
    ["only running", commands({ running: 2 }), null, 0, "None has ended yet.", "2 running or waiting"],
    ["none started", none, null, 0, "No counted commands in the last 24 hours.", null],
  ]) {
    const view = history({ commands: counts });
    const diagnosis = buildLlmView({ ...snapFx, dispatchers: [d({ commands: counts })] },
      { view: "diagnose", target: d().id, now: SNAP_MS });
    const browser = derive.classifyDispatcher(d({ commands: counts }));
    const text = commandSummary(browser.commands);
    const row = (v) => v.dev_machines[0];
    const seen = [view, decodeToon(encodeView(view)), JSON.parse(encodeView(view, "json"))];
    chk(`commands, ${name}: browser, JSON and TOON agree on the share and its denominator`,
      seen.every((v) => row(v).offload_pct === pct && row(v).commands_owed === owed &&
        row(v).commands_answered === counts.answered && row(v).commands_ran_here === counts.ran_here &&
        row(v).commands_first_ms === counts.first_started_unix_ms && row(v).commands_as_of_ms === SNAP_MS &&
        row(v).offload_coverage === "rch_exec_commands" && v.summary.offload_pct === pct &&
        v.summary.commands_owed === owed && v.summary.offload_coverage === "rch_exec_commands") &&
      text.share === share && text.others === others &&
      isDeepStrictEqual(decodeToon(encodeView(diagnosis)).detail.commands, counts),
      JSON.stringify([row(view), text]));
  }
  const legacy = history({}).dev_machines[0];
  chk("commands, not reported: no share, and the browser says why",
    legacy.offload_pct === null && legacy.commands_owed === null && legacy.commands_answered === null &&
    legacy.offload_coverage === "attempts_only" && commandSummary(d().commands).share.startsWith("Unavailable"));
  const fleet = (...rows) => {
    const dispatchers = rows.map((over, i) => d({ id: `m${i}`, ...over }));
    const { summary } = buildLlmView({ ...snapFx, dispatchers }, { now: SNAP_MS });
    const { pct, owed, answered, reporting } = commandCoverage(dispatchers);
    return [summary.offload_pct, summary.commands_answered, summary.commands_owed,
      summary.commands_dispatchers, summary.offload_coverage,
      isDeepStrictEqual([pct, owed, answered, reporting], [summary.offload_pct, summary.commands_owed ?? 0,
        summary.commands_answered ?? 0, summary.commands_dispatchers])];
  };
  const good = { commands: commands({ answered: 9, refused: 1 }) };
  const bad = { commands: commands({ answered: 1, ran_here: 29 }) };
  for (const [name, rows, expected] of [
    ["adds commands, not percentages", [good, bad], [25, 10, 40, 2, "rch_exec_commands"]],
    ["a quiet machine adds nothing", [good, { commands: none }], [90, 9, 10, 2, "rch_exec_commands"]],
    ["one machine does not report", [good, {}], [null, 9, 10, 1, "some_dispatchers"]],
    ["one machine is unreachable", [good, { ...bad, reachable: false }], [null, 9, 10, 1, "some_dispatchers"]],
    ["windows of different length", [good, { commands: commands({ answered: 1, window_hours: 1 }) }],
      [null, 10, 11, 2, "some_dispatchers"]],
    ["no machine reports", [{}, {}], [null, null, null, 0, "attempts_only"]],
  ]) {
    const seen = fleet(...rows);
    chk(`fleet share, ${name}`, isDeepStrictEqual(seen, [...expected, true]), JSON.stringify(seen));
  }

  const closed = { ...snapFx.dispatchers[0], posture: "admission_closed", readiness: {
    reason: "restart_admission_barrier_active", slots: 0,
    observed_unix_ms: SNAP_MS, maintenance_generation: 7,
  } };
  const row = buildLlmView({ ...snapFx, dispatchers: [closed] }, { now: SNAP_MS }).dev_machines[0];
  chk("agent row gives the admission reason and observation behind a closed dispatcher",
    row.pool_slots_available === 0 && row.maintenance_generation === 7 &&
      row.pool_observed_ms === SNAP_MS && row.pool_reason === closed.readiness.reason);

  for (const [label, survey, time, reason] of [
    ["old snapshot", snapFx.dispatchers[0].compiler_survey, SNAP_MS + 900_000, "stale"],
    ["clock skew", snapFx.dispatchers[0].compiler_survey, SNAP_MS - 31_000, "clock_skew"],
    ["legacy raw count", undefined, SNAP_MS, "unattributed"],
    ["failed refresh", { ...snapFx.dispatchers[0].compiler_survey, refresh: "failed" }, SNAP_MS, "refresh_failed"],
  ]) {
    const d = { ...snapFx.dispatchers[0], compiler_survey: survey };
    const scoped = { ...snapFx, dispatchers: [d], totals: { ...snapFx.totals, local_builds_running: 2 } };
    const view = buildLlmView(scoped, { view: "summary", now: time });
    const human = buildProblems({ workers: bw, devs: [derive.classifyDispatcher(d)], now: time });
    chk(`${label} is unknown for browser, fleet total and agent row`,
      view.summary.local_builds_running === null && view.summary.compiler_surveys_known === 0 &&
        view.dev_machines[0].local_now === null && view.dev_machines[0].local_reason === reason &&
        ![...human.problems, ...view.problems].some((p) => p.kind === "dev.unmanaged_local_builds"));
  }

  chk(
    "problems are byte-identical on the browser and endpoint paths",
    JSON.stringify(browser.problems) === JSON.stringify(api.problems),
    `${browser.problems.length} vs ${api.problems.length}`,
  );
  chk(
    "next_actions are byte-identical on both paths",
    JSON.stringify(browser.next_actions) === JSON.stringify(api.next_actions),
  );

  const kinds = new Map(api.problems.map((p) => [`${p.kind} ${p.target}`, p]));
  const has = (k) => kinds.has(k);
  // dev-a's shim is installed and first on PATH, so cargo is still intercepted:
  // a missing hook there is a warning about non-cargo commands, not "nothing
  // is intercepted".
  chk(
    "a missing Claude Code hook with a working shim is a WARNING with the install command",
    has("dev.hook_missing dev-a") &&
      kinds.get("dev.hook_missing dev-a").severity === "warn" &&
      kinds.get("dev.hook_missing dev-a").action === "rch hook install" &&
      kinds.get("dev.hook_missing dev-a").on === "dev-a" &&
      /shim still intercepts cargo/.test(kinds.get("dev.hook_missing dev-a").detail),
  );
  {
    const noShim = buildLlmView(
      {
        ...snapFx,
        dispatchers: [
          { ...snapFx.dispatchers[0], shim: { ...snapFx.dispatchers[0].shim, installed: false } },
        ],
      },
      { view: "problems", now: SNAP_MS },
    );
    const hm = noShim.problems.find((p) => p.kind === "dev.hook_missing");
    chk(
      "a missing hook with NO working shim is critical",
      hm && hm.severity === "critical" && /nothing is intercepted/.test(hm.detail),
    );
    const shadowed = buildLlmView(
      {
        ...snapFx,
        dispatchers: [
          { ...snapFx.dispatchers[0], shim: { ...snapFx.dispatchers[0].shim, on_path: false } },
        ],
      },
      { view: "problems", now: SNAP_MS },
    );
    chk(
      "a shadowed shim does not count as coverage",
      shadowed.problems.find((p) => p.kind === "dev.hook_missing")?.severity === "critical",
    );
  }
  chk(
    "compiles outside rch are critical",
    has("dev.unmanaged_local_builds dev-a") &&
      kinds.get("dev.unmanaged_local_builds dev-a").detail.startsWith("2 compiler processes"),
  );
  chk(
    "a stale shim is a warning",
    has("dev.shim_stale dev-a") && kinds.get("dev.shim_stale dev-a").action === "rch shim install",
  );
  chk(
    "a failed doctor check is critical and names the check",
    has("dev.doctor_failed dev-a") &&
      /daemon_socket/.test(kinds.get("dev.doctor_failed dev-a").detail) &&
      kinds.get("dev.doctor_failed dev-a").action === "rch doctor",
  );
  chk(
    "a dead build hook is critical with the cancel command",
    has("build.hook_dead dev-a:7") &&
      kinds.get("build.hook_dead dev-a:7").action === "rch cancel 7",
  );
  chk(
    "a stalled build is a warning that says how to cancel",
    has("build.stalled dev-a:8") && /rch cancel 8/.test(kinds.get("build.stalled dev-a:8").detail),
  );
  chk(
    "a healthy active build raises nothing",
    !has("build.stalled dev-a:9") && !has("build.hook_dead dev-a:9"),
  );
  chk(
    "version skew flags the machine on the OLDER version",
    has("dev.daemon_version_skew dev-b") &&
      !has("dev.daemon_version_skew dev-a") &&
      kinds.get("dev.daemon_version_skew dev-b").action === "rch update",
  );
  chk(
    "a failed probe is a warning naming the probe",
    has("dev.collection_error dev-b") &&
      /metrics/.test(kinds.get("dev.collection_error dev-b").detail),
  );
  chk(
    "an ssh-unreachable machine's action runs from the collector",
    has("dev.unreachable dev-c") &&
      kinds.get("dev.unreachable dev-c").on === "collector" &&
      kinds.get("dev.unreachable dev-c").action === "ssh dev-c true",
  );
  chk(
    "convergence drift is a per-worker warning",
    has("worker.convergence_drift w2") &&
      /2 repos missing as seen from dev-a/.test(kinds.get("worker.convergence_drift w2").detail),
  );
  const w1 = kinds.get("worker.offline w1");
  chk(
    "a worker problem carries since (from alerts) and action (from hints)",
    w1 &&
      w1.since === "2026-08-26T10:00:00.000Z" &&
      w1.action === "ssh w1 'echo ok'" &&
      w1.on === "dev-a",
    JSON.stringify(w1),
  );
  chk(
    "a worker problem mentions circuit recovery and bypass",
    w1 && /retries in 4m/.test(w1.detail) && /bypass RCH-I004/.test(w1.detail),
    w1?.detail,
  );
  chk(
    "two degraded machines with a sick pool collapse into one fleet row",
    has("fleet.degraded fleet") &&
      !has("dev.degraded dev-a") &&
      !has("dev.degraded dev-b") &&
      /fix w1/.test(kinds.get("fleet.degraded fleet").detail),
  );
  chk(
    "problems are severity-sorted",
    api.problems.every(
      (p, i, arr) => i === 0 || arr[i - 1].severity === "critical" || p.severity !== "critical",
    ),
  );
  chk(
    "every field is a string on every row (TOON stays tabular)",
    api.problems.every((p) =>
      ["severity", "kind", "target", "detail", "since", "action", "on"].every(
        (k) => typeof p[k] === "string",
      ),
    ),
  );
  chk(
    "every emitted kind is in the catalogue the help view serves",
    api.problems.every((p) => p.kind in PROBLEM_KINDS),
    [...new Set(api.problems.map((p) => p.kind))].filter((k) => !(k in PROBLEM_KINDS)).join(","),
  );
  chk(
    "next_actions group by (on, command) and list every target",
    api.next_actions.some(
      (a) => a.on === "dev-a" && a.run === "rch hook install" && a.fixes === "dev-a",
    ),
  );
  chk(
    "summary counts the fleet-wide zeros-that-should-be-zero",
    api.summary.hooks_missing === 1 &&
      api.summary.local_builds_running === 2 &&
      api.summary.version_skew === 1 &&
      api.summary.daemon_version === "1.0.60",
  );
  // A single degraded machine is NOT collapsed: it is its own problem.
  const one = buildLlmView(
    { ...snapFx, dispatchers: [snapFx.dispatchers[0]] },
    { view: "problems", now: SNAP_MS },
  );
  chk(
    "a lone degraded machine keeps its own dev.degraded row",
    one.problems.some((p) => p.kind === "dev.degraded" && p.target === "dev-a") &&
      !one.problems.some((p) => p.kind === "fleet.degraded"),
  );
  // Two machines degraded for DIFFERENT reasons are two problems, not one.
  const differ = buildLlmView(
    {
      ...snapFx,
      dispatchers: [
        snapFx.dispatchers[0],
        { ...snapFx.dispatchers[1], posture_description: "something else entirely" },
        snapFx.dispatchers[2],
      ],
    },
    { view: "problems", now: SNAP_MS },
  );
  chk(
    "degraded machines with different reasons are not collapsed",
    !differ.problems.some((p) => p.kind === "fleet.degraded") &&
      differ.problems.filter((p) => p.kind === "dev.degraded").length === 2,
  );
  // A pool whose only trouble is warn-level (high load) cannot explain a
  // degraded posture, so the machines keep their own rows and the fleet row
  // does not blame the loaded worker.
  const onlyWarn = buildLlmView(
    {
      ...snapFx,
      workers: [
        w({ id: "w1", caps: { ...w().caps, load_avg_1: 40, num_cpus: 8 } }),
        w({ id: "w2" }),
      ],
      // No hints or issues about w1 anywhere, so the row has no advice to carry.
      dispatchers: snapFx.dispatchers.map((d) => ({ ...d, hints: [], issues: [], alerts: [] })),
    },
    { view: "problems", now: SNAP_MS },
  );
  chk(
    "warn-level workers are never named as a fleet root cause",
    !onlyWarn.problems.some((p) => p.kind === "fleet.degraded") &&
      onlyWarn.problems.some((p) => p.kind === "worker.warn" && p.target === "w1"),
  );
  // A worker warning with no advice names no machine to run nothing on.
  const w1warn = onlyWarn.problems.find((p) => p.kind === "worker.warn" && p.target === "w1");
  chk("a row with no action has no `on`", w1warn && w1warn.action === "" && w1warn.on === "");
  // Target scoping matches whole ids inside the fleet row, never substrings.
  const wholeId = buildLlmView(
    {
      ...snapFx,
      workers: [w({ id: "w1", status: "unreachable" }), w({ id: "w10" })],
      dispatchers: snapFx.dispatchers.map((d) => ({ ...d, hints: [], issues: [], alerts: [] })),
    },
    { view: "problems", target: "w10", now: SNAP_MS },
  );
  chk(
    "scoping to w10 does not pull in the fleet row that names w1",
    !wholeId.problems.some((p) => p.kind === "fleet.degraded"),
    JSON.stringify(wholeId.problems.map((p) => p.kind)),
  );
  // An rch-side failure (not ssh) on an unreachable machine is a daemon or
  // doctor question ON THAT BOX, never an ssh check from the collector.
  const rchDown = buildLlmView(
    {
      ...snapFx,
      dispatchers: [
        {
          ...snapFx.dispatchers[2],
          collection_errors: ["status: RCH-E400 Daemon not accepting connections"],
        },
      ],
    },
    { view: "problems", now: SNAP_MS },
  );
  const un = rchDown.problems.find((p) => p.kind === "dev.unreachable");
  chk(
    "a dead daemon on a reachable host is 'rch daemon start' on that box",
    un && un.action === "rch daemon start" && un.on === "dev-c",
    JSON.stringify(un),
  );

  // Targeting.
  const diag = buildLlmView(snapFx, { view: "diagnose", target: "W1", now: SNAP_MS });
  chk(
    "diagnose resolves a worker case-insensitively and scopes the problems",
    diag.target.type === "worker" &&
      diag.target.id === "w1" &&
      diag.problems.every((p) => p.target === "w1" || p.kind === "fleet.degraded") &&
      diag.detail.recovery_in_s === 240 &&
      diag.detail.slots_by_dev === "dev-a=0/0|dev-b=0/8" &&
      diag.hints_about.length === 1 &&
      diag.alerts_about.length === 1,
    JSON.stringify(diag.target),
  );
  const diagDev = buildLlmView(snapFx, { view: "diagnose", target: "dev-a", now: SNAP_MS });
  chk(
    "diagnose on a dev machine carries the self-checks and its pool view",
    diagDev.detail.hook.claude_code === false &&
      diagDev.detail.doctor.failing[0].check === "daemon_socket" &&
      diagDev.pool_as_seen_here.length === 2 &&
      diagDev.pool_as_seen_here[0].total === 0 &&
      diagDev.detail.active_builds.length === 3,
  );
  const scoped = buildLlmView(snapFx, { view: "summary", target: "dev-b", now: SNAP_MS });
  chk(
    "summary with a target filters the rows and keeps the fleet summary",
    scoped.dev_machines.length === 1 && scoped.workers.length === 0 && scoped.summary.workers === 2,
  );
  let threw = null;
  try {
    buildLlmView(snapFx, { view: "summary", target: "nope", now: SNAP_MS });
  } catch (e) {
    threw = e;
  }
  chk(
    "an unknown target throws UnknownTarget listing the known ids",
    threw instanceof UnknownTarget &&
      threw.known.dev_machines.includes("dev-a") &&
      threw.known.workers.includes("w2"),
  );
  const help = buildLlmView(snapFx, { view: "help" });
  chk("help lists every problem kind", help.kinds.length === Object.keys(PROBLEM_KINDS).length);
}

// Exercise the real collector -> compact wire -> browser/API boundary. The
// hook that disappeared at position 41 used to turn the verdict healthy.
{
  const fleet = [w({ id: "w1" }), w({ id: "w2" })];
  const snapshot = (rows, extra = {}) => {
    const daemon = { daemon: d().daemon, workers: fleet, active_builds: rows, ...extra };
    const sections = new Map(Array.from("scldhkm", (key) => {
      const data = key === "s" ? { posture: "remote_ready", daemon } : {};
      return [key, { rc: 0, text: key === "m" ? "# ok" : JSON.stringify({ success: true, data }) }];
    }));
    const dev = dispatcherFromProbe("dev", { sections, error: null });
    return {
      generated_at: new Date(SNAP_MS).toISOString(),
      workers: fleet, dispatchers: [dev], totals: { active_builds: dev.active_builds },
    };
  };
  const inspect = (snap, target) => buildLlmView(snap, {
    view: target ? "diagnose" : "full", target, now: SNAP_MS,
  });
  const buildRow = (id, patch = {}) => ({
    id_text: String(30071436022382747n + BigInt(id)),
    project_id: "proj", worker_id: "w1", detector_hook_alive: true,
    detector_heartbeat_stale: false, detector_progress_stale: false, ...patch,
  });
  for (const n of [0, 1, 39, 40, 41]) {
    const rows = Array.from({ length: n }, (_, i) => buildRow(i));
    const healthy = inspect(snapshot(rows));
    chk(`healthy pool with ${n} builds retains accurate detail counts`,
      healthy.problems_total === 0 && healthy.summary.active_builds === n &&
      healthy.dev_detail[0].active_builds.length === Math.min(40, n) &&
      healthy.dev_machines[0].active_omitted === Math.max(0, n - 40));
    if (!n) continue;
    rows[n - 1].detector_hook_alive = false;
    const forward = inspect(snapshot(rows));
    const reverse = inspect(snapshot([...rows].reverse()));
    chk(`hook death at row ${n} survives permutation with exact ID and one problem`,
      forward.summary.problems_critical === 1 && forward.problems_total === 1 &&
      forward.problems[0].action === `rch cancel ${rows[n - 1].id_text}` &&
      JSON.stringify(forward.problems) === JSON.stringify(reverse.problems));
  }
  const owner = "rchw-11111111-2222-4333-8444-555555555555";
  const tail = buildRow(40, { local_wrapper_id: owner, detector_hook_alive: false });
  const healthyRows = Array.from({ length: 40 }, (_, i) => buildRow(i));
  const retained = inspect(snapshot([...healthyRows, tail]));
  chk("a stopped owner beyond the detail cap retains its own inspection command",
    retained.dev_detail[0].active_builds.length === 40 &&
    retained.dev_detail[0].active_builds[0].id === tail.id_text &&
    retained.next_actions[0].run === `rch jobs show ${owner}` &&
    JSON.stringify(retained) === JSON.stringify(inspect(snapshot([tail, ...healthyRows]))));
  const many = Array.from({ length: 4096 }, (_, i) => buildRow(i, {
    detector_hook_alive: i >= 60,
    detector_progress_stale: i >= 60 && i < 80,
    detector_heartbeat_stale: true,
    worker_id: i < 50 ? "w1" : "w2",
    command: i === 4095 ? "omitted command" : "x".repeat(300),
  }));
  const snap = snapshot(many);
  const large = inspect(snap);
  const browser = buildProblems({
    workers: derive.classifyAll(snap), devs: snap.dispatchers.map((x) => derive.classifyDispatcher(x)),
  });
  chk("all critical and stalled builds counted before truncating details and actions",
    large.problems_total === 80 && large.summary.problems_critical === 60 &&
    large.summary.problems_warn === 20 && large.problems_omitted === 40 &&
    large.problems.length === 40 && large.next_actions.length === 40 &&
    large.dev_detail[0].active_builds.every((b) => b.hook_dead && b.command.length === 120) &&
    !JSON.stringify(snap).includes("omitted command") &&
    JSON.stringify(large) === JSON.stringify(inspect(snapshot([...many].reverse()))));
  chk("browser and machine agree on omissions, counts, identity and severity",
    browser.problems_total === 80 && browser.problems_critical === 60 && browser.problems_omitted === 40 &&
    JSON.stringify(browser.problems) === JSON.stringify(large.problems) &&
    JSON.stringify(browser.next_actions) === JSON.stringify(large.next_actions));
  const w2 = inspect(snap, "worker:w2");
  chk("a worker with no retained details still shows all its dead and stalled builds",
    w2.builds_running_here_total === 4046 && w2.builds_running_here_complete &&
    w2.builds_running_here_omitted === 4046 && w2.builds_running_here.length === 0 &&
    w2.summary.problems_critical === 10 && w2.summary.problems_warn === 20 &&
    w2.problems_omitted === 30 && w2.next_actions.length === 0);
  const partial = snapshot([buildRow(1)], { active_builds_truncated: true, active_builds_total: 12 });
  const legacy = snapshot([buildRow(1)]);
  delete legacy.dispatchers[0].active_summary;
  legacy.dispatchers[0].active_builds = 12;
  for (const [source, incomplete] of [
    ["truncated", partial],
    ["legacy", legacy],
    ["malformed", snapshot([null, buildRow(1)])],
    ["missing detectors", snapshot([{ id: 2, worker_id: "w2" }])],
    ["missing list", snapshot(undefined)],
  ]) {
    const result = inspect(incomplete);
    chk(`incomplete active source (${source}) does not certify a healthy fleet`,
      result.verdict !== "fleet healthy" && !result.dev_machines[0].active_complete &&
      result.problems.some((p) => p.kind === "dev.active_incomplete"));
  }
  const unknown = snapshot([buildRow(1, { worker_id: null, detector_hook_alive: false })]);
  chk("unknown worker keeps the alert on the owner and leaves worker coverage unknown",
    inspect(unknown).summary.problems_critical === 1 &&
    inspect(unknown).dev_machines[0].active_unattributed === 1 &&
    !inspect(unknown, "w1").builds_running_here_complete &&
    inspect(unknown, "w1").problems.some((p) => p.kind === "dev.active_incomplete"));
}
// Exact input curves test the reporting decision independently of machine
// noise. They are numerical controls, never fleet performance evidence.
{
  const stages = [
    "merge", "totals", "project", "intern", "stringify", "gzip", "aes_gcm", "gunzip",
    "rehydrate", "parse", "classifyAll", "classifyDispatchers", "llm_summary", "llm_full", "toon",
  ];
  const point = (n) => ({
    n, workers: n, observations: n, payload: { plaintext: 100 * n },
    stages: Object.fromEntries(stages.map((key) => [key, { cpuMs: n, wallMs: n, cpuMad: 0 }])),
  });
  const inspect = (runs) => {
    const lines = [];
    const analysis = reportScaling(runs, (line) => lines.push(line));
    return { ...analysis, text: lines.join("\n") };
  };
  const short = inspect([1, 10, 50].map(point));
  chk("the published ladder excludes startup and cannot claim linear scaling",
    short.insufficient.length === stages.length &&
    short.cpu.merge.fit === null && short.cpu.merge.excluded[0].reason === "startup" &&
    short.perUnit.merge.fit === null && short.payload.plaintext.fit === null &&
    short.text.includes("insufficient data for 15/15 CPU stages") &&
    !/every stage fits|linear in its input|no CPU stage crossed/.test(short.text));
  const repeated = inspect([10, 10, 50, 50].map(point));
  chk("repeating two sizes does not create four independent sizes",
    repeated.cpu.gzip.fit === null && repeated.cpu.gzip.repeats === 2);
  const complete = [1, 4, 16, 64].map(point);
  const linear = inspect(complete);
  chk("exact linear costs and constant per-unit costs fit with adequate coverage",
    linear.insufficient.length === 0 && linear.superlinear.length === 0 &&
    Math.abs(linear.cpu.merge.fit.k - 1) < 1e-10 && linear.cpu.merge.fit.r2 === 1 &&
    Math.abs(linear.perUnit.merge.fit.k) < 1e-10 &&
    Math.abs(linear.payload.plaintext.fit.k - 1) < 1e-10);
  for (const run of complete) run.stages.gzip.cpuMs = run.n ** 2;
  complete[2].stages.toon = undefined;
  complete[2].stages.project.cpuMs = Infinity;
  complete[2].stages.totals.cpuMs = NaN;
  complete[2].stages.parse.cpuMs = 0.005;
  complete[2].stages.intern.cpuMs = 150;
  const partial = inspect([...complete, point(Infinity), point(-5), point(4.5)]);
  chk("missing, nonfinite and sub-floor stages stay separate from a real quadratic signal",
    partial.superlinear.join() === "gzip" && Math.abs(partial.cpu.gzip.fit.k - 2) < 1e-10 &&
    partial.cpu.gzip.sizes.join() === "4,16,64" && partial.noisy.includes("intern") &&
    partial.insufficient.sort().join() === "parse,project,toon,totals" &&
    partial.perUnit.toon.fit === null && partial.cpu.parse.excluded[1].reason === "below floor" &&
    !partial.text.includes("no CPU stage crossed"));
}

// ------------------------------------------------ prod-check >40 cap & shared clock sync (bd-quup1)
{
  const capped = {
    problems: Array.from({ length: PROBLEMS_RENDER_CAP }, (_, i) => ({ kind: `worker.warn`, target: `w-${i}` })),
    problems_total: 47,
    problems_omitted: 7,
  };
  chk(
    "prod-check accepts 40 rendered rows when problems_total exceeds the 40-row cap",
    verifyProblemCountConsistency(capped, 40).ok,
    verifyProblemCountConsistency(capped, 40).detail,
  );
  chk(
    "prod-check accepts exact matches below the 40-row cap",
    verifyProblemCountConsistency({ problems: [{ kind: "worker.warn" }], problems_total: 1, problems_omitted: 0 }, 1).ok &&
      verifyProblemCountConsistency({ problems: [], problems_total: 0, problems_omitted: 0 }, 0).ok,
  );
  // Planted negative controls: legacy un-capped expectation or dropped omission count must fail.
  chk(
    "prod-check rejects un-capped row count when problems_total > 40",
    !verifyProblemCountConsistency(capped, 47).ok,
  );
  chk(
    "prod-check rejects missing problems_omitted when problems_total > 40",
    !verifyProblemCountConsistency({ ...capped, problems_omitted: 0 }, 40).ok,
  );
  chk(
    "prod-check rejects row count mismatch below cap",
    !verifyProblemCountConsistency({ problems: [{}, {}], problems_total: 2, problems_omitted: 0 }, 1).ok,
  );

  // Clock-sync invariant: passing the same `now` to buildProblems, compilerTotals, and
  // compilerSurvey flips staleness atomically at the 900s boundary across all surfaces.
  const observedMs = Date.UTC(2026, 8, 26, 12, 0, 0);
  const devWithSurvey = {
    ...d({ id: "dev-clock" }),
    shim: { installed: true, up_to_date: true, on_path: true },
    compiler_survey: {
      source: "linux_proc",
      scope: "unmanaged_dispatcher_compilers",
      count: 3,
      observed_unix_ms: observedMs,
      refresh: "fresh",
      reason: null,
    },
  };
  const freshNow = observedMs + 899_999;
  const staleNow = observedMs + 900_000;
  const freshSurvey = compilerSurvey(devWithSurvey, freshNow);
  const freshTotals = compilerTotals([devWithSurvey], freshNow);
  const freshProbs = buildProblems({ workers: [], devs: [devWithSurvey], now: freshNow });
  chk(
    "at 899.999s, compilerSurvey, compilerTotals, and buildProblems all agree the survey is fresh",
    freshSurvey.count === 3 &&
      freshTotals.local_builds_running === 3 &&
      freshProbs.problems.some((p) => p.kind === "dev.unmanaged_local_builds"),
  );
  const staleSurvey = compilerSurvey(devWithSurvey, staleNow);
  const staleTotals = compilerTotals([devWithSurvey], staleNow);
  const staleProbs = buildProblems({ workers: [], devs: [devWithSurvey], now: staleNow });
  chk(
    "at 900.000s, compilerSurvey, compilerTotals, and buildProblems all agree the survey is stale",
    staleSurvey.count === null &&
      staleSurvey.reason === "stale" &&
      staleTotals.local_builds_running === null &&
      !staleProbs.problems.some((p) => p.kind === "dev.unmanaged_local_builds"),
  );
  // NUL-delimited next_actions deduplication key works identically with the ASCII `\x00` escape.
  const dedup = buildProblems({
    workers: [],
    devs: [
      { ...d({ id: "dev-a" }), level: "unreachable", levelReason: "ssh refused", reachable: false, collection_errors: ["status: ssh: connect failed"] },
      { ...d({ id: "dev-b" }), level: "unreachable", levelReason: "ssh refused", reachable: false, collection_errors: ["status: ssh: connect failed"] },
    ],
    now: freshNow,
  });
  chk(
    "next_actions dedupes actions per (on, action) using the NUL separator escape",
    dedup.next_actions.length === 2 &&
      dedup.next_actions.every((a) => a.on === "collector"),
    JSON.stringify(dedup.next_actions),
  );
}
console.log(fails === 0 ? "\nALL PARITY CHECKS PASSED" : `\n${fails} PARITY CHECK(S) FAILED`);
process.exit(fails ? 1 : 0);
