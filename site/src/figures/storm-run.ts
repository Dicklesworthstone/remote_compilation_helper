/**
 * A storm through RCH: every agent starts a build at the same instant, put through storm_control's `simulate_storm`
 * and `check_all_invariants` (rch-common/src/storm_control.rs, compiled to WebAssembly as engine/pkg/storm).
 *
 * `simulate_storm` is RCH's own load simulator. It builds its jobs' identities and their queued guidance from rch-common's
 * real job identity and queue contract types, and models rchd's worker pool (slots, eligibility,
 * `speed / (1 + recent picks)` fairness, a bounded FIFO queue with a wait limit, fail-open and strict fallback) in
 * virtual time, with storm_control's own defaults (up to 64 waiting, for up to 30 s each; rchd's are 100 and 5 minutes).
 * The five invariants are the checks RCH's storm tests assert.
 *
 * The engine returns the event stream without timestamps; `trace` replays it on the simulator's clock. Build time
 * renders the first preset with the same functions, so the figure reads in full before any script runs, and
 * src/engine.test.ts pins what each preset shows.
 */
import init, { storm } from "../../engine/pkg/storm.js";

export type Eligibility = "healthy" | "degraded" | "temporary_bypass" | "admin_disabled";
/** What the reader can set: the storm, the fleet and the queue. */
export interface Setup {
  agents: number;
  workers: number;
  slots: number;
  /** `max_queue_depth`: how many jobs may wait before a fail-open job runs locally instead. */
  queue: number;
  /** The second worker's state; only healthy and degraded workers are schedulable. */
  bolt: Eligibility;
  /** Every fourth agent runs in strict (proof) mode: it may never fall back to a local build. */
  strict: boolean;
}
type Dial = "agents" | "workers" | "slots" | "queue";

export const NAMES = ["atlas", "bolt", "cinder", "drift", "ember", "flint"];
export const LIMITS: Record<Dial, readonly [number, number]> = { agents: [12, 160], workers: [2, 6], slots: [1, 12], queue: [0, 64] };
/** One second per job, as in storm_control's own healthy-storm test. */
export const JOB_MS = 1000;
/** The tolerances storm_control's healthy-storm test passes to `check_all_invariants`. */
export const FAIRNESS = 1.5;
export const FALLBACK_CAP = 0.25;
const KINDS = ["build", "test", "check"] as const;
export const STATE: Record<Eligibility, string> = {
  healthy: "Healthy",
  degraded: "Degraded",
  temporary_bypass: "Circuit open",
  admin_disabled: "Disabled",
};

/** The request `storm()` takes for a setup. */
export function request(s: Setup) {
  return {
    workers: NAMES.slice(0, s.workers).map((id) => ({ id, total_slots: s.slots, speed: 100, eligibility: id === "bolt" ? s.bolt : "healthy" })),
    jobs: Array.from({ length: s.agents }, (_, i) => ({
      runtime_ms: JOB_MS,
      project_root: `/data/projects/p${i % 4}`,
      kind: KINDS[i % 3],
      policy: s.strict && i % 4 === 3 ? "proof" : "fail_open",
    })),
    config: { max_queue_depth: s.queue },
    fairness_tolerance: FAIRNESS,
    max_fallback_ratio: FALLBACK_CAP,
  };
}

/* ---------- The presets, and what the page says about each ---------- */
export interface Preset {
  id: string;
  label: string;
  sub: string;
  why: string;
  setup: Setup;
  /** What the page claims: the checks that fail, and where the jobs went. Build time and the tests hold RCH to it. */
  expect: { failed: string[]; remote: number; local: number; refused: number };
}
const BASE: Setup = { agents: 24, workers: 3, slots: 4, queue: 64, bolt: "healthy", strict: false };

export const PRESETS: Preset[] = [
  {
    id: "healthy",
    label: "A healthy storm",
    sub: "24 agents · 3 workers × 4 slots",
    why: "Twice as many agents as slots, as in storm_control’s own healthy-storm test. Half start at once and the rest wait one turn in the queue.",
    setup: BASE,
    expect: { failed: [], remote: 24, local: 0, refused: 0 },
  },
  {
    id: "burst",
    label: "A much bigger burst",
    sub: "80 agents on the same 12 slots",
    why: "The queue fills to storm_control’s default limit of 64. The four agents past the limit build locally, so the line never grows without bound.",
    setup: { ...BASE, agents: 80 },
    expect: { failed: [], remote: 76, local: 4, refused: 0 },
  },
  {
    id: "sick",
    label: "A sick worker",
    sub: "bolt’s circuit is open",
    why: "A worker the circuit breaker has bypassed is never picked. Its slots sit empty and the two healthy workers take every build.",
    setup: { ...BASE, bolt: "temporary_bypass" },
    expect: { failed: [], remote: 24, local: 0, refused: 0 },
  },
  {
    id: "queue",
    label: "A queue that’s too short",
    sub: "60 agents, room for 4 to wait",
    why: "With room for only four to wait, 44 agents build locally: the storm the fleet is there to absorb. The fallback check fails, which is how RCH’s own storm test would catch a change like this.",
    setup: { ...BASE, agents: 60, queue: 4 },
    expect: { failed: ["no_unbounded_local_fallback_storm"], remote: 16, local: 44, refused: 0 },
  },
  {
    id: "strict",
    label: "Strict agents",
    sub: "every 4th must build remotely",
    why: "In storm_control’s model a strict job never waits: one that finds no free slot is refused on the spot, never run locally, so nothing falls back.",
    setup: { ...BASE, agents: 32, strict: true },
    expect: { failed: [], remote: 27, local: 0, refused: 5 },
  },
];
export const FIRST = "healthy";

/* ---------- What the engine answers ---------- */
export interface StormEvent {
  event: "queued" | "started" | "passed" | "fell_back" | "refused" | "cancelled";
  status: string;
  fallback_decision: string;
  local_job_id: string;
  remote_job_id?: number;
  selected_worker?: string;
  worker_id?: string;
  queue_depth?: number;
  duration_ms: number;
  detail?: string;
  reason_code?: string;
  command_fingerprint?: string;
}
export interface Invariant {
  name: string;
  passed: boolean;
  detail: string;
  violations: string[];
}
export interface Run {
  config: { max_queue_depth: number; queue_timeout_ms: number; fairness_window: number; cancel_delay_ms: number };
  summary: {
    total_jobs: number;
    remote_successes: number;
    local_fallbacks: number;
    proof_refusals: number;
    queue_timeouts: number;
    cancellations: number;
    p95_queue_wait_ms: number;
    p95_end_to_end_ms: number;
    per_worker_slot_utilization: Record<string, number>;
  };
  events: StormEvent[];
  all_passed: boolean;
  invariants: Invariant[];
}

/** One storm through the engine; the wasm must be initialized first (`ready()` in a page, `initSync` in Bun). */
export function run(s: Setup): Run {
  const r = JSON.parse(storm(JSON.stringify(request(s))));
  if (r.error) throw new Error(`storm: ${r.error}`);
  return r;
}

/** What the page claims about a preset, checked against the engine: "" when they agree. */
export function disagrees(p: Preset, r: Run) {
  const S = r.summary;
  const got = { failed: r.invariants.filter((i) => !i.passed).map((i) => i.name), remote: S.remote_successes, local: S.local_fallbacks, refused: S.proof_refusals };
  return JSON.stringify(got) === JSON.stringify(p.expect) ? "" : `${p.id}: RCH now says ${JSON.stringify(got)}`;
}

/** Loads storm.wasm once, from the address build.ts gives it. */
let loading: Promise<unknown> | undefined;
export function ready() {
  if (!loading) {
    const facts = JSON.parse(document.getElementById("facts")!.textContent!);
    loading = init({ module_or_path: facts.engine.packages.storm.wasm });
  }
  return loading;
}

/* ---------- The event stream, on the clock ---------- */
export type Fate = "remote" | "local" | "timeout" | "refused" | "cancelled";
export interface Job {
  id: string;
  kind: string;
  fate: Fate;
  events: StormEvent[];
  /** The virtual time of each event, in milliseconds. */
  times: number[];
  queued?: number;
  start?: number;
  end?: number;
  worker?: string;
  remote?: number;
  slot?: number;
}
export interface Trace {
  jobs: Job[];
  /** The last moment anything happens, remote or local. */
  end: number;
  /** Queue depth and builds running locally, as steps: [time, value]. */
  queue: [number, number][];
  local: [number, number][];
  peakQueue: number;
  peakLocal: number;
}

/**
 * Replays the stream on the simulator's clock. Jobs arrive at 0; a pass happens `duration_ms` after its start; a queue
 * timeout or a cancellation fires its configured delay after the job was queued; anything else happens when the event
 * before it did. Slots are numbered for drawing: each start takes the lowest free one.
 */
export function trace(r: Run, slots: Record<string, number>): Trace {
  let clock = 0;
  let depth = 0;
  const byId = new Map<string, Job>();
  const jobs: Job[] = [];
  const free = new Map(Object.entries(slots).map(([w, n]) => [w, Array<number>(n).fill(0)]));
  const queue: [number, number][] = [[0, 0]];
  const runs: [number, number][] = [];
  const step = (d: number) => {
    depth = d;
    const last = queue.at(-1)!;
    if (last[0] === clock) last[1] = d;
    else queue.push([clock, d]);
  };
  for (const e of r.events) {
    let j = byId.get(e.local_job_id);
    if (!j) {
      j = { id: e.local_job_id, kind: e.command_fingerprint ?? "", fate: "remote", events: [], times: [] };
      byId.set(j.id, j);
      jobs.push(j);
    }
    switch (e.event) {
      case "queued":
        j.queued = clock;
        step(depth + 1);
        break;
      case "started": {
        if (j.queued !== undefined) step(depth - 1);
        const w = e.selected_worker ?? e.worker_id ?? "";
        const open = free.get(w) ?? [];
        const slot = open.findIndex((t) => t <= clock);
        if (slot >= 0) open[slot] = Infinity;
        Object.assign(j, { start: clock, worker: w, remote: e.remote_job_id, slot: Math.max(slot, 0) });
        break;
      }
      case "passed": {
        const t = j.start! + e.duration_ms;
        if (t < clock) throw new Error(`storm: ${j.id} passed before the clock`);
        clock = t;
        j.end = clock;
        const open = free.get(j.worker!);
        if (open && j.slot !== undefined) open[j.slot] = clock;
        break;
      }
      case "fell_back":
        if (e.fallback_decision === "queue_timeout_fallback") {
          clock = Math.max(clock, (j.queued ?? 0) + r.config.queue_timeout_ms);
          step(depth - 1);
          j.fate = "timeout";
        } else j.fate = "local";
        j.start = clock;
        j.end = clock + e.duration_ms;
        runs.push([j.start, j.end]);
        break;
      case "refused":
        j.fate = "refused";
        j.start = j.end = clock;
        break;
      case "cancelled":
        clock = Math.max(clock, (j.queued ?? 0) + r.config.cancel_delay_ms);
        step(depth - 1);
        j.fate = "cancelled";
        break;
    }
    j.events.push(e);
    j.times.push(clock);
  }
  // Builds running locally at once, from the edges of each local run.
  const edges = runs.flatMap(([a, b]): [number, number][] => [[a, 1], [b, -1]]).sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const local: [number, number][] = [[0, 0]];
  let n = 0;
  for (const [t, d] of edges) {
    n += d;
    const last = local.at(-1)!;
    if (last[0] === t) last[1] = n;
    else local.push([t, n]);
  }
  const end = Math.max(1, clock, ...jobs.map((j) => j.end ?? 0));
  return { jobs, end, queue, local, peakQueue: Math.max(...queue.map(([, d]) => d)), peakLocal: Math.max(...local.map(([, d]) => d)) };
}

/** Which job to open first: a refusal, a fallback, a queued job, or the first. */
export function firstJob(t: Trace) {
  return (t.jobs.find((j) => j.fate === "refused") ?? t.jobs.find((j) => j.fate === "local" || j.fate === "timeout") ?? t.jobs.find((j) => j.queued !== undefined) ?? t.jobs[0])?.id ?? "";
}

/* ---------- Markup ---------- */
const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
const sec = (ms: number) => `${(ms / 1000).toFixed(ms >= 10_000 && ms % 1000 === 0 ? 0 : 1)} s`;
const n3 = (x: number) => +x.toFixed(3);
const plural = (k: number, one: string) => `${k} ${one}${k === 1 ? "" : "s"}`;
/** Counts of checks, in words as the sentences around them use. */
const COUNT = ["None", "One", "Two", "Three", "Four", "Five"];
const slotsOf = (s: Setup) => Object.fromEntries(NAMES.slice(0, s.workers).map((w) => [w, s.slots]));

/** The five checks in the page's words, keyed by the names storm_control gives them. */
export const CHECKS: Record<string, string> = {
  load_fairness: "Work spread across the fleet",
  no_duplicate_remote_job_ids: "One remote job id per job",
  no_unbounded_local_fallback_storm: "Local fallbacks under the cap",
  attach_cancel_guidance: "No agent left hanging",
  no_ineligible_worker_selected: "No work for sick workers",
};

/** A step series as an SVG area over [0, end] × [0, top], drawn into a 1000 × 100 box that the lane stretches. */
function area(steps: [number, number][], end: number, top: number) {
  const x = (t: number) => n3((t / end) * 1000);
  const y = (v: number) => n3(100 - (v / Math.max(top, 1)) * 96);
  const y0 = y(steps[0]![1]);
  let segs = "";
  for (const [t, v] of steps.slice(1)) segs += ` H${x(t)} V${y(v)}`;
  segs += " H1000";
  return `<svg viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true"><path class="ss-fill" d="M0 100 V${y0}${segs} V100Z"/><path class="ss-edge" d="M0 ${y0}${segs}" vector-effect="non-scaling-stroke"/></svg>`;
}

/** Whole seconds along the axis, spaced so there are at most about eight. */
function ticks(end: number) {
  const s = end / 1000;
  const every = [1, 2, 5, 10, 15, 30, 60].find((k) => s / k <= 8) ?? 60;
  const at: number[] = [];
  for (let t = 0; t <= s + 1e-9; t += every) at.push(t);
  return { every, at };
}

function timeline(r: Run, s: Setup, t: Trace, selected: string) {
  const workers = NAMES.slice(0, s.workers);
  const stateOf = (w: string): Eligibility => (w === "bolt" ? s.bolt : "healthy");
  const span = (a: number, b: number) => `--x:${n3((a / t.end) * 100)};--w:${n3(((b - a) / t.end) * 100)}`;
  const lanes = workers
    .map((w) => {
      const state = stateOf(w);
      const util = r.summary.per_worker_slot_utilization[w] ?? 0;
      const off = state === "temporary_bypass" || state === "admin_disabled";
      const bars = t.jobs
        .filter((j) => j.worker === w && j.start !== undefined && j.end !== undefined)
        .map((j) => `<i class="ss-bar${j.queued !== undefined ? " waited" : ""}${j.id === selected ? " on" : ""}" data-job="${j.id}" style="${span(j.start!, j.end!)};--y:${j.slot}"></i>`)
        .join("");
      const note = off ? STATE[state].toLowerCase() : `${plural(s.slots, "slot")}${state === "degraded" ? " · degraded" : ""}`;
      return `<div class="ss-lane ss-w${off ? " off" : ""}" style="--n:${s.slots}"><p class="ss-who"><b>${w}</b><small>${note}</small></p><div class="ss-track">${bars}${off ? `<span class="ss-shut">${STATE[state]} · no work</span>` : ""}</div><p class="ss-val"><b class="num">${Math.round(util * 100)}%</b><small>slots used</small></p></div>`;
    })
    .join("");
  const limit = r.config.max_queue_depth;
  const qTop = Math.max(limit, t.peakQueue, 1);
  const refused = t.jobs.filter((j) => j.fate === "refused").length;
  const tick = ticks(t.end);
  const axis = tick.at.map((k) => `<span style="--x:${n3(((k * 1000) / t.end) * 100)}">${k} s</span>`).join("");
  // Only healthy and degraded workers can be picked; a bypassed or disabled one isn't counted among those building.
  const usable = workers.filter((w) => stateOf(w) === "healthy" || stateOf(w) === "degraded").length;
  const across = usable === workers.length ? plural(usable, "worker") : `${usable} of ${workers.length} workers`;
  const label = `Timeline over ${sec(t.end)} of virtual time: ${plural(r.summary.remote_successes, "build")} across ${across}, ${t.peakQueue ? `at most ${t.peakQueue} waiting in the queue` : "none waiting in the queue"}, ${t.peakLocal ? `${t.peakLocal} at once` : "none"} on your machine${refused ? `, ${plural(refused, "strict job")} refused` : ""}.`;
  return `<div class="ss-tl" data-play role="group" aria-label="${esc(label)}" style="--g:${n3(((tick.every * 1000) / t.end) * 100)}%">
<div class="ss-lane ss-q"><p class="ss-who"><b>Queue</b><small>waiting</small></p><div class="ss-track">${area(t.queue, t.end, qTop)}${limit > 0 ? `<span class="ss-limit" style="--l:${n3((limit / qTop) * 96)}%"><span>limit ${limit}</span></span>` : ""}</div><p class="ss-val"><b class="num">${t.peakQueue}</b><small>at peak</small></p></div>
${lanes}
<div class="ss-lane ss-here${t.peakLocal ? " hot" : ""}"><p class="ss-who"><b>Your machine</b><small>local builds</small></p><div class="ss-track">${area(t.local, t.end, r.summary.total_jobs)}${refused ? `<span class="ss-refused">${refused} strict, refused</span>` : ""}</div><p class="ss-val"><b class="num">${t.peakLocal}</b><small>at once</small></p></div>
<div class="ss-axis" aria-hidden="true"><span>${axis}</span></div></div>`;
}

/** One job's events on the clock, with the fields the checks read. */
export function inspect(t: Trace, id: string) {
  const j = t.jobs.find((x) => x.id === id) ?? t.jobs[0];
  if (!j) return "";
  const i = t.jobs.indexOf(j);
  const where = { remote: `ran on <b>${esc(j.worker ?? "")}</b>`, local: "ran on your machine", timeout: "waited out the queue, then ran on your machine", refused: "was refused", cancelled: "was cancelled before it started" }[j.fate];
  const rows = j.events
    .map((e, k) => {
      const fields: [string, string | number | undefined][] = [
        ["fallback_decision", e.fallback_decision],
        ["selected_worker", e.selected_worker],
        ["remote_job_id", e.remote_job_id],
        ["queue_depth", e.queue_depth],
        ["duration_ms", e.duration_ms || undefined],
        // Not reason_code: the token storm_control gives a refusal, RCH-E301, names an unrelated error in rch's catalog.
      ];
      const chips = fields
        .filter(([, v]) => v !== undefined && v !== null)
        .map(([name, v]) => `<code><i>${name}</i> ${esc(String(v))}</code>`)
        .join("");
      return `<li class="ev-${e.event}"><span class="ss-t num">${sec(j.times[k]!)}</span><b class="ss-ev">${e.event}</b><span class="ss-f">${chips}</span>${e.detail ? `<q>${esc(e.detail)}</q>` : ""}</li>`;
    })
    .join("");
  const waited = j.fate === "remote" && j.queued !== undefined && j.start !== undefined ? `, after <b class="num">${sec(j.start - j.queued)}</b> in the queue` : "";
  return `<div class="ss-job-head"><p class="micro">One job’s events</p><div class="ss-step"><button type="button" class="ss-nav" data-step="-1" aria-label="Previous job"${i === 0 ? " disabled" : ""}>‹</button><code class="ss-id">${esc(j.id)}</code><button type="button" class="ss-nav" data-step="1" aria-label="Next job"${i === t.jobs.length - 1 ? " disabled" : ""}>›</button></div></div>
<p class="ss-job-sum"><code>${esc(j.kind)}</code> ${where}${j.remote !== undefined ? ` as remote job <b class="num">${j.remote}</b>` : ""}${waited}.</p>
<ol class="ss-events">${rows}</ol>`;
}

/** The whole answer for one setup, as HTML: verdict, numbers, timeline, the five checks and one job. */
export function render(r: Run, s: Setup, p?: Preset, selected?: string) {
  const S = r.summary;
  const t = trace(r, slotsOf(s));
  const pick = selected && t.jobs.some((j) => j.id === selected) ? selected : firstJob(t);
  const failed = r.invariants.filter((i) => !i.passed);
  const share = S.total_jobs ? S.local_fallbacks / S.total_jobs : 0;
  const where = [`${S.remote_successes} of ${S.total_jobs} builds ran on the fleet`, S.local_fallbacks ? `${S.local_fallbacks} on your machine` : "none on your machine", S.proof_refusals ? `${S.proof_refusals} strict ${S.proof_refusals === 1 ? "job was" : "jobs were"} refused` : ""].filter(Boolean);
  const what = failed.length
    ? `${COUNT[failed.length]} of the five checks ${failed.length === 1 ? "fails" : "fail"}: ${failed.map((f) => `${(CHECKS[f.name] ?? f.name).toLowerCase()}, ${f.violations[0] ?? f.detail}`).join("; ")}.`
    : `All five checks pass. ${where.join(", ").replace(/, ([^,]*)$/, " and $1")}.`;
  const capFailed = failed.some((f) => f.name === "no_unbounded_local_fallback_storm");
  const tiles: [label: string, value: string, note: string, cls: string][] = [
    ["On the fleet", String(S.remote_successes), `of ${S.total_jobs} agents`, "fleet"],
    ["On your machine", String(S.local_fallbacks), `${(share * 100).toFixed(share > 0 && share < 0.1 ? 1 : 0)}% · cap ${FALLBACK_CAP * 100}%`, S.local_fallbacks ? (capFailed ? "bad" : "warm") : "calm"],
    ["Strict, refused", String(S.proof_refusals), S.proof_refusals ? "refused, never run locally" : "none refused", S.proof_refusals ? "warm" : ""],
    ["p95 queue wait", sec(S.p95_queue_wait_ms), "virtual time", ""],
    ["p95 end to end", sec(S.p95_end_to_end_ms), "wait plus build", ""],
    ["Queue at peak", String(t.peakQueue), `limit ${r.config.max_queue_depth}`, ""],
  ];
  const checks = r.invariants
    .map((i) => {
      const extra = i.violations.slice(0, 2).map((v) => `<p class="ss-viol">${esc(v)}</p>`).join("") + (i.violations.length > 2 ? `<p class="ss-viol">and ${i.violations.length - 2} more</p>` : "");
      return `<li class="${i.passed ? "pass" : "fail"}"><span class="ss-mark">${i.passed ? "PASS" : "FAIL"}</span><div><p class="ss-name"><b>${esc(CHECKS[i.name] ?? i.name)}</b><code>${esc(i.name)}</code></p><p class="ss-detail">${esc(i.detail)}</p>${extra}</div></li>`;
    })
    .join("");
  return `<div class="ss-top"><div class="ss-verdict ${failed.length ? "is-fail" : "is-pass"}"><p class="ss-word">${failed.length ? "Fail" : "Pass"}<span>${5 - failed.length} of 5 pass</span></p><p class="ss-what">${esc(what)}</p>${p ? `<p class="ss-why">${esc(p.why)}</p>` : ""}</div>
<dl class="ss-tiles">${tiles.map(([l, v, note, cls]) => `<div${cls ? ` class="${cls}"` : ""}><dt>${l}</dt><dd><b class="num">${v}</b><small>${esc(note)}</small></dd></div>`).join("")}</dl></div>
${timeline(r, s, t, pick)}
<p class="ss-legend" aria-hidden="true"><span class="l-now">started at once</span><span class="l-wait">waited in the queue</span><span class="l-q">queue depth</span><span class="l-here">builds on your machine</span><span class="l-tip">Pick any build to read its events</span></p>
<div class="ss-low"><div class="ss-checks"><p class="micro">The five checks · <code>check_all_invariants</code></p><ul>${checks}</ul></div><div class="ss-job" data-job-panel>${inspect(t, pick)}</div></div>`;
}

/**
 * A time in milliseconds as the timing line prints it: never wider than the "0.00" the page is built with (timingHold)
 * for anything under ten seconds, so the line keeps its room.
 */
const millis = (ms: number) => (ms < 1 ? ms.toFixed(2) : ms < 99.95 ? ms.toFixed(1) : String(Math.round(ms)));

const timing = (events: string, agents: string, ms: string) =>
  `${events} events from ${agents} agents, simulated and checked in your browser in <b class="num">${ms} ms</b>.`;
/** The timing line under the storm. */
export const timingLine = (r: Run, ms: string) => timing(String(r.events.length), String(r.summary.total_jobs), ms);
/**
 * The line at its widest, which the page is built with under it, unseen, to hold its room (diagrams.ts timeLine): a
 * storm has at most 160 agents and three events each, so three digits of each, in Inter's widest digit.
 */
export const timingHold = timing("444", "444", "0.00");

/** One sentence for screen readers. */
export function said(r: Run, label: string) {
  const failed = r.invariants.filter((i) => !i.passed);
  const S = r.summary;
  const names = failed.map((f) => `“${CHECKS[f.name] ?? f.name}”`);
  const checks = failed.length
    ? `${COUNT[failed.length]!.toLowerCase()} of the five checks ${failed.length === 1 ? "fails" : "fail"}, ${names.join(" and ")}`
    : "all five checks pass";
  return `${label}: ${checks}. ${S.remote_successes} of ${S.total_jobs} builds ran on the fleet and ${S.local_fallbacks || "none"} on your machine${S.proof_refusals ? `; ${plural(S.proof_refusals, "strict job")} refused` : ""}.`;
}

/* ---------- In the page ---------- */
export default async function mount(root: HTMLElement) {
  await ready();
  const out = root.querySelector<HTMLElement>("[data-out]")!;
  const status = root.querySelector<HTMLElement>("[data-status]")!;
  const time = root.querySelector<HTMLElement>("[data-time]")!;
  const presets = [...root.querySelectorAll<HTMLButtonElement>("[data-preset]")];
  const dials = (Object.keys(LIMITS) as Dial[]).map((name) => [name, root.querySelector<HTMLElement>(`[data-range="ss-${name}"]`)!] as const);
  const states = [...root.querySelectorAll<HTMLButtonElement>('[data-seg="ss-bolt"] button')];
  const strict = root.querySelector<HTMLButtonElement>('[data-toggle="ss-strict"]')!;

  let preset: Preset | undefined = PRESETS.find((p) => p.id === FIRST)!;
  let setup: Setup = { ...preset.setup };
  let current!: { r: Run; t: Trace };
  let selected = "";
  let speak: ReturnType<typeof setTimeout> | undefined;

  /** Runs the storm a few times for a few milliseconds, because browsers round performance.now(). */
  const timed = () => {
    let r!: Run;
    let n = 0;
    const t0 = performance.now();
    do {
      r = run(setup);
      n++;
    } while (performance.now() - t0 < 3 && n < 50);
    time.innerHTML = timingLine(r, millis((performance.now() - t0) / n));
    const wrong = preset ? disagrees(preset, r) : "";
    if (wrong) console.warn(`storm-run: ${wrong}`);
    current = { r, t: trace(r, slotsOf(setup)) };
    return r;
  };
  const show = (replay: boolean) => {
    const r = timed();
    if (!current.t.jobs.some((j) => j.id === selected)) selected = firstJob(current.t);
    out.innerHTML = render(r, setup, preset, selected);
    if (!replay) out.querySelector(".ss-tl")!.removeAttribute("data-play");
    clearTimeout(speak);
    speak = setTimeout(() => (status.textContent = said(r, preset?.label ?? "Your storm")), replay ? 0 : 600);
  };
  const paint = (name: Dial, v: number) => {
    const el = dials.find(([n]) => n === name)![1];
    const input = el.querySelector("input")!;
    const [lo, hi] = LIMITS[name];
    input.value = String(v);
    input.style.setProperty("--p", `${((v - lo) / (hi - lo)) * 100}%`);
    input.setAttribute("aria-valuetext", name === "queue" ? `${v} may wait` : name === "slots" ? `${plural(v, "slot")} each` : String(v));
    el.querySelector("output")!.textContent = String(v);
  };
  const sync = () => {
    for (const [name] of dials) paint(name, setup[name]);
    for (const b of states) b.setAttribute("aria-pressed", String(b.dataset.v === setup.bolt));
    strict.setAttribute("aria-pressed", String(setup.strict));
    for (const b of presets) b.setAttribute("aria-pressed", String(b.dataset.preset === preset?.id));
  };
  // A slider's run waits for the next frame; a preset or a toggle in the same frame runs now and cancels it.
  let queued = 0;
  const change = (next: Partial<Setup>, from?: Preset) => {
    cancelAnimationFrame(queued);
    queued = 0;
    preset = from;
    setup = from ? { ...from.setup } : { ...setup, ...next };
    if (from) selected = "";
    sync();
    show(true);
  };
  const choose = (id: string, fromNav: boolean) => {
    selected = id;
    for (const b of out.querySelectorAll(".ss-bar.on")) b.classList.remove("on");
    out.querySelector(`.ss-bar[data-job="${id}"]`)?.classList.add("on");
    const panel = out.querySelector<HTMLElement>("[data-job-panel]")!;
    const dir = fromNav ? (document.activeElement as HTMLElement | null)?.dataset.step : undefined;
    panel.innerHTML = inspect(current.t, id);
    if (dir) {
      const same = panel.querySelector<HTMLButtonElement>(`[data-step="${dir}"]`);
      (same && !same.disabled ? same : panel.querySelector<HTMLButtonElement>("[data-step]:not(:disabled)"))?.focus();
    }
    const j = current.t.jobs.find((x) => x.id === id)!;
    status.textContent = `${j.id}, ${j.kind}: ${j.events.map((e) => e.event).join(", then ")}.`;
  };

  root.addEventListener("click", (e) => {
    const target = e.target as HTMLElement;
    const p = target.closest<HTMLButtonElement>("[data-preset]");
    if (p) return change({}, PRESETS.find((x) => x.id === p.dataset.preset));
    const v = target.closest<HTMLButtonElement>('[data-seg="ss-bolt"] button');
    if (v) return change({ bolt: v.dataset.v as Eligibility });
    if (target.closest('[data-toggle="ss-strict"]')) return change({ strict: !setup.strict });
    const bar = target.closest<HTMLElement>("[data-job]");
    if (bar) return choose(bar.dataset.job!, false);
    const nav = target.closest<HTMLButtonElement>("[data-step]");
    if (nav) {
      const jobs = current.t.jobs;
      const at = Math.max(0, jobs.findIndex((j) => j.id === selected));
      choose(jobs[Math.min(jobs.length - 1, Math.max(0, at + Number(nav.dataset.step)))]!.id, true);
    }
  });
  for (const [name, el] of dials) {
    const input = el.querySelector("input")!;
    input.addEventListener("input", () => {
      preset = undefined;
      setup = { ...setup, [name]: Number(input.value) };
      paint(name, setup[name]);
      for (const b of presets) b.setAttribute("aria-pressed", "false");
      queued ||= requestAnimationFrame(() => {
        queued = 0;
        show(false);
      });
    });
    input.disabled = false;
  }
  for (const b of [...presets, ...states, strict]) b.disabled = false;
  // The first storm is already on the page from the build; this run times it here and wires up the job panel.
  timed();
  selected = out.querySelector<HTMLElement>(".ss-bar.on")?.dataset.job ?? firstJob(current.t);
}
