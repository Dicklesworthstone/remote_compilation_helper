/**
 * Static diagrams for the home page, drawn at build time. Numbers come from facts.ts; classifier examples are run
 * through the real engine, so each diagram says what the code does today.
 */
import { readFileSync } from "node:fs";
import { initSync as initCatalog } from "../engine/pkg/catalog.js";
import { initSync as initHook } from "../engine/pkg/hook.js";
import { initSync as initRabs } from "../engine/pkg/rabs.js";
import { initSync as initStorm, storm } from "../engine/pkg/storm.js";
import { DOCS } from "./docs";
import * as F from "./facts";
import { blob, escape } from "./layout";
import * as EC from "./figures/catalog";
import { rewrite, type Answer } from "./figures/classifier";
import * as XH from "./figures/exchange";
import { render as renderPlan } from "./figures/rabs-plan";
import { PLAN, PLAN_FIRST, plan, planDisagrees, WHY, WHY_FIRST, whyDisagrees, whyMiss, type PlanPreset, type WhyPreset } from "./figures/rabs-sample";
import { COMPONENT, render as renderWhy, timingLine as whyTiming } from "./figures/rabs-why";
import { budgetPanel, warmth } from "./figures/selection";
import * as SR from "./figures/storm-run";
import { copy, icon, range, seg, toggle, type Icon } from "./parts";

export type Ask = (cmd: string) => Answer;
const c = (s: string) => `<code>${escape(s)}</code>`;
const word = F.numberWord;
/** A wait in seconds as the copy says it: whole minutes as minutes. */
export const duration = (s: number) => (s % 60 === 0 ? `${s / 60} minute${s === 60 ? "" : "s"}` : `${s} seconds`);

/**
 * The line a live figure writes under its answer once it has run in the reader's browser. Its room is there from the
 * first paint: the same words with the widest numbers the line prints lie under it, invisible, so nothing moves when the
 * figure starts. Numbers are monospaced: three characters cover 1.0–999 µs, four 0.01–99.9 ms. Counts are in Inter,
 * whose widest digit is 4: 4,444 is the widest count up to 5,000 runs, 2,000 the widest up to the catalog's 2,000.
 * Without scripts the line never comes, and no room is held.
 */
const timeLine = (widest: string) => `<p class="rx-time"><span class="hold" aria-hidden="true" data-needs-js>${widest}</span><span data-time></span></p>`;

/* ---------- 01 The incident on record ---------- */
/** The storm on record in shim.rs, beside the cap the cargo shim has put on every local build it runs since. */
export function incident() {
  const S = F.recordedStorm;
  const grid = (n: number, cls: string, said: string) =>
    `<div class="threads ${cls}" role="img" aria-label="${said}">${Array.from({ length: S.threads }, (_, i) => `<i${i < n ? " class=on" : ""}></i>`).join("")}</div>`;
  return `<div class="inc">
<div class="inc-side before"><p class="inc-h"><span class="micro">A repo’s Cargo config</span><code>jobs = -1</code></p>
<p class="inc-big"><b class="num">${S.rustc}</b><span>rustc at once on a ${S.threads}-thread host</span></p>
${grid(S.rustc, "hot", `${S.rustc} rustc processes at once, against ${S.threads} hardware threads`)}
<dl class="inc-stats"><div><dt>each linker</dt><dd>~${S.linkerGb} GB</dd></div><div><dt>of linkers</dt><dd>${S.linkersGb} GB</dd></div><div><dt>disk busy, for hours</dt><dd>${S.diskPct}%</dd></div></dl>
<div class="mem" role="img" aria-label="${S.linkersGb} GB of linkers overran RAM and swap"><span class="cap">RAM + swap</span><span class="over">${S.linkersGb} GB of linkers</span></div></div>
<div class="inc-to" aria-hidden="true"><span>rch shim</span></div>
<div class="inc-side after"><p class="inc-h"><span class="micro">Every local build through the shim</span><code>CARGO_BUILD_JOBS=${S.capJobs}</code></p>
<p class="inc-big"><b class="num">${S.capJobs}</b><span>jobs at most, the shim’s default cap</span></p>
${grid(S.capJobs, "ok", `At most ${S.capJobs} jobs at once on the same ${S.threads}-thread host`)}
<p class="inc-note">${copy(`\`CARGO_BUILD_JOBS\` outranks every Cargo config file, so a committed \`jobs = -1\` can’t lift it. \`RCH_LOCAL_MAX_JOBS\` sets the cap, and a \`CARGO_BUILD_JOBS\` you export yourself still wins.`)}</p></div></div>`;
}

/* ---------- 01 A storm through RCH ---------- */
/** storm.wasm, run here at build time so the figure paints storm_control's real answer before any script loads. */
let stormReady = false;
function stormEngine() {
  if (stormReady) return;
  initStorm({ module: readFileSync(F.enginePackages.storm.wasm) });
  // The page says what every preset does. If RCH stops answering that way, the build stops here.
  const wrong = SR.PRESETS.map((p) => SR.disagrees(p, SR.run(p.setup))).filter(Boolean);
  if (wrong.length) throw new Error(`diagrams: the storm figure no longer matches storm_control (${wrong.join("; ")}); update src/figures/storm-run.ts`);
  stormReady = true;
}
/** storm_control's own defaults (`StormConfig::new`): what the engine runs with when a request sets none. */
export function stormDefaults(): SR.Run["config"] {
  stormEngine();
  const r = JSON.parse(storm(JSON.stringify({ workers: [], jobs: [] })));
  if (r.error || !r.config) throw new Error(`diagrams: storm_control gave no default config (${r.error ?? "none"})`);
  return r.config;
}
/** Controls that scripts turn on: until then they show the figure's first state and do nothing. */
export const inert = (html: string) => html.replaceAll("<input ", "<input disabled ").replaceAll("<button ", "<button disabled ");

/** The storm figure: presets, the dials, and the first storm as storm_control simulates and checks it. */
export function stormRun() {
  stormEngine();
  const first = SR.PRESETS.find((p) => p.id === SR.FIRST)!;
  const s = first.setup;
  const r = SR.run(s);
  const [a, w, sl, q] = [SR.LIMITS.agents, SR.LIMITS.workers, SR.LIMITS.slots, SR.LIMITS.queue];
  const picks = SR.PRESETS.map(
    (p) => `<button type="button" class="rx-pick" data-preset="${p.id}" aria-pressed="${p.id === SR.FIRST}" disabled><b>${escape(p.label)}</b><small>${escape(p.sub)}</small></button>`,
  ).join("");
  const dials = inert(
    range("ss-agents", "Agents at once", a[0], a[1], 1, s.agents, String(s.agents)) +
      range("ss-workers", "Workers", w[0], w[1], 1, s.workers, String(s.workers)) +
      range("ss-slots", "Slots each", sl[0], sl[1], 1, s.slots, String(s.slots), `${s.slots} slots each`) +
      range("ss-queue", "Queue limit", q[0], q[1], 1, s.queue, String(s.queue), `${s.queue} may wait`),
  );
  const states = inert(seg("ss-bolt", "bolt’s state", (Object.entries(SR.STATE) as [string, string][]), s.bolt));
  return `<div class="rx ss"><div class="rx-picks" data-needs-js><p class="micro rx-g" id="ss-g"><i aria-hidden="true"></i>A storm</p><div class="rx-list" role="group" aria-labelledby="ss-g">${picks}</div>
<p class="micro rx-g" id="ss-own"><i aria-hidden="true"></i>Or set your own</p><div class="ss-dials" role="group" aria-labelledby="ss-own">${dials}<div class="ss-state"><p class="ss-dial-l" aria-hidden="true">bolt is</p>${states}</div>${inert(toggle("ss-strict", "Every 4th agent strict", s.strict))}</div></div>
<div class="rx-main"><div class="ss-out" data-out>${SR.render(r, s, first)}</div>${timeLine(SR.timingHold)}</div><p class="sr" role="status" data-status></p></div>`;
}

/* ---------- 02 The exchange with Claude Code ---------- */
/** hook.wasm, run here at build time so the exchange paints rch's real answer before any script loads. */
let hookReady = false;
function hookEngine() {
  if (hookReady) return;
  initHook({ module: readFileSync(F.enginePackages.hook.wasm) });
  const wrong = XH.PRESETS.map((p) => XH.disagrees(p, XH.reply(p.command, p.extra, F.confidenceThreshold))).filter(Boolean);
  if (wrong.length) throw new Error(`diagrams: the exchange figure no longer matches rch hook (${wrong.join("; ")}); update src/figures/exchange.ts`);
  hookReady = true;
}

/** The exchange figure: presets, and the first event with rch's reply. */
export function exchange() {
  hookEngine();
  const first = XH.PRESETS.find((p) => p.id === XH.FIRST)!;
  const r = XH.reply(first.command, first.extra, F.confidenceThreshold);
  const groups = XH.GROUPS.map(
    ([g, label]) =>
      `<p class="micro rx-g is-${g}" id="xh-g-${g}"><i aria-hidden="true"></i>${label}</p><div class="rx-list" role="group" aria-labelledby="xh-g-${g}">${XH.PRESETS.filter((p) => p.group === g)
        .map((p) => `<button type="button" class="rx-pick" data-preset="${p.id}" aria-pressed="${p.id === XH.FIRST}" disabled><b>${escape(p.label)}</b><small>${escape(p.command)}</small></button>`)
        .join("")}</div>`,
  ).join("");
  return `<div class="rx xh"><div class="rx-picks" data-needs-js>${groups}</div>
<div class="rx-main"><div class="xh-top" data-verdict>${XH.verdict(first.command, r, first.why)}</div><div class="xh-io"><div class="xh-side" data-in data-outcome="${r.outcome}">${XH.stdin(first.command, first.extra)}</div><div class="xh-pipe" aria-hidden="true"><span>rch hook</span></div><div class="xh-side" data-reply>${XH.stdout(first.command, r)}</div></div>${timeLine(XH.timingLine("000", "4,444"))}</div><p class="sr" role="status" data-status></p></div>`;
}

/* ---------- 01 Where each command goes ---------- */
export function sorter(ask: Ask) {
  const stream = ["cargo test --workspace", "git status", "gcc -O2 -c main.c", "bun install", "go test ./...", "cargo fmt", "tsc --noEmit", "bun dev", "make -j32", "cargo add serde"];
  const goes = (cmd: string) => typeof rewrite(cmd, ask(cmd).hook, F.confidenceThreshold) === "string";
  const worker: [string, string[]][] = [
    ["Compile and link", ["cargo build", "rustc main.rs", "gcc -c main.c", "clang++ -c app.cpp", "make -j32", "cmake --build build", "ninja", "meson compile", "go build"]],
    ["Test and bench", ["cargo test", "cargo nextest run", "cargo bench", "go test", "bun test"]],
    ["Check", ["cargo check", "cargo clippy", "cargo doc", "go vet", "tsc --noEmit", "bun typecheck"]],
    ["Nix", ["nix build", "nix flake check"]],
  ];
  const local: [string, string[]][] = [
    ["Local state", ["cargo install", "cargo add", "cargo fmt", "bun install", "go mod tidy"]],
    ["Servers and watchers", ["bun dev", "bun run", "go run", "cargo watch", "bun test --watch"]],
    ["Everything else", ["git", "ls", "npm test", "your editor"]],
  ];
  // Every chip on the worker side really is offloaded, and every command on the local side really isn't.
  const notCommands = new Set(["your editor"]);
  for (const [, cmds] of worker) for (const cmd of cmds) if (!goes(cmd)) throw new Error(`diagrams: "${cmd}" no longer goes to a worker`);
  for (const [, cmds] of local) for (const cmd of cmds) if (!notCommands.has(cmd) && goes(cmd)) throw new Error(`diagrams: "${cmd}" no longer stays local`);
  if (!goes("cargo run")) throw new Error(`diagrams: "cargo run" no longer goes to a worker; rewrite the note about it`);
  const bin = (rows: [string, string[]][]) =>
    rows.map(([h, cmds]) => `<div class="bin-row"><p class="micro">${h}</p><div>${cmds.map((x) => `<code>${escape(x)}</code>`).join("")}</div></div>`).join("");
  return `<div class="sorter">
<div class="stream" role="group" aria-label="Commands agents run"><p class="micro">What agents type</p><div>${stream.map((s) => (goes(s) ? `<code class="to-w">${escape(s)}<span class="sr">: sent to a worker</span></code>` : `<code class="to-l">${escape(s)}<span class="sr">: stays local</span></code>`)).join("")}</div></div>
<div class="hub" aria-hidden="true"><span class="hub-dot">${icon("hook")}</span><span class="hub-label">rch hook</span></div>
<div class="bin bin-w"><header><span class="dot-w"></span><b>Eligible for a worker</b></header>${bin(worker)}</div>
<div class="bin bin-l"><header><span class="dot-l"></span><b>Stays on your machine</b></header>${bin(local)}<p class="bin-note">${copy("`cargo run` goes to the worker: it builds there and runs the program there, output streamed back. Good for tools that print and exit, not for a server you want on localhost.")}</p></div>
</div>`;
}

/* ---------- 03 Instruments: warmth, circuit, queue, disk ---------- */
export function warmthChart() {
  const x0 = 38, x1 = 312, y0 = 16, y1 = 132;
  const X = (h: number) => x0 + (h / 48) * (x1 - x0);
  const Y = (v: number) => y1 - v * (y1 - y0);
  const test = F.weights.testFromBuild * F.weights.testBoost;
  const pts = (f: (h: number) => number) => {
    const p: string[] = [];
    for (let h = 0; h <= 48.001; h += 0.25) p.push(`${X(h).toFixed(1)},${Y(f(h)).toFixed(1)}`);
    return `M${p.join("L")}`;
  };
  const ticks = [0, 6, 12, 24, 36, 48].map((h) => `<line class="grid" x1="${X(h)}" x2="${X(h)}" y1="${y0}" y2="${y1}"/><text class="ax" x="${X(h)}" y="${y1 + 16}" text-anchor="middle">${h}${h === 48 ? " h" : ""}</text>`).join("");
  const yt = [0, 0.2, 0.5, 1].map((v) => `<line class="grid" x1="${x0}" x2="${x1}" y1="${Y(v)}" y2="${Y(v)}"/><text class="ax" x="${x0 - 8}" y="${Y(v) + 3.5}" text-anchor="end">${v}</text>`).join("");
  const marks = [1, 6, 24].map((h) => `<circle class="mk" cx="${X(h)}" cy="${Y(warmth(h))}" r="3.6"/>`).join("");
  return `<svg class="chart" viewBox="0 0 330 156" role="img" aria-label="Cache warmth: 1.0 for the first hour after a worker built the project, falling to 0.5 at six hours and 0.2 at a day, then decaying. A test build counts build-only warmth at ${test.toFixed(1)} times."><g>${yt}${ticks}</g><path class="line2" d="${pts((h) => warmth(h) * test)}"/><path class="line" d="${pts(warmth)}"/>${marks}</svg><ul class="chart-key"><li class="solid">a build, hours since this worker last built the project</li><li class="dashed">a test run on a worker that built but never tested it, ×${test.toFixed(1)}</li></ul>`;
}

export function circuitDiagram() {
  const C = F.circuit;
  const share = C.errorRate === 0.5 ? "half" : `${Math.round(C.errorRate * 100)}%`;
  return `<svg class="chart sm" viewBox="0 0 340 204" role="img" aria-label="Circuit breaker: closed opens after ${C.failures} failed health checks in a row, after ${C.hungCommands} in a row that connect but whose command hangs, or, once there are ${C.minSamples} or more results, when at least ${share} of the last ${C.window} failed; open waits ${C.cooldown} seconds, doubling on each reopen up to ${C.cooldownMax}; half-open admits ${C.probes} probe build at a time; ${C.successes} successes in a row close it, and a real probe failure reopens it; a transient one doesn't.">
<defs><marker id="ah" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 8 4 0 8z" class="ah"/></marker></defs>
<rect class="node ok" x="6" y="22" width="92" height="38" rx="11"/><text class="nt" x="52" y="46" text-anchor="middle">Closed</text>
<rect class="node no" x="242" y="22" width="92" height="38" rx="11"/><text class="nt" x="288" y="46" text-anchor="middle">Open</text>
<rect class="node half" x="124" y="142" width="92" height="38" rx="11"/><text class="nt" x="170" y="166" text-anchor="middle">Half-open</text>
<path class="edge no" d="M98 41 H240" marker-end="url(#ah)"/><text class="el" x="170" y="30" text-anchor="middle">${C.failures} fails in a row</text><text class="el" x="170" y="56" text-anchor="middle">or ${C.hungCommands} hung commands</text><text class="el" x="170" y="68" text-anchor="middle">or ≥ ${share} of last ${C.window}</text>
<path class="edge" d="M300 60 Q300 160 218 161" marker-end="url(#ah)"/><text class="el" x="318" y="116" text-anchor="middle">wait</text><text class="el" x="318" y="128" text-anchor="middle">${C.cooldown}→${C.cooldownMax}s</text>
<path class="edge ok" d="M124 161 Q40 160 40 62" marker-end="url(#ah)"/><text class="el" x="86" y="112" text-anchor="middle">${C.successes} OK</text><text class="el" x="86" y="124" text-anchor="middle">in a row</text>
<path class="edge no" d="M200 142 Q238 110 262 62" marker-end="url(#ah)"/><text class="el" x="214" y="98" text-anchor="end">probe</text><text class="el" x="214" y="110" text-anchor="end">fails</text>
<text class="el dim" x="170" y="196" text-anchor="middle">${C.probes} probe build at a time</text></svg>`;
}

export function queueTimeline() {
  const T = F.queue.timeout;
  const R = F.exits.refused;
  const ticks = [0, 1, 2, 3, 4, 5].map((i) => Math.round((T * i) / 5)).map((t) => `<span style="left:${(t / T) * 100}%">${t}${t === T ? " s" : ""}</span>`).join("");
  return `<div class="queue" role="img" aria-label="A queued build waits up to ${T} seconds. If a slot frees up it runs on the fleet; at ${T} seconds it runs locally, or is refused with exit ${R} in strict mode.">
<div class="q-bar"><span class="q-end"></span></div><div class="q-ticks">${ticks}</div>
<ul class="q-legend"><li class="w"><b>Any second</b><span>a slot frees: the build runs on that worker</span></li><li class="l"><b>${T} s</b><span>it runs here, or Strict refuses with exit ${R}</span></li></ul></div>`;
}

export function diskSlots() {
  const { floorGb, perSlotGb } = F.disk;
  const total = 250, free = 60, configured = 16;
  const usable = Math.min(configured, Math.floor((free - floorGb) / perSlotGb));
  const used = total - free;
  const seg = (cls: string, gb: number, label = "") => `<span class="${cls}" style="flex:${gb}">${label}</span>`;
  return `<div class="disk" role="img" aria-label="A worker with ${free} GiB free of ${total} GiB keeps a ${floorGb} GiB floor and fits ${usable} slots of ${perSlotGb} GiB, so ${usable} of its ${configured} configured slots are usable.">
<div class="d-bar">${seg("used", used, "in use")}${seg("floor", floorGb)}${Array.from({ length: usable }, () => seg("slot", perSlotGb)).join("")}</div>
<p class="d-legend"><span class="floor">${floorGb} GiB floor</span><span class="slot">${perSlotGb} GiB per slot</span></p>
<p class="d-math"><code>min(${configured}, ⌊(${free} − ${floorGb}) ÷ ${perSlotGb}⌋) = ${usable}</code> usable slots</p></div>
${budgetPanel(F.disk)}`;
}

export function instruments() {
  const C = F.circuit;
  const card = (eyebrow: string, title: string, read: [big: string, label: string], body: string, note: string) =>
    `<figure class="inst reveal"><figcaption><div><p class="micro">${eyebrow}</p><h4>${title}</h4></div><p class="inst-read"><b class="num">${read[0]}</b><span>${read[1]}</span></p></figcaption><div class="inst-body">${body}</div><p class="inst-note">${copy(note)}</p></figure>`;
  return `<div class="instruments">
${card("Cache warmth", "Recent builds win ties", [`${warmth(0).toFixed(1)}→${warmth(24).toFixed(1)}`, "first hour to a day"], warmthChart(), "A worker that built this project within the hour has a warm target directory, so cargo reuses what it compiled.")}
${card("Circuit breaker", "Flaky workers sit out", [`${C.failures}`, "failures in a row"], circuitDiagram(), `A worker that keeps failing is skipped, then earns its way back with ${word(C.successes)} ${C.successes === 1 ? "success" : "successes in a row"} while half-open.`)}
${card("Queue", `Wait up to ${duration(F.queue.timeout)}`, [`${F.queue.timeout} s`, "longest wait for a slot"], queueTimeline(), "With every slot taken, a build waits for the fleet instead of landing on your cores.")}
${card("Disk", "Slots shrink as disks fill", [`${F.disk.perSlotGb} GiB`, `per slot, over a ${F.disk.floorGb} GiB floor`], diskSlots(), `Here the worker has 60 GiB free. \`disk_gb_per_slot\` limits usable slots. RCH checks [each build’s growth budget](${blob("docs/runbooks/build-disk-budgets.md")}) separately.`)}
</div>`;
}

/* ---------- 04 Recovery after a dropped connection ---------- */
export function recovery() {
  const steps: [string, string, string][] = [
    ["here", "Lease written", "before any worker is asked"],
    ["here", "Worker picked", "slots reserved"],
    ["link", "Source synced", "rsync, zstd"],
    ["there", "Build running", "output streaming"],
    ["break", "Connection lost", "completion unconfirmed"],
    ["here", "No local rerun", "it may already have run"],
    ["link", "rch jobs recover", "for pending delivery"],
    ["here", "Check the files", "verify the outputs"],
  ];
  // A lane for each place the job lives: your machine, the link, the worker. A lost link breaks in the link's lane.
  const lane: Record<string, number> = { here: 1, link: 2, break: 2, there: 3 };
  const n = steps.length;
  const y = (k: string) => lane[k]! - 1 + 0.32;
  const path = steps.map(([k], i) => `${i ? "L" : "M"}${i + 0.5} ${y(k)}`).join(" ");
  const cut = steps.findIndex(([k]) => k === "break");
  const legs = path.split(" L");
  return `<div class="rec"><div class="rec-lanes" aria-hidden="true"><span>Your machine</span><span>The link</span><span>The worker</span></div>
<div class="rec-grid" style="--n:${n}"><svg class="rec-path" viewBox="0 0 ${n} 3" preserveAspectRatio="none" aria-hidden="true"><path class="before" d="${legs.slice(0, cut + 1).join(" L")}"/><path class="after" d="M${cut + 0.5} ${y("break")} L${legs.slice(cut + 1).join(" L")}"/></svg><ol class="timeline" aria-label="Recovery after a dropped connection">${steps
    .map(([k, h, t], i) => `<li class="${k}" style="--c:${i + 1};--r:${lane[k]}"><span class="t-dot" aria-hidden="true">${k === "break" ? "⚡" : i + 1}</span><b>${h === "rch jobs recover" ? c(h) : escape(h)}</b><small>${escape(t)}</small></li>`)
    .join("")}</ol></div></div>`;
}

/* ---------- 05 The error catalog ---------- */
/** catalog.wasm, run here at build time so the explorer paints `rch error list` and the first code before any script loads. */
let catalogReady = false;
function catalogEngine() {
  if (catalogReady) return;
  initCatalog({ module: readFileSync(F.enginePackages.catalog.wasm) });
  // The page says what every preset is. If RCH stops answering that way, the build stops here.
  const wrong = EC.PRESETS.map((p) => EC.disagrees(p, EC.lookup(p.code))).filter(Boolean);
  if (wrong.length) throw new Error(`diagrams: the catalog figure no longer matches rch error explain (${wrong.join("; ")}); update src/figures/catalog.ts`);
  // The section says every code comes with what to do next.
  const bare = EC.catalog().filter((c) => !c.remediation.length);
  if (bare.length) throw new Error(`diagrams: ${bare.map((c) => c.code).join(", ")} now has no remediation; the catalog section says every code has one`);
  catalogReady = true;
}
/** What the catalog section and the agents chapter quote: how many codes, in how many categories. */
export function catalogCounts() {
  catalogEngine();
  const all = EC.catalog();
  return { codes: all.length, categories: EC.categoryNames().length };
}

/** The catalog explorer: presets, search, every code by category, and the first preset as a card, as text and as JSON. */
export function catalog() {
  catalogEngine();
  const all = EC.catalog();
  const first = EC.lookup(EC.FIRST);
  const docs = Object.fromEntries(DOCS.map((d) => [d.slug, d.title]));
  const groups = EC.GROUPS.map(
    ([g, label]) =>
      `<p class="micro rx-g" id="ec-g-${g}"><i aria-hidden="true"></i>${label}</p><div class="rx-list" role="group" aria-labelledby="ec-g-${g}">${EC.PRESETS.filter((p) => p.group === g)
        .map((p) => `<button type="button" class="rx-pick" data-preset="${p.code}" aria-pressed="${p.code === EC.FIRST}" disabled><b>${escape(p.label)}</b><small>${p.code}</small></button>`)
        .join("")}</div>`,
  ).join("");
  const search = `<div class="ec-find" data-needs-js><label class="ec-search">${icon("search")}<span class="sr">Search the catalog</span><input type="text" inputmode="search" enterkeyhint="search" data-search role="combobox" aria-expanded="false" aria-controls="ec-list" aria-autocomplete="list" aria-describedby="ec-hint" placeholder="Search ${all.length} codes: E104, timeout, rsync…" autocomplete="off" autocapitalize="off" spellcheck="false" disabled></label><div class="ec-list" data-list hidden><ul id="ec-list" role="listbox" aria-label="Matching codes"></ul><p class="ec-more" data-more hidden></p></div><p class="sr" id="ec-hint">Type a code, a name or a word. Up and down arrows move through the matches; Enter shows one.</p></div>`;
  const map = EC.overview(all, EC.FIRST).replaceAll("<button ", "<button disabled ");
  const mode = seg("ec-mode", "Output", [["text", "Text"], ["json", "JSON"]], "text").replaceAll("<button ", "<button disabled ");
  return `<div class="rx ec" data-api="${escape(F.apiVersion)}" data-docs="${escape(JSON.stringify(docs))}"><div class="rx-picks" data-needs-js>${groups}</div>
<div class="rx-main">${search}<div class="ec-overview"><p class="ec-read" data-readout>${EC.readout(all, all.length, "", "")}</p><div class="ec-map" data-map role="group" aria-label="All ${all.length} codes by category. Arrow keys move between codes.">${map}</div>${EC.legend(all)}</div>
<div class="ec-detail"><div class="ec-cardwrap" data-card>${EC.card(first.explanation!, docs)}</div><div class="ec-term"><div class="ec-bar"><span class="micro">Terminal</span><span data-needs-js>${mode}</span></div><div data-term>${EC.terminal(first, "text", F.apiVersion, 0)}</div></div></div>${timeLine(EC.timingLine("000", "2,000"))}</div><p class="sr" role="status" data-status></p></div>`;
}

/* ---------- 06 Three ways in ---------- */
export function lanes() {
  const rows: [who: string, ic: Icon, via: string, what: string, typed: string][] = [
    ["Claude Code", "agent", "PreToolUse hook", "Rewrites each build to `rch exec -- <command>` before the shell runs it.", "cargo test"],
    ["Codex, scripts, Makefiles, CI", "terminal", "cargo shim", "`rch shim install` writes a `cargo` wrapper and prints the `PATH` line that puts it first. Builds and tests then go through `rch exec`.", "cargo build"],
    ["You, by hand", "terminal", "rch exec", "One build, or `--job` for work that isn’t a build: fuzzers, shards, benchmarks.", "rch exec -- make -j32"],
  ];
  return `<div class="ways"><ol class="ways-in">${rows
    .map(
      ([who, ic, via, what, typed]) =>
        `<li><header>${icon(ic)}<b>${escape(who)}</b></header><p class="via"><span>${escape(via)}</span></p><p class="ways-t">${copy(what)}</p><p class="ways-ex"><span aria-hidden="true">$</span><code>${escape(typed)}</code></p></li>`,
    )
    .join("")}</ol><svg class="ways-join" viewBox="0 0 300 40" preserveAspectRatio="none" aria-hidden="true"><path d="M50 0 C50 26 150 14 150 40M150 0V40M250 0 C250 26 150 14 150 40"/></svg>
<p class="ways-sink"><span>${c("rch exec")}</span><span class="arrow" aria-hidden="true">→</span><span>rchd picks a worker</span><span class="arrow" aria-hidden="true">→</span><span>the fleet</span></p></div>`;
}

/* ---------- 06 What an agent can ask ---------- */
export function features() {
  const cards: [string, string, string, string][] = [
    ["One envelope", "Every command speaks JSON", "`--json` wraps results in `api_version`, `success`, `data` and `error`. `--format toon` gives the same data as TOON.", "rch workers list --json"],
    [`${catalogCounts().codes} codes`, "Errors that say what to do", "Every `RCH-E`, `RCH-R` and `RCH-I` code has a category and the steps to take, in text or JSON.", "rch error explain RCH-E104"],
    ["Before it runs", "Ask why, ahead of time", "`rch diagnose` shows the classification, the placement plan and every worker’s reason for taking or declining.", 'rch diagnose "cargo test"'],
    ["Read-only preflight", "Will this offload?", "`rch admit` answers offload, local, queue or defer without syncing or reserving anything.", 'rch admit "cargo build --release"'],
    ["Not just builds", "Fuzzers, shards, benchmarks", "`rch exec --job` runs any workload on the fleet; declared result folders come back whatever the exit code.", "rch exec --job --result-dir crashes -- ./fuzz.sh"],
    ["Verified tools", "Only workers that have it", "`--require-tool clang` admits only workers whose probe for it passed; `--require-toolchain bun@1.3.2` matches the exact version a worker reports.", "rch exec --job --require-tool clang -- ./fuzz.sh"],
  ];
  // A command too long for its card wraps between words, never inside a flag: `--` / `release` would read as `-- release`.
  return `<ul class="bento">${cards
    .map(([eye, h, t, cmd]) => `<li class="reveal"><div class="b-art"><span class="prompt" aria-hidden="true">$</span><code>${escape(cmd).replace(/\S*-\S*/g, (w) => `<span class="nowrap">${w}</span>`)}</code></div><div class="b-copy"><p class="micro">${escape(eye)}</p><h4>${escape(h)}</h4><p>${copy(t)}</p></div></li>`)
    .join("")}</ul>`;
}

/* ---------- 07 The speed gate ---------- */
export function speedGate() {
  const G = F.speedGate;
  const node = (cls: string, q: string, sub: string, yes = "") =>
    `<li class="${cls}"><div class="g-node"><b>${q}</b><span>${sub}</span></div>${yes ? `<p class="g-yes"><span>yes</span>${yes}</p>` : ""}</li>`;
  return `<div class="gate">
<ol class="g-rail" aria-label="The speed gate, in order">
${node("on", "Gate on?", "opt in with <code>local_slots &gt; 0</code>")}
${node("dec", `Local median under ${G.minLocalMs / 1000} s?`, "from this machine’s own timings", "run here")}
${node("dec", `Workers under ${G.speedup}× faster?`, "for this project and command kind", "run here")}
${node("go", "Otherwise", "the build goes to the fleet")}
</ol>
<div class="g-facts"><p><b>Timed on both sides.</b> ${copy(`Each side is timed once per project and command kind, and again after ${G.resampleDays} days.`)}</p><p><b>Bounded at home.</b> ${copy(`At most \`local_slots\` local builds at once, and only with ${G.minFreeMemoryPct}% of memory free.`)}</p><p><b>Made for fast desks.</b> On a dispatcher quicker than its workers, small checks stay where they finish first.</p></div></div>`;
}

/* ---------- 08 rch init ---------- */
export function initTimeline(about: Record<string, string>) {
  return `<ol class="init-line">${F.initSteps
    .map((s, i) => `<li><span class="n">${i + 1}</span><b>${escape(s)}</b><small>${copy(about[s] ?? "")}</small></li>`)
    .join("")}</ol>`;
}

export function needs() {
  const cards: [string, Icon, string[]][] = [
    ["Workers", "fleet", ["Linux, reachable over SSH with a key", "`rsync` and `zstd`", "The toolchains your projects use", "8+ cores and NVMe help; rented servers are fine"]],
    ["Your machine", "terminal", ["macOS or Linux, x86_64 or arm64", "Claude Code; other agents through the cargo shim or `rch exec`", "rsync 3.2+ for full speed: `brew install rsync`", "`rch doctor` says which rsync it found"]],
    ["Your projects", "book", ["Under one root, mirrored at the same path on workers", "`/data/projects` by default", "Or set `[path_topology] canonical_root`", "Builds outside the root run locally"]],
  ];
  return `<div class="needs">${cards
    .map(([h, ic, items]) => `<div class="need reveal"><header>${icon(ic)}<b>${h}</b></header><ul>${items.map((x) => `<li>${icon("check")}<span>${copy(x)}</span></li>`).join("")}</ul></div>`)
    .join("")}</div>`;
}

/* ---------- 08 RABS ---------- */
const thousands = (x: number) => x.toLocaleString("en-US");
/** 0.0001 as 10⁻⁴, for the SPRT parameters, which are exact powers of ten. */
function power(x: number) {
  const e = Math.round(Math.log10(x));
  if (Math.abs(10 ** e - x) > x * 1e-9) return String(x);
  return `10<sup>${e < 0 ? "−" : ""}${Math.abs(e)}</sup>`;
}

/** rabs.wasm, run here at build time so both RABS figures paint with RABS's real answers before any script loads. */
let rabsReady = false;
function rabsEngine() {
  if (rabsReady) return;
  initRabs({ module: readFileSync(F.enginePackages.rabs.wasm) });
  // The page says what every preset does. If RABS stops answering that way, the build stops here.
  const wrong = [...WHY.map((p) => whyDisagrees(p, whyMiss(p))), ...PLAN.map((p) => planDisagrees(p, plan(p)))].filter(Boolean);
  if (wrong.length) throw new Error(`diagrams: the RABS figures no longer match RABS (${wrong.join("; ")}); update src/figures/rabs-sample.ts`);
  rabsReady = true;
}
const pick = (p: WhyPreset | PlanPreset, on: string) =>
  `<button type="button" class="rx-pick" data-preset="${p.id}" aria-pressed="${p.id === on}" disabled><b>${escape(p.label)}</b><small>${escape(p.sub)}</small></button>`;

/** Change one thing: the presets, and the first comparison as RABS computes it. */
export function rabsWhy() {
  rabsEngine();
  const first = WHY.find((p) => p.id === WHY_FIRST)!;
  const group = (id: string, label: string, ps: WhyPreset[]) =>
    `<p class="micro rx-g is-${id}" id="rw-g-${id}"><i aria-hidden="true"></i>${label}</p><div class="rx-list" role="group" aria-labelledby="rw-g-${id}">${ps.map((p) => pick(p, WHY_FIRST)).join("")}</div>`;
  return `<div class="rx rw"><div class="rx-picks" data-needs-js>${group("hit", "Still a hit", WHY.filter((p) => !p.expect.length))}${group("miss", "A miss, and why", WHY.filter((p) => p.expect.length))}</div>
<div class="rx-main"><div class="rw-out" data-out>${renderWhy(first, whyMiss(first))}</div>${timeLine(whyTiming("0.00"))}</div><p class="sr" role="status" data-status></p></div>`;
}

/** Would RABS take this compile: the presets, and the first plan as RABS makes it. */
export function rabsPlan() {
  rabsEngine();
  const first = PLAN.find((p) => p.id === PLAN_FIRST)!;
  return `<div class="rx rq"><div class="rx-picks" data-needs-js><p class="micro rx-g" id="rq-g"><i aria-hidden="true"></i>A rustc call</p><div class="rx-list" role="group" aria-labelledby="rq-g">${PLAN.map((p) => pick(p, PLAN_FIRST)).join("")}</div></div>
<div class="rx-main"><div class="rq-out" data-out>${renderPlan(first, plan(first))}</div></div><p class="sr" role="status" data-status></p></div>`;
}

const RABS_STATES = [
  ["cold", "First time"],
  ["verify", "Verifying"],
  ["hit", "Trusted"],
  ["down", "Daemon down"],
] as [id: string, label: string][];

/** One rustc call through RABS, in each state its key can be in. Scripts switch states; without them all four read in order. */
export function rabsPath() {
  const R = F.rabs;
  const k = R.perAction.comparisons;
  // Each station's line in each state; a state it has no line for leaves it off the path.
  const stations: { id: string; name: string; does: string; line: Record<string, string> }[] = [
    { id: "cargo", name: "Cargo", does: "Plans the build and starts each rustc through `RUSTC_WRAPPER`.", line: { cold: "starts rustc", verify: "starts rustc", hit: "starts rustc", down: "starts rustc" } },
    { id: "wrap", name: "rabs-wrap", does: "Asks the daemon, or steps aside.", line: { cold: "asks", verify: "asks", hit: "waits for the install", down: "runs rustc itself" } },
    { id: "rabsd", name: "rabsd", does: "Builds the action key and looks it up.", line: { cold: "nothing yet", verify: "committed, not trusted", hit: "trusted" } },
    { id: "rustc", name: "rustc", does: "The real compiler.", line: { cold: "compiles", verify: "compiles again", down: "compiles" } },
    { id: "cas", name: "Store", does: "Results kept by content digest.", line: { cold: "stores the outputs", verify: "holds the committed result", hit: "installs the outputs" } },
  ];
  const text: [id: string, h: string, p: string, out: string][] = [
    ["cold", "Nothing under this key yet", "The wrapper asks rabsd, which has no result for the key, so the real rustc runs. Its outputs and messages are digested, stored by content and committed under the key. Nothing is served yet.", "rustc ran · result committed"],
    [
      "verify",
      "Committed, not yet trusted",
      `The next ${word(k)} times the key comes up, rustc still runs as an independent attempt, and the digests of its outputs and messages are compared with the committed result. ${k === 2 ? "Both" : `All ${word(k)}`} must match. One mismatch stops serving for the whole class, every dependency compile, not just this key.`,
      "rustc ran · bytes compared",
    ],
    ["hit", "Trusted: served", `With ${word(k)} independent matches, the call can be served. rustc doesn’t run: the stored outputs are installed where Cargo expects them, and the wrapper replays rustc’s own messages. Each new comparison allows at most ${R.fixedLimit} replays before another is needed.`, "rustc skipped · same files, same messages"],
    ["down", "The daemon isn’t there", "If rabsd doesn’t answer in time, or the wrapper’s breaker is open, the wrapper runs the real rustc in its own place: same exit code, signals and output. Before a hit is accepted, every RABS problem ends this way. After acceptance, an uncertain delivery fails instead of guessing.", "rustc ran · as if RABS weren’t installed"],
  ];
  const ids = RABS_STATES.map(([id]) => id);
  const track = stations
    .map((s) => {
      const off = ids.filter((id) => !(id in s.line));
      const lines = Object.entries(s.line)
        .map(([st, t]) => `<em class="rp-line" data-for="${st}">${escape(t)}</em>`)
        .join("");
      return `<li class="rp-st" data-st="${s.id}"${off.length ? ` data-off="${off.join(" ")}"` : ""}><b>${escape(s.name)}</b><span>${copy(s.does)}</span>${lines}<em class="rp-line rp-skip">${s.id === "rustc" ? "skipped" : "not reached"}</em></li>`;
    })
    .join("");
  const panes = text.map(([id, h, p, out]) => `<div class="rp-state" data-for="${id}"><h3>${h}</h3><p>${copy(p)}</p><p class="rp-out">${out}</p></div>`).join("");
  return `<div class="rp" data-state="cold">${seg("rabs", "What RABS has for this call", RABS_STATES, "cold")}<ol class="rp-track">${track}</ol><div class="rp-states">${panes}</div><p class="sr" aria-live="polite" data-live></p></div>`;
}

/** The rounds one dependency climbs before its first served hit. */
export function rabsRounds() {
  const k = F.rabs.perAction.comparisons;
  const rounds: [h: string, ran: boolean, what: string][] = [
    ["Execute and commit", true, "The result is stored by content and committed under its key."],
    ...Array.from({ length: k }, (_, i): [string, boolean, string] => [`Verify${k > 1 ? ` ${i + 1}` : ""}`, true, "An independent run. Its output digests must match the committed result."]),
    ["Serve", false, "The stored outputs are installed and rustc’s messages replayed."],
  ];
  return `<ol class="rounds" style="--n:${rounds.length}">${rounds
    .map(([h, ran, what], i) => `<li class="${ran ? "ran" : "served"}"><span class="r-n">Round ${i + 1}</span><b>${h}</b><span class="r-c">${icon(ran ? "terminal" : "check")}rustc ${ran ? "runs" : "skipped"}</span><p>${what}</p></li>`)
    .join("")}</ol>`;
}

/** The opt-in class-level floors: how much of the cache is re-verified as clean comparisons accumulate. */
export function rabsFloors() {
  const S = F.rabs.sprt;
  const steps = S.floors.map((floor, i) => ({ floor, cap: S.ceilings[i]!, from: i * S.perStep }));
  const said = steps.map((s) => `${s.from ? `from ${thousands(s.from)} comparisons` : "at first"}, ${s.floor}% of hits verified and ${s.cap ? `up to ${s.cap} replays per comparison` : "no replays"}`).join("; ");
  return `<ol class="floors" role="img" aria-label="With RABS_SPRT_SAMPLING=1: ${said}. Any mismatch stops the class.">${steps
    .map(
      (s, i) =>
        `<li style="--h:${Math.max(s.floor, 4)}%"><span class="fl-at">from ${thousands(s.from)}</span><span class="fl-col"><span class="fl-bar"></span></span><b class="fl-pct">${s.floor}%</b><span class="fl-cap">${s.cap ? `${s.cap} ${s.cap === 1 ? "replay" : "replays"}` : "no replays"}</span></li>`,
    )
    .join("")}</ol><ul class="fl-key"><li><i class="fl-sw"></i>Share of hits run again and compared</li><li><b>n replays</b>allowed per fresh comparison</li></ul>`;
}
export const sprtModel = () => {
  const S = F.rabs.sprt;
  return `a sequential probability ratio test, p<sub>0</sub> = ${power(S.p0)} against p<sub>1</sub> = ${power(S.p1)} with α = β = ${S.alpha === S.beta ? S.alpha : `${S.alpha}, ${S.beta}`},`;
};

/** What goes into an action key, grouped, with the real component names; and what stays out. */
export function rabsKey() {
  rabsEngine();
  const first = WHY.find((p) => p.id === WHY_FIRST)!;
  const key = whyMiss(first).cached.key!;
  const out = plan(PLAN.find((p) => p.id === PLAN_FIRST)!).plan!.placements[0]![1];
  const groups: [h: string, t: string, names: string[]][] = [
    ["The compiler call", "rustc’s arguments with every wrapper decoded, and the outputs they declare", ["normalized_invocation", "output_declarations"]],
    ["What it reads", "every file of the package by content, the paths it probed and didn’t find, and where it runs", ["action_inputs", "negative_dependencies", "virtual_working_directory"]],
    ["Dependency artifacts", "the exact bytes of every crate artifact passed to rustc", ["dependency_inputs"]],
    ["The environment", "variables the compiler reads, and any the package’s source names, by value or by absence", ["environment"]],
    ["Toolchain and target", "the compiler’s identity from rustc -vV, and the platform it builds for", ["toolchain", "output_platform"]],
    ["The rules it ran under", "sandbox, path and execution policies, each a versioned digest", ["sandbox_semantic_policy", "build_path_semantic_policy", "execution_semantics"]],
  ];
  const order = key.components.map((c) => c.name);
  const named = groups.flatMap(([, , n]) => n);
  if (named.length !== order.length || order.some((n) => !named.includes(n))) throw new Error(`diagrams: the action key's components changed (${order.join(", ")}); regroup rabsKey`);
  const outs = [
    "The worker it runs on: kernel, free memory, disk and CPU slots",
    "Who asked: a person, an agent or CI, and at what priority",
    `Where the outputs go: every target directory becomes ${out}`,
    "The rest of your checkout, beyond the package being compiled",
  ];
  return `<div class="kb"><ol class="kb-in">${groups
    .map(
      ([h, t, names]) =>
        `<li><b>${h}</b><span>${t}</span><ul class="kb-c">${names.map((n) => `<li><span class="kb-n">${String(order.indexOf(n) + 1).padStart(2, "0")}</span><code>${n}</code></li>`).join("")}</ul></li>`,
    )
    .join("")}</ol>
<div class="kb-hash"><span class="kb-arrow" aria-hidden="true"></span><div class="kb-box"><b>SHA-256</b><code>${escape(key.action_key.domain)}</code><span>key epoch ${key.key_epoch} · ${word(order.length)} component digests · = the action key</span></div></div>
<div class="kb-out"><p class="micro">Kept out of the key</p><ul>${outs.map((x) => `<li>${icon("cross")}<span>${escape(x)}</span></li>`).join("")}</ul><p class="kb-note">Each is mapped away, left to the scheduler or written in the receipts, never hashed. A busier worker, a different caller or another worktree can’t cause a miss.</p></div></div>`;
}

/** Who may do what. */
export function rabsRoles() {
  const R = F.rabs;
  const roles: [h: string, who: string, ic: Icon, t: string, extra?: string][] = [
    ["Edge", "rabs-wrap and rabsd, beside Cargo", "terminal", "Answers the wrapper within its deadline. Before a hit is accepted, any doubt sends the call to the real rustc."],
    ["Coordinator", "the only committer", "hub", "Runs a key once when several builds ask for it at the same moment, holds the leases, and is the only role that commits a result."],
    [
      "Worker",
      "rabs-wkr",
      "fleet",
      "Compiles in a sandbox and offers a prepared result. Its protocol has no frame that could commit one.",
      `<p class="frames"><span class="micro">Every frame a worker can send</span>${R.workerFrames.map((f) => `<code>${f}</code>`).join("")}</p>`,
    ],
    ["Store", "content-addressed", "cache", "Checks the digest, then writes once. The same digest with different bytes is an incident, never a tie-break."],
  ];
  const machine = (name: string) =>
    name
      .replace(/State$/, "")
      .replace(/([a-z])([A-Z])/g, "$1 $2")
      .toLowerCase();
  return `<div class="roles">${roles.map(([h, who, ic, t, extra]) => `<div class="role reveal${h === "Coordinator" ? " lead" : ""}"><header>${icon(ic)}<div><b>${h}</b><small>${who}</small></div></header><p>${copy(t)}</p>${extra ?? ""}</div>`).join("")}</div>
<p class="machines reveal"><span class="micro">${word(R.machines.length)} state machines, kept apart</span>${R.machines.map((m) => `<code>${machine(m)}</code>`).join("")}</p>`;
}

/** The whole-project qualification through RCH, as the notes record it. */
export function rabsProven() {
  const M = F.rabs.measured;
  const n = (x: number) => thousands(x);
  const tiles: [big: string, label: string, note: string][] = [
    [`${M.depCount}/${M.depCount}`, "registry dependencies served", `from the cache after ${word(F.rabs.perAction.comparisons)} matching runs, metadata byte-identical to stock Cargo’s`],
    [`${M.units}/${M.units}`, "Cargo units run every round", "each round in a fresh target, so no hit could come from Cargo’s own freshness check"],
    [`${M.scenarios}/${M.scenarios}`, "native Linux scenarios", "check with replay and edits, a build whose binary runs, a worker across a coordinator restart, a prewarmed SDK"],
    [`${n(M.tests.rust)} + ${n(M.tests.launcher)}`, "tests, none skipped", `${n(M.tests.rust)} Rust tests and ${n(M.tests.launcher)} launcher and adapter tests qualified the build`],
  ];
  return `<ul class="proven">${tiles.map(([big, label, note]) => `<li class="reveal"><b class="num">${big}</b><strong>${label}</strong><span>${note}</span></li>`).join("")}</ul>`;
}
