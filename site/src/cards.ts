/**
 * Share cards: what each page shows when its link is posted. One frame for all of them (the mark and the page's
 * address along the top, a big headline, a short line of copy) and art drawn for the page's subject from the same
 * facts and engine as the site. Platforms show them about 500 px wide, so the art keeps to a few large shapes.
 *
 * stills.ts photographs them in Chrome at 1200 × 630 (Open Graph) and 1200 × 600 (X).
 */
import { catalogCounts, rabsFloors } from "./diagrams";
import { DOCS, groups } from "./docs";
import * as F from "./facts";
import * as EC from "./figures/catalog";
import { rewrite, type Answer } from "./figures/classifier";
import { fleet, usable } from "./figures/selection";
import { MODEL } from "./figures/storm";
import { escape, install, mark } from "./layout";
import { highlight } from "./parts";

export interface Card {
  id: string;
  /** The small label beside the mark. */
  kicker: string;
  /** The headline; *stars* mark the part drawn in the accent colour. */
  title: string;
  sub: string;
  url: string;
  /** A site colour token for the glow and the headline's emphasis. */
  accent: string;
  /** The art, or a function that draws it for the card's height. */
  art: string | ((h: number) => string);
  /** Art drawn across the whole card, behind the copy, instead of in a panel. */
  bare?: boolean;
  /** Markup under the line of copy. */
  extra?: string;
  /** What the card shows, for og:image:alt. */
  alt: string;
}

export const SIZES = { og: 630, x: 600 } as const;

/** *Stars* mark the emphasis; a newline breaks the line there. */
const em = (s: string) =>
  escape(s)
    .replace(/\*([^*]+)\*/g, "<em>$1</em>")
    .replaceAll("\n", "<br>");
const c = (s: string) => `<code>${escape(s)}</code>`;

/* ---------- Art ---------- */
const term = (label: string, body: string) =>
  `<div class="k-term"><div class="k-bar"><i></i><i></i><i></i><span>${escape(label)}</span></div><div class="k-body">${body}</div></div>`;
const line = (cmd: string, cls = "") => `<p class="k-cmd${cls ? ` ${cls}` : ""}"><span class="k-ps">$</span>${highlight(cmd, "bash")}</p>`;
const out = (s: string, cls = "") => `<p class="k-out${cls ? ` ${cls}` : ""}">${s}</p>`;

function library() {
  const col = (names: (string | undefined)[]) =>
    names
      .map((g) => {
        const docs = DOCS.filter((d) => d.group === g);
        if (!docs.length) throw new Error(`cards: the docs library has no group "${g}"`);
        return `<p class="k-g">${g}<b>${docs.length}</b></p><ol>${docs.map((d) => `<li><span class="n">${String(DOCS.indexOf(d) + 1).padStart(2, "0")}</span><b>${escape(d.title)}</b></li>`).join("")}</ol>`;
      })
      .join("");
  // Two columns of seven: the first group with the third, the second with the fourth.
  const [a, b, cc, d] = groups;
  return `<div class="k-toc"><div>${col([a, cc])}</div><div>${col([b, d])}</div></div>`;
}

function quickstart() {
  // The installer's address is shortened to fit; everything else is the command as the site gives it.
  const short = install.replace(/"https:\/\/raw\.githubusercontent\.com\/[^"]+"/, "…/install.sh");
  const steps = F.initSteps.map((s) => `<li><span class="k-ok">✓</span>${escape(s)}</li>`).join("");
  return term("zsh", line(short, "k-long") + line("rch init", "k-big") + `<ol class="k-steps">${steps}</ol>` + line("rch doctor", "k-big"));
}

function workerKit() {
  const units = [32, 64, 48]
    .map((cores, i) => `<div class="k-unit"><span class="k-led"></span><b>worker ${i + 1}</b><span class="k-vent"></span><small>${cores} cores</small></div>`)
    .join("");
  const needs = ["Linux, over SSH with a key", "rsync and zstd", "Your projects’ toolchains", "8+ cores and NVMe help"];
  return `<div class="k-rack">${units}</div><ul class="k-checks">${needs.map((x) => `<li><span class="k-ok">✓</span>${escape(x)}</li>`).join("")}</ul>`;
}

function ssh() {
  const cfg: [string, string][] = [
    ["Host", "rch-worker-1"],
    ["  HostName", "203.0.113.10"],
    ["  User", "ubuntu"],
    ["  IdentityFile", "~/.ssh/rch_worker"],
  ];
  const text = cfg.map(([k, v]) => `<span class="tk-k">${k}</span> ${escape(v)}`).join("\n");
  return `${term("~/.ssh/config", `<pre class="k-pre">${text}</pre>`)}<div class="k-link"><span class="k-box">your machine</span><span class="k-wire"></span><span class="k-box cool">rch-worker-1</span></div><p class="k-via">ssh · rsync + zstd</p>`;
}

function workersToml() {
  const toml = `[[workers]]\nid = "worker-1"\nhost = "rch-worker-1"\ntotal_slots = 16\ntags = ["ssd", "fast"]`;
  const slots = fleet()
    .slice(0, 3)
    .map((w) => {
      const u = usable(w);
      return `<div class="k-slots"><b>${w.name}</b><span>${Array.from({ length: 12 }, (_, i) => `<i class="${i < Math.round((w.used / u) * 12) ? "on" : ""}"></i>`).join("")}</span><small>${w.used}/${u}</small></div>`;
    })
    .join("");
  return term("~/.config/rch/workers.toml", `<pre class="k-pre">${highlight(toml)}</pre>`) + `<div class="k-slotset">${slots}</div>`;
}

function verify() {
  const checks: [string, string][] = [
    ["The hook is installed", "rch hook status"],
    ["The daemon is up", "rch daemon status"],
    ["Workers are healthy", "rch status --workers"],
    ["Active builds show up", "rch status --jobs"],
  ];
  return `<p class="k-head k-cap">Four checks, two minutes</p><ol class="k-verify">${checks
    .map(([q, cmd]) => `<li><span class="k-tick">✓</span><b>${escape(q)}</b><code><span class="k-ps">$</span>${escape(cmd)}</code></li>`)
    .join("")}</ol>`;
}

/** Three commands and what the real classifier makes of each: the art, and the alt text that says the same. */
function migration(ask: (cmd: string) => Answer) {
  const rows = ["cargo build --release", "cargo test 2>&1 | tail -20", "cargo fmt"].map((cmd) => ({ cmd, to: rewrite(cmd, ask(cmd).hook, F.confidenceThreshold) }));
  const art = `<ol class="k-rw">${rows
    .map(({ cmd, to }) => {
      const shown = to ? escape(to).replace("rch exec -- ", "<mark>rch exec --</mark> ") : escape(cmd);
      return `<li class="${to ? "sent" : "kept"}"><p class="from"><span><span class="k-ps">$</span>${escape(cmd)}</span><i>${to ? "→ a worker" : "stays here"}</i></p><code>${shown}</code></li>`;
    })
    .join("")}</ol>`;
  const list = (xs: string[]) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`);
  const sent = rows.filter((r) => r.to).map((r) => r.cmd);
  const kept = rows.filter((r) => !r.to).map((r) => r.cmd);
  const said = [
    sent.length ? `${list(sent)} ${sent.length === 1 ? "goes" : "go"} to a worker with rch exec -- in front` : "",
    kept.length ? `${list(kept)} ${kept.length === 1 ? "stays" : "stay"} here` : "",
  ].filter(Boolean);
  return { art, alt: `Commands an agent runs and what Claude Code runs instead: ${said.join("; ")}.` };
}

function precedence() {
  const layers: [string, string][] = [
    ["Command-line flags", "--flag"],
    ["Environment", "RCH_*"],
    ["Project", ".rch/config.toml"],
    ["User", "~/.config/rch/config.toml"],
    ["Built-in defaults", ""],
  ];
  return `<div class="k-stack"><span class="k-axis"><b>wins</b><i></i><b>yields</b></span><ol>${layers
    .map(([h, v], i) => `<li style="--i:${i}"><b>${h}</b>${v ? c(v) : ""}</li>`)
    .join("")}</ol></div><p class="k-hint">${c("rch config show --sources")} names each value’s layer</p>`;
}

/** The breaker's three states and what moves a worker between them, from its defaults. */
function circuit() {
  const C = F.circuit;
  const head = (id: string, fill: string) =>
    `<marker id="${id}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0 10 5 0 10z" fill="${fill}"/></marker>`;
  return `<svg class="k-cb" viewBox="0 0 500 330" role="img" aria-label="Closed opens after ${C.failures} failures in a row; open waits ${C.cooldown} seconds, then half-open lets one probe build through; ${C.successes} successes close it, a failed probe reopens it.">
<defs>${head("k-ah", "#c4cbdb")}${head("k-ah-no", "#fb7185")}${head("k-ah-ok", "#4ade80")}</defs>
<path class="e no" d="M172 76H322" marker-end="url(#k-ah-no)"/><text class="el" x="250" y="30">${C.failures} fails in a row</text>
<path class="e" d="M412 108C412 196 398 262 358 276" marker-end="url(#k-ah)"/><text class="el s" x="432" y="190">wait</text><text class="el s" x="432" y="216">${C.cooldown} s</text>
<path class="e ok" d="M146 276C104 264 88 196 88 112" marker-end="url(#k-ah-ok)"/><text class="el n" x="68" y="203">${C.successes} OK</text>
<path class="e no" d="M300 248C318 206 338 160 360 112" marker-end="url(#k-ah-no)"/><text class="el dim" x="234" y="182">probe fails</text>
<rect class="st ok" x="10" y="46" width="160" height="60" rx="16"/><text class="sn" x="90" y="85">Closed</text>
<rect class="st no" x="330" y="46" width="160" height="60" rx="16"/><text class="sn" x="410" y="85">Open</text>
<rect class="st half" x="150" y="252" width="200" height="60" rx="16"/><text class="sn" x="250" y="291">Half-open</text></svg>`;
}

function monitoring() {
  const rows = fleet()
    .map((w) => {
      const u = Math.max(1, usable(w));
      const pct = Math.min(100, (w.used / u) * 100);
      return `<li><span class="k-dot ${w.errorRate > 0.05 ? "warn" : ""}"></span><b>${w.name}</b><span class="k-meter"><i style="width:${pct.toFixed(0)}%"></i></span><small>${w.used}/${u}</small><small>${w.latencyMs} ms</small></li>`;
    })
    .join("");
  // Each is in the code or ships in the repo: the /metrics endpoint, the OTLP exporter, doctor webhooks (Slack,
  // PagerDuty or generic JSON) and docs/observability/grafana-dashboard.json.
  const sinks = ["Prometheus", "OpenTelemetry", "Webhooks", "PagerDuty", "Grafana"];
  return `<div class="k-fleet"><p class="k-head k-cap">Slots, health and latency, per worker</p><ul>${rows}</ul></div><ul class="k-chips">${sinks.map((x) => `<li>${x}</li>`).join("")}</ul>`;
}

/** Every code `rch error explain` knows, counted by namespace from the catalog engine. */
function catalogSplit() {
  const total = catalogCounts().codes;
  const all = EC.catalog();
  const spaces: [ns: EC.Namespace, label: string][] = [
    ["error", "errors"],
    ["reliability", "reliability"],
    ["incident", "incidents"],
  ];
  const counts = spaces.map(([ns, label]) => ({ ns, label, n: all.filter((x) => x.namespace === ns).length }));
  if (counts.reduce((s, x) => s + x.n, 0) !== total) throw new Error("cards: the catalog's namespaces no longer add up to its codes");
  return { total, counts };
}

function errors() {
  const { total, counts } = catalogSplit();
  const max = Math.max(...counts.map((x) => x.n));
  return `<div class="k-errs"><p class="k-total"><b>${total}</b><span>codes, each with what to do next</span></p><ul>${counts
    .map((x) => `<li class="ns-${EC.NS[x.ns].letter.toLowerCase()}"><code>RCH-${EC.NS[x.ns].letter}</code><b>${x.label}</b><span class="k-meter"><i style="width:${((x.n / max) * 100).toFixed(0)}%"></i></span><small>${x.n}</small></li>`)
    .join("")}</ul><p class="k-hint"><span class="k-ps">$</span>${c("rch error explain RCH-E104")}</p></div>`;
}

/** The chapter's proof, then the rounds a dependency climbs before rustc is skipped. */
function rabsCache() {
  const M = F.rabs.measured;
  const k = F.rabs.perAction.comparisons;
  const rounds: [h: string, served: boolean][] = [["Execute", false], ...Array.from({ length: k }, (_, i): [string, boolean] => [`Verify${k > 1 ? ` ${i + 1}` : ""}`, false]), ["Serve", true]];
  return `<p class="k-proof"><b>${M.depCount}/${M.depCount}</b><span>registry dependencies served from the cache, metadata byte-identical to stock Cargo’s</span></p><ol class="k-ladder" style="--n:${rounds.length}">${rounds
    .map(([h, served], i) => `<li class="${served ? "served" : "ran"}"><span class="r-n">${i + 1}</span><b>${h}</b><small>${served ? "rustc skipped" : "rustc runs"}</small></li>`)
    .join("")}</ol>${term("one command", line("RCH_RABS_WORKER_CACHE=1 rch exec -- cargo check", "k-long"))}`;
}

/** Who may do what: workers offer, the coordinator commits, the store writes once. */
function rabsTrust() {
  const roles: [h: string, does: string][] = [
    ["Worker", "offers"],
    ["Coordinator", "commits"],
    ["Store", "writes once"],
  ];
  return `<p class="k-claim"><span class="k-ok">✓</span>One trusted fleet, one administrator</p><ol class="k-chain">${roles
    .map(([h, does], i) => `<li${i === 1 ? ' class="lead"' : ""}><b>${h}</b><span>${does}</span></li>`)
    .join("")}</ol><p class="k-g">Every frame a worker can send</p><ul class="k-frames">${F.rabs.workerFrames.map((f) => `<li>${f}</li>`).join("")}</ul>`;
}

function rabsSampling() {
  return `<div class="k-floors">${rabsFloors()}</div><p class="k-hint">${c("RABS_SPRT_SAMPLING=1")} · ${F.rabs.sprt.perStep.toLocaleString("en-US")} clean comparisons a step</p>`;
}

function reference() {
  const cmds = ["exec", "diagnose", "admit", "doctor", "status", "workers", "jobs", "queue", "config", "error", "shim", "init", "daemon", "fleet", "cache", "hook"];
  return `<ul class="k-cmds">${cmds.map((x) => `<li><span>rch</span> ${x}</li>`).join("")}</ul>`;
}

/* ---------- The home card ---------- */
/** Where the hub and the rack sit on the home card, at either height. The copy keeps to the left of `hub.x - r`. */
function fleetLayout(h: number) {
  const n = MODEL.workers;
  const top = 112;
  const bottom = h - 38;
  const gap = 14;
  const uh = (bottom - top - gap * (n - 1)) / n;
  const rack = { x: 804, w: 360 };
  const hub = { x: 708, y: (top + bottom) / 2, r: 42 };
  return { n, top, uh, gap, rack, hub };
}

/** A point on the cubic from (x0, y0) to (x1, y1) that leaves and arrives level. */
function bend(x0: number, y0: number, x1: number, y1: number, t: number) {
  const dx = (x1 - x0) * 0.55;
  const u = 1 - t;
  const pts = [
    [x0, y0],
    [x0 + dx, y0],
    [x1 - dx, y1],
    [x1, y1],
  ] as const;
  const w = [u * u * u, 3 * u * u * t, 3 * u * t * t, t * t * t];
  return [0, 1].map((k) => pts.reduce((s, p, i) => s + p[k]! * w[i]!, 0)) as [number, number];
}
const curve = (x0: number, y0: number, x1: number, y1: number) => {
  const dx = (x1 - x0) * 0.55;
  return `M${x0} ${y0.toFixed(1)}C${(x0 + dx).toFixed(1)} ${y0.toFixed(1)} ${(x1 - dx).toFixed(1)} ${y1.toFixed(1)} ${x1} ${y1.toFixed(1)}`;
};

/**
 * The home card's picture: the hero scene's right half drawn large. rch's hub, routes fanning out to every worker,
 * and the rack of workers with its build slots, busy ones lit. The route in from the command on the left, which
 * rises into the hub from below, is drawn by `fit()` once the copy has settled.
 */
function fleetArt(h: number) {
  const { n, top, uh, gap, rack, hub } = fleetLayout(h);
  // Builds in flight on each worker: a picture of a busy fleet, not a reading.
  const busy = [3, 2, 3, 1, 3, 2];
  const bays = MODEL.slots;
  const bw = 52;
  const units: string[] = [];
  const routes: string[] = [];
  const dots: string[] = [];
  for (let i = 0; i < n; i++) {
    const y = top + i * (uh + gap);
    const mid = y + uh / 2;
    routes.push(curve(hub.x + hub.r, hub.y, rack.x, mid));
    if (busy[i]! >= 2) {
      const [px, py] = bend(hub.x + hub.r, hub.y, rack.x, mid, i % 2 ? 0.62 : 0.4);
      dots.push(`<circle class="pk" cx="${px.toFixed(1)}" cy="${py.toFixed(1)}" r="5"/>`);
    }
    const cells = Array.from({ length: bays }, (_, j) => {
      const x = rack.x + rack.w - 14 - (bays - j) * bw - (bays - 1 - j) * 8;
      return `<rect class="${j < busy[i]! ? "bay on" : "bay"}" x="${x}" y="${(y + 13).toFixed(1)}" width="${bw}" height="${(uh - 26).toFixed(1)}" rx="6"/>`;
    }).join("");
    units.push(
      `<rect class="unit" x="${rack.x}" y="${y.toFixed(1)}" width="${rack.w}" height="${uh.toFixed(1)}" rx="12"/><circle class="led" cx="${rack.x + 24}" cy="${mid.toFixed(1)}" r="6.5"/><text class="wn" x="${rack.x + 42}" y="${(mid + 8).toFixed(1)}">worker ${i + 1}</text>${cells}`,
    );
  }
  const r = hub.r;
  const glyph = `M${hub.x - 17} ${hub.y - 13}l13 13-13 13M${hub.x + 2} ${hub.y + 15}h17`;
  return `<svg class="c-scene" viewBox="0 0 1200 ${h}" width="1200" height="${h}" aria-hidden="true"><defs>
<linearGradient id="k-route" gradientUnits="userSpaceOnUse" x1="${hub.x}" y1="0" x2="${rack.x}" y2="0"><stop offset="0" stop-color="#ffb547"/><stop offset=".45" stop-color="#ffe2b0"/><stop offset="1" stop-color="#5cc8ff"/></linearGradient>
<linearGradient id="k-bay" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#bdeaff"/><stop offset=".5" stop-color="#5cc8ff"/><stop offset="1" stop-color="#2f8fd6"/></linearGradient>
<linearGradient id="k-unit" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#14203a"/><stop offset="1" stop-color="#0a1120"/></linearGradient>
<filter id="k-glow" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="7"/></filter>
<filter id="k-soft" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="16"/></filter></defs>
<g class="glow" filter="url(#k-glow)">${routes.map((d) => `<path d="${d}"/>`).join("")}<path data-feed="${hub.x},${hub.y + r}" class="feed"/></g>
<g class="routes">${routes.map((d) => `<path d="${d}"/>`).join("")}<path data-feed="${hub.x},${hub.y + r}" class="feed"/></g>
<g class="bays-glow" filter="url(#k-soft)">${units.join("").match(/<rect class="bay on"[^>]*>/g)!.join("")}</g>
<g class="rack">${units.join("")}</g>
<g class="pks">${dots.join("")}<circle class="pk hot" data-feed-dot="0.55" r="5.5"/></g>
<circle class="hub-halo" cx="${hub.x}" cy="${hub.y}" r="${r + 22}" filter="url(#k-soft)"/><circle class="hub" cx="${hub.x}" cy="${hub.y}" r="${r}"/><path class="hub-g" d="${glyph}"/><text class="hub-t" x="${hub.x}" y="${(hub.y - r - 16).toFixed(1)}">rch</text></svg>`;
}

/** The home card: what the hook does to one real command, and where rch sends it. */
function homeCard(ask: (cmd: string) => Answer): Card {
  const cmd = "cargo test";
  const to = rewrite(cmd, ask(cmd).hook, F.confidenceThreshold);
  if (!to) throw new Error(`cards: the classifier no longer sends "${cmd}" to a worker`);
  const extra = `<div class="c-rw"><span class="c-rw-t">Claude Code hook</span><p class="from"><span class="ps">$</span>${escape(cmd)}</p><p class="to"><span class="ar">→</span>${escape(to).replace("rch exec -- ", "<mark>rch exec --</mark> ")}</p></div>`;
  return {
    id: "home",
    kicker: `v${F.latest.version.replace(/^v/, "")}`,
    title: "Move agent\nbuilds *off\nyour machine*.",
    sub: "",
    url: "rch-tool.com",
    accent: "--cool",
    art: fleetArt,
    bare: true,
    extra,
    alt: `Move agent builds off your machine. The Claude Code hook turns ${cmd} into ${to}, and rch fans the builds out over glowing routes to a rack of ${MODEL.workers} Linux workers.`,
  };
}

/* ---------- The cards ---------- */
export function cards(ask: (cmd: string) => Answer): Card[] {
  const C = F.circuit;
  const M = F.rabs.measured;
  const k = F.rabs.perAction.comparisons;
  const codes = catalogSplit();
  const moving = migration(ask);
  // A step's name in mid-sentence: only its first letter drops, so "Install Claude Code hook" keeps its product name.
  const mid = (s: string) => `${s[0]!.toLowerCase()}${s.slice(1)}`;
  const art: Record<string, [accent: string, title: string, art: string, alt: string]> = {
    quickstart: ["--amber", "Quick *start*", quickstart(), `A terminal: the installer, then rch init with its ${F.initSteps.length} steps checked off, from ${mid(F.initSteps[0]!)} to ${mid(F.initSteps.at(-1)!)}, then rch doctor.`],
    "worker-infrastructure": ["--teal", "What a *worker* is", workerKit(), "Three worker machines and what each needs: Linux over SSH with a key, rsync and zstd, your projects’ toolchains; 8+ cores and NVMe help."],
    ssh: ["--cool", "SSH *setup*", ssh(), "An ~/.ssh/config entry for rch-worker-1, and the link to it from your machine: ssh, rsync and zstd."],
    workers: ["--cool", "Set up *workers*", workersToml(), "A workers.toml entry, and the slots in use on three workers."],
    verify: ["--ok", "Verify it *works*", verify(), "Four checks, each with its command: the hook is installed (rch hook status), the daemon is up (rch daemon status), workers are healthy (rch status --workers), active builds show up (rch status --jobs)."],
    migration: ["--amber", "Moving to *RCH*", moving.art, moving.alt],
    config: ["--violet", "*Configuration*", precedence(), "Configuration layers from built-in defaults up to command-line flags; the higher layer wins."],
    "circuit-breaker": ["--no", "Circuit *breaker*", circuit(), `The circuit breaker's three states: closed opens after ${C.failures} failures in a row, open waits ${C.cooldown} seconds, half-open closes after ${C.successes} successes or reopens when its probe fails.`],
    monitoring: ["--teal", "*Monitoring*", monitoring(), `${fleet().length} workers with slots in use, health and latency, and what it works with: Prometheus, OpenTelemetry, webhooks, PagerDuty and Grafana.`],
    troubleshooting: ["--heat", "*Troubleshooting*", errors(), `${codes.total} codes, each with what to do next: ${codes.counts.map((x) => `${x.n} ${x.label}`).join(", ")}; rch error explain looks one up.`],
    reference: ["--violet", "The *reference*", reference(), "Sixteen rch subcommands, from exec, diagnose and admit to cache and hook."],
    rabs: ["--orchid", "RABS through *RCH*", rabsCache(), `${M.depCount} of ${M.depCount} registry dependencies served from the cache, metadata byte-identical to stock Cargo’s. The ${k + 2} rounds to a first hit: execute, verify ${k === 2 ? "twice" : `${k} times`}, then serve with rustc skipped.`],
    "rabs-trust": ["--orchid", "RABS *trust model*", rabsTrust(), `One trusted fleet with one administrator, and who may do what: a worker offers a result, the coordinator commits it, the store writes it once. The ${F.rabs.workerFrames.length} frames a worker can send: ${F.rabs.workerFrames.join(", ")}.`],
    "rabs-sampling": ["--orchid", "Verification *floors*", rabsSampling(), `With RABS_SPRT_SAMPLING=1, the share of deliveries verified drops ${F.rabs.sprt.floors.map((f) => `${f}%`).join(", ")} as clean comparisons accumulate.`],
  };
  const plain = (s: string) => s.replaceAll("*", "");
  const docs = DOCS.map((d): Card => {
    const [accent, title, a, alt] = art[d.slug] ?? (() => {
      throw new Error(`cards: no share card for docs page ${d.slug}`);
    })();
    return { id: `docs-${d.slug}`, kicker: `Docs · ${d.group}`, title, sub: d.blurb, url: `rch-tool.com/docs/${d.slug}`, accent, art: a, alt: `${plain(title)}, from the RCH docs. ${alt}` };
  });
  return [
    homeCard(ask),
    {
      id: "docs",
      kicker: "Docs",
      title: "The RCH *docs*",
      sub: `Setup guides, operations, the full reference and the RABS cache: ${DOCS.length} pages, all searchable.`,
      url: "rch-tool.com/docs",
      accent: "--amber",
      art: library(),
      alt: `The RCH docs: the ${DOCS.length} pages, grouped into ${groups.slice(0, -1).join(", ")} and ${groups.at(-1)}.`,
    },
    ...docs,
  ];
}

/** The card's own markup: the mark and address along the top, the copy on the left, the art on the right. */
export const markup = (k: Card, h: number) =>
  `<div class="sc${k.bare ? " bare" : ""}" style="--acc:var(${k.accent});--h:${h}px" data-h="${h}"><div class="c-top"><div class="c-brand">${mark}<span>RCH</span><span class="c-kick${/^v\d/.test(k.kicker) ? " ver" : ""}">${escape(k.kicker)}</span></div><p class="c-url">${escape(k.url)}</p></div><div class="c-left"><div class="c-main"><h1 class="c-title">${em(k.title)}</h1>${k.sub ? `<p class="c-sub">${escape(k.sub)}</p>` : ""}${k.extra ?? ""}</div></div><div class="c-art">${typeof k.art === "string" ? k.art : k.art(h)}</div></div>`;

export const page = (k: Card, h: number) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/home.css"><link rel="stylesheet" href="/__card.css"></head><body>${markup(k, h)}</body></html>`;

/**
 * Shrinks the headline until the copy fits its column, and says whether it does; then draws the home card's route
 * from the command to the hub, wherever the copy put the command. Runs in the page.
 */
export function fit() {
  const card = document.querySelector<HTMLElement>(".sc")!;
  const top = card.querySelector<HTMLElement>(".c-top")!;
  const left = card.querySelector<HTMLElement>(".c-left")!;
  const main = card.querySelector<HTMLElement>(".c-main")!;
  const h1 = card.querySelector<HTMLElement>(".c-title")!;
  let size = Number.parseFloat(getComputedStyle(h1).fontSize);
  // Too wide if a word runs past the column; too tall if the copy runs out of it.
  const over = () => h1.scrollWidth > h1.clientWidth + 1 || main.getBoundingClientRect().bottom > left.getBoundingClientRect().bottom + 1;
  while (over() && size > 44) h1.style.fontSize = `${(size -= 2)}px`;
  const chip = card.querySelector<HTMLElement>(".c-rw");
  if (chip) {
    const c = chip.getBoundingClientRect();
    const s = card.getBoundingClientRect();
    const x0 = c.right - s.left;
    const y0 = c.top - s.top + c.height / 2;
    // Level out of the command, then a smooth turn up into the hub's underside.
    for (const path of card.querySelectorAll<SVGPathElement>("path[data-feed]")) {
      const [x1, y1] = path.dataset.feed!.split(",").map(Number) as [number, number];
      path.setAttribute("d", `M${x0} ${y0}C${x1 - (x1 - x0) * 0.2} ${y0} ${x1} ${y0 - (y0 - y1) * 0.25} ${x1} ${y1}`);
    }
    // A build on its way along that route.
    const route = card.querySelector<SVGPathElement>(".routes path[data-feed]");
    for (const dot of card.querySelectorAll<SVGCircleElement>("[data-feed-dot]")) {
      if (!route) break;
      const p = route.getPointAtLength(route.getTotalLength() * Number(dot.dataset.feedDot));
      dot.setAttribute("cx", String(p.x));
      dot.setAttribute("cy", String(p.y));
    }
  }
  return { size, fits: !over() && top.scrollWidth <= top.clientWidth + 1 };
}

export const CSS = `
html,body{margin:0;background:#05070d;overflow:hidden}
.sc{position:relative;width:1200px;height:var(--h);box-sizing:border-box;display:grid;grid-template-columns:480px minmax(0,1fr);grid-template-rows:48px minmax(0,1fr);gap:14px 48px;padding:42px 56px 40px 64px;overflow:hidden;isolation:isolate;color:var(--text);
background:radial-gradient(620px 480px at 77% 58%,color-mix(in srgb,var(--acc) 24%,transparent),transparent 72%),radial-gradient(520px 360px at -6% 112%,rgb(255 138 61/.14),transparent 70%),radial-gradient(420px 300px at 16% 36%,color-mix(in srgb,var(--acc) 7%,transparent),transparent 70%),linear-gradient(180deg,#070a13,#05070d 60%)}
.sc[data-h="600"]{padding-block:34px 30px}
.sc::before{content:"";position:absolute;inset:0;z-index:-1;background-image:radial-gradient(rgb(196 212 255/.12) 1px,transparent 1px);background-size:26px 26px;-webkit-mask-image:radial-gradient(70% 90% at 78% 55%,#000,transparent 75%);mask-image:radial-gradient(70% 90% at 78% 55%,#000,transparent 75%)}
.sc::after{content:"";position:absolute;left:0;right:0;top:0;height:4px;background:linear-gradient(90deg,var(--amber),var(--acc) 45%,color-mix(in srgb,var(--acc) 30%,transparent))}
.c-top{grid-column:1/-1;display:flex;align-items:center;gap:16px;min-width:0;position:relative;z-index:1}
.c-brand{display:flex;align-items:center;gap:13px;font:800 32px/1 var(--sans);letter-spacing:-.025em;color:#fff;white-space:nowrap}
.c-brand .mark{width:54px;height:40px;overflow:visible}
.c-kick{margin-left:10px;padding:9px 14px;border:1px solid color-mix(in srgb,var(--acc) 42%,transparent);border-radius:999px;background:color-mix(in srgb,var(--acc) 9%,transparent);font:600 15px/1 var(--mono);letter-spacing:.13em;text-transform:uppercase;color:color-mix(in srgb,var(--acc) 62%,#fff)}
.c-kick.ver{text-transform:none;letter-spacing:.04em;color:var(--amber-2);border-color:rgb(255 181 71/.38);background:rgb(255 181 71/.07)}
.c-url{margin:0 0 0 auto;display:flex;align-items:center;gap:11px;padding:11px 17px;border:1px solid var(--line-2);border-radius:12px;background:rgb(9 13 24/.82);font:600 19px/1 var(--mono);color:var(--soft);white-space:nowrap}
.c-url::before{content:"";width:9px;height:9px;border-radius:50%;background:var(--amber);box-shadow:0 0 12px var(--amber)}
.c-left{grid-row:2;grid-column:1;display:flex;flex-direction:column;min-width:0;min-height:0;position:relative;z-index:1}
.c-main{margin-block:auto;padding-block:6px}
.c-title{margin:0;font:800 88px/.97 var(--sans);letter-spacing:-.05em;color:#fff;text-wrap:balance;overflow-wrap:normal}
.c-title em{font-style:normal;background:linear-gradient(180deg,color-mix(in srgb,var(--acc) 58%,#fff) 8%,var(--acc) 78%);-webkit-background-clip:text;background-clip:text;color:transparent;padding-right:.04em}
.c-sub{margin:24px 0 0;font:450 28px/1.32 var(--sans);color:var(--soft);text-wrap:pretty}
.c-art{grid-row:2;grid-column:2;position:relative;align-self:center;min-width:0;padding:26px 28px;border:1px solid color-mix(in srgb,var(--acc) 22%,var(--line-2));border-radius:22px;background:linear-gradient(180deg,rgb(16 23 42/.94),rgb(8 12 22/.96));box-shadow:0 40px 90px -30px rgb(0 0 0/.85),0 0 80px -30px color-mix(in srgb,var(--acc) 45%,transparent),0 1px 0 rgb(255 255 255/.06) inset}
.c-art::before,.c-art::after{content:"";position:absolute;width:14px;height:14px;border:1.5px solid var(--line-3)}
.c-art::before{left:10px;top:10px;border-right:0;border-bottom:0;border-radius:4px 0 0 0}
.c-art::after{right:10px;bottom:10px;border-left:0;border-top:0;border-radius:0 0 4px 0}
.c-art code,.c-art pre{font-family:var(--mono)}
/* Home: the art fills the card behind the copy */
.bare{grid-template-columns:548px minmax(0,1fr);background:radial-gradient(560px 520px at 83% 54%,rgb(92 200 255/.2),transparent 70%),radial-gradient(260px 260px at 59% 54%,rgb(255 181 71/.13),transparent 70%),radial-gradient(520px 360px at -6% 112%,rgb(255 138 61/.13),transparent 70%),linear-gradient(180deg,#070a13,#05070d 60%)}
.bare::before{-webkit-mask-image:radial-gradient(60% 90% at 82% 55%,#000,transparent 75%);mask-image:radial-gradient(60% 90% at 82% 55%,#000,transparent 75%)}
.bare::after{background:linear-gradient(90deg,#ff8a3d,#ffb547 30%,#ffe2b0 50%,#5cc8ff 75%,rgb(92 200 255/.2))}
.bare .c-art{position:absolute;inset:0;grid-area:auto;place-self:stretch;z-index:0;padding:0;border:0;border-radius:0;background:none;box-shadow:none}
.bare .c-art::before,.bare .c-art::after{content:none}
.bare .c-title{font-size:102px;line-height:.95}
.bare .c-title em{background:linear-gradient(96deg,#ff8a3d 0%,#ffb547 26%,#ffe2b0 50%,#a3e2ff 74%,#5cc8ff 100%);-webkit-background-clip:text;background-clip:text}
.c-rw{position:relative;display:grid;gap:10px;width:fit-content;margin-top:44px;padding:22px 26px 18px 22px;border:1px solid rgb(255 181 71/.42);border-radius:16px;background:rgb(8 11 20/.9);box-shadow:0 0 46px -14px rgb(255 181 71/.55)}
.c-rw-t{position:absolute;left:18px;top:0;transform:translateY(-50%);padding:4px 10px;border:1px solid rgb(255 181 71/.42);border-radius:999px;background:#0b0f1a;font:600 14px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--amber)}
.c-rw p{margin:0;font:500 28px/1.2 var(--mono);white-space:nowrap;color:#fff}
.c-rw .from{color:var(--muted)}
.c-rw .ps,.c-rw .ar{display:inline-block;width:1.25em;color:var(--amber)}
.c-rw mark{background:rgb(255 181 71/.17);color:var(--amber-2);border-radius:6px;padding:0 5px;margin-left:-5px}
.c-scene{position:absolute;inset:0;display:block}
.c-scene .glow path{fill:none;stroke:url(#k-route);stroke-width:12;opacity:.62}
.c-scene .routes path{fill:none;stroke:url(#k-route);stroke-width:3;stroke-linecap:round}
.c-scene path.feed{stroke:#ffb547}
.c-scene .unit{fill:url(#k-unit);stroke:rgb(92 200 255/.5);stroke-width:1.5}
.c-scene .led{fill:#4ade80;filter:drop-shadow(0 0 5px #4ade80)}
.c-scene .wn{font:600 23px var(--mono);fill:#fff}
.c-scene .bay{fill:rgb(196 212 255/.06);stroke:rgb(196 212 255/.16);stroke-width:1}
.c-scene .bay.on{fill:url(#k-bay);stroke:#c8eeff;stroke-width:1}
.c-scene .bays-glow rect{fill:#5cc8ff;stroke:none;opacity:.7}
.c-scene .pk{fill:#fff;filter:drop-shadow(0 0 5px #5cc8ff) drop-shadow(0 0 12px #5cc8ff)}
.c-scene .pk.hot{fill:#fff3dc;filter:drop-shadow(0 0 5px #ffb547) drop-shadow(0 0 12px #ffb547)}
.c-scene .hub-halo{fill:#ffb547;opacity:.4}
.c-scene .hub{fill:#0b101c;stroke:#ffb547;stroke-width:3.5}
.c-scene .hub-g{fill:none;stroke:#ffb547;stroke-width:4.5;stroke-linecap:round;stroke-linejoin:round}
.c-scene .hub-t{font:600 22px var(--mono);fill:var(--amber-2);text-anchor:middle}
.k-ok{color:var(--ok);margin-right:10px}
.k-ps{color:var(--amber);margin-right:12px}
/* Terminal */
.k-term{border:1px solid var(--line-2);border-radius:14px;background:#060912;overflow:hidden}
.k-bar{display:flex;align-items:center;gap:8px;padding:12px 16px;border-bottom:1px solid var(--line);background:rgb(255 255 255/.025)}
.k-bar i{width:12px;height:12px;border-radius:50%;background:#ff5f57}.k-bar i:nth-child(2){background:#febc2e}.k-bar i:nth-child(3){background:#28c840}
.k-bar span{margin-left:10px;font:500 16px/1 var(--mono);color:var(--muted)}
.k-body{padding:16px 20px 18px}
.k-cmd,.k-out{margin:0;font:500 20px/1.55 var(--mono);white-space:pre;overflow:hidden;text-overflow:ellipsis}
.k-cmd{color:var(--text)}.k-cmd.k-long{font-size:14.5px;color:var(--soft)}
.k-cmd.k-big{margin-top:8px;font-size:27px;font-weight:600;color:#fff}
.k-out{color:var(--soft);font-size:18px}
.k-pre{margin:0;padding:18px 22px;font:500 22px/1.55 var(--mono);color:var(--text);white-space:pre}
/* Quick start: rch init's steps */
.k-steps{margin:10px 0 4px 2px;padding:0;list-style:none;display:grid;grid-template-columns:1fr 1fr;gap:8px 14px;font:500 16px/1.2 var(--sans);color:var(--soft)}
.k-steps li{white-space:nowrap}.k-steps .k-ok{margin-right:8px;font-weight:700}
/* Library */
.k-toc{display:grid;grid-template-columns:1fr 1fr;gap:6px 20px}
.k-g{display:flex;align-items:center;gap:10px;margin:0 0 10px;font:600 15px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--acc)}
.k-g b{padding:3px 8px;border-radius:999px;background:color-mix(in srgb,var(--acc) 16%,transparent);font-size:14px;letter-spacing:0}
.k-toc div>.k-g:not(:first-child){margin-top:20px}
.k-toc ol{margin:0;padding:0;list-style:none;display:grid;gap:8px}
.k-toc li{display:flex;align-items:baseline;gap:11px;padding:8px 12px;border:1px solid var(--line);border-radius:10px;background:rgb(255 255 255/.03)}
.k-toc .n{font:600 15px/1 var(--mono);color:var(--faint)}.k-toc b{font:600 20px/1.15 var(--sans);color:#fff;white-space:nowrap}
/* Workers kit */
.k-rack{display:grid;gap:10px;padding:14px;border:1px solid var(--line-2);border-radius:14px;background:#060912}
.k-unit{display:flex;align-items:center;gap:12px;height:56px;padding:0 18px;border:1px solid rgb(45 212 191/.42);border-radius:10px;background:linear-gradient(180deg,rgb(45 212 191/.11),rgb(45 212 191/.03));box-shadow:0 0 26px -8px rgb(45 212 191/.6)}
.k-led{width:11px;height:11px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok)}
.k-unit b{margin-left:4px;font:600 21px/1 var(--mono);color:#fff}
.k-vent{flex:1;height:16px;margin:0 8px;background:repeating-linear-gradient(90deg,rgb(196 212 255/.18) 0 2px,transparent 2px 8px);border-radius:2px}
.k-unit small{font:500 18px/1 var(--mono);color:var(--soft)}
.k-checks{margin:22px 0 0;padding:0;list-style:none;display:grid;gap:12px;font:500 21px/1.25 var(--sans);color:var(--text)}
/* SSH */
.k-link{display:flex;align-items:center;margin-top:30px}
.k-box{padding:14px 18px;border:1px solid rgb(255 181 71/.55);border-radius:11px;background:rgb(255 181 71/.08);font:600 19px/1 var(--mono);color:var(--amber-2);white-space:nowrap}
.k-box.cool{border-color:rgb(92 200 255/.55);background:rgb(92 200 255/.09);color:var(--cool-2);box-shadow:0 0 28px -10px rgb(92 200 255/.7)}
.k-wire{position:relative;flex:1;height:3px;margin:0 12px;background:repeating-linear-gradient(90deg,var(--amber) 0 8px,transparent 8px 14px)}
.k-wire::after{content:"";position:absolute;right:-2px;top:-6px;border:7.5px solid transparent;border-left:11px solid var(--cool);border-right:0}
.k-via{margin:14px 0 0;text-align:center;font:500 17px/1 var(--mono);color:var(--muted)}
/* Slots */
.k-slotset{display:grid;gap:11px;margin-top:20px}
.k-slots{display:grid;grid-template-columns:86px 1fr 64px;align-items:center;gap:14px;font:600 18px/1 var(--mono)}
.k-slots b{color:#fff}.k-slots small{color:var(--muted);text-align:right}
.k-slots span{display:grid;grid-template-columns:repeat(12,1fr);gap:4px}
.k-slots i{height:22px;border-radius:4px;background:rgb(196 212 255/.08)}.k-slots i.on{background:var(--cool);box-shadow:0 0 10px rgb(92 200 255/.55)}
/* Verify */
.k-verify{margin:0;padding:0;list-style:none;display:grid;gap:12px}
.k-verify li{display:grid;grid-template-columns:42px 1fr;column-gap:16px;row-gap:7px;align-items:center;padding:12px 16px;border:1px solid var(--line);border-radius:12px;background:#060912}
.k-tick{grid-row:1/3;display:grid;place-items:center;width:42px;height:42px;border-radius:50%;border:1.5px solid rgb(74 222 128/.6);background:rgb(74 222 128/.14);color:var(--ok);font:800 22px/1 var(--sans);box-shadow:0 0 18px -4px rgb(74 222 128/.5)}
.k-verify b{font:600 21px/1.1 var(--sans);color:#fff}
.k-verify code{font:500 18px/1.1 var(--mono);color:var(--soft)}.k-verify .k-ps{margin-right:10px}
/* Rewrites */
.k-rw{margin:0;padding:0;list-style:none;display:grid;gap:14px}
.k-rw li{min-width:0;overflow:hidden;padding:14px 16px 15px;border:1px solid var(--line);border-radius:12px;background:#060912}
.k-rw li.sent{border-color:rgb(255 181 71/.36)}
.k-rw .from{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin:0;font:500 18px/1.3 var(--mono);color:var(--muted)}
.k-rw .from i{flex:none;font:700 13.5px/1 var(--mono);font-style:normal;letter-spacing:.12em;text-transform:uppercase;color:var(--cool)}
.k-rw .kept .from i{color:var(--muted)}
.k-rw code{display:block;margin-top:8px;font:500 19px/1.3 var(--mono);color:#fff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.k-rw .kept code{color:var(--soft)}
.k-rw mark{background:rgb(255 181 71/.18);color:var(--amber-2);border-radius:5px;padding:0 5px;margin-left:-5px}
/* Precedence */
.k-stack{display:grid;grid-template-columns:48px 1fr;gap:16px}
.k-axis{display:flex;flex-direction:column;align-items:center;gap:8px;font:600 14px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.k-axis b:first-child{color:var(--violet)}
.k-axis i{flex:1;width:3px;border-radius:2px;background:linear-gradient(var(--violet),rgb(171 157 255/.1))}
.k-stack ol{margin:0;padding:0;list-style:none;display:grid;gap:11px}
.k-stack li{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:16px 20px;border:1px solid rgb(171 157 255/calc(.6 - var(--i) * .1));border-radius:12px;background:rgb(171 157 255/calc(.18 - var(--i) * .032));margin-left:calc(var(--i) * 12px)}
.k-stack li b{font:600 22px/1 var(--sans);color:#fff}
.k-stack li code{font:500 17px/1 var(--mono);color:var(--soft)}
.k-hint{margin:20px 0 0;font:400 18px/1.4 var(--sans);color:var(--muted)}
.k-hint code{font-size:17px;color:var(--amber-2)}
/* Circuit */
.k-cb{display:block;width:100%;height:auto;overflow:visible}
.k-cb .st{stroke-width:2.5}
.k-cb .st.ok{fill:rgb(74 222 128/.13);stroke:var(--ok)}
.k-cb .st.no{fill:rgb(251 113 133/.15);stroke:var(--no)}
.k-cb .st.half{fill:rgb(255 181 71/.13);stroke:var(--amber)}
.k-cb .sn{font:700 27px var(--sans);fill:#fff;text-anchor:middle;letter-spacing:-.01em}
.k-cb .e{fill:none;stroke:var(--soft);stroke-width:3;stroke-linecap:round}
.k-cb .e.no{stroke:var(--no)}.k-cb .e.ok{stroke:var(--ok)}
.k-cb .el{font:600 20px var(--mono);fill:var(--text);text-anchor:middle}
.k-cb .el.dim{fill:var(--muted);font-weight:500}.k-cb .el.s{text-anchor:start}.k-cb .el.n{text-anchor:end}
/* Fleet status */
.k-head{margin:0 0 16px;font:500 17px/1 var(--mono);color:var(--amber-2)}
.k-head.k-cap{font:600 15px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--acc)}
.k-fleet ul,.k-errs ul{margin:0;padding:0;list-style:none;display:grid;gap:11px}
.k-fleet li{display:grid;grid-template-columns:13px 84px 1fr 66px 70px;align-items:center;gap:12px;padding:14px 16px;border:1px solid var(--line);border-radius:11px;background:#060912;font:500 18px/1 var(--mono)}
.k-fleet li b{color:#fff;font-size:20px}.k-fleet small{color:var(--muted);text-align:right}
.k-dot{width:12px;height:12px;border-radius:50%;background:var(--ok);box-shadow:0 0 9px var(--ok)}.k-dot.warn{background:var(--amber);box-shadow:0 0 9px var(--amber)}
.k-meter{height:14px;border-radius:7px;background:rgb(196 212 255/.08);overflow:hidden}
.k-meter i{display:block;height:100%;border-radius:7px;background:linear-gradient(90deg,rgb(45 212 191/.6),var(--teal))}
.k-chips{margin:20px 0 0;padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:9px}
.k-chips li{padding:9px 14px;border:1px solid var(--line-2);border-radius:999px;background:rgb(255 255 255/.03);font:500 17px/1 var(--mono);color:var(--soft)}
/* Errors */
.k-total{display:flex;align-items:center;gap:18px;margin:0 0 26px}
.k-total b{font:800 84px/.85 var(--sans);letter-spacing:-.045em;color:#fff}
.k-total span{font:500 22px/1.25 var(--sans);color:var(--soft)}
.k-errs ul{gap:16px}
.k-errs li{display:grid;grid-template-columns:86px 120px 1fr 50px;align-items:center;gap:14px;font:600 19px/1 var(--mono)}
.k-errs li code{color:var(--ns)}.k-errs li b{font:600 21px/1 var(--sans);color:#fff}.k-errs li small{font:700 22px/1 var(--sans);color:#fff;text-align:right}
.k-errs .k-meter{height:26px;border-radius:7px}.k-errs .k-meter i{border-radius:7px;background:linear-gradient(90deg,color-mix(in srgb,var(--ns) 40%,transparent),var(--ns));box-shadow:0 0 18px -4px var(--ns)}
.k-errs .k-hint{margin-top:26px}
/* Reference */
.k-cmds{margin:0;padding:0;list-style:none;display:grid;grid-template-columns:repeat(2,1fr);gap:10px 12px}
.k-cmds li{padding:10px 16px;border:1px solid var(--line);border-radius:10px;background:#060912;font:600 21px/1 var(--mono);color:#fff}
.k-cmds li span{color:var(--violet);font-weight:500}
/* RABS */
.k-proof{display:flex;align-items:center;gap:20px;margin:0 0 22px}
.k-proof b{flex:none;font:800 78px/.85 var(--sans);letter-spacing:-.045em;background:linear-gradient(180deg,#fff 20%,var(--orchid));-webkit-background-clip:text;background-clip:text;color:transparent}
.k-proof span{font:500 19px/1.3 var(--sans);color:var(--soft)}
.k-ladder{margin:0 0 20px;padding:0;list-style:none;display:grid;grid-template-columns:repeat(var(--n),1fr);gap:10px}
.k-ladder li{display:grid;align-content:start;gap:7px;padding:13px 13px 14px;border:1px solid var(--line-2);border-radius:12px;background:#060912}
.k-ladder .r-n{font:700 15px/1 var(--mono);color:var(--muted)}
.k-ladder b{font:700 21px/1.05 var(--sans);color:#fff}
.k-ladder small{font:500 15px/1.2 var(--mono);color:var(--muted)}
.k-ladder .served{border-color:rgb(229 140 255/.65);background:rgb(229 140 255/.13);box-shadow:0 0 30px -8px rgb(229 140 255/.65)}
.k-ladder .served .r-n{color:var(--orchid)}.k-ladder .served small{color:var(--ok)}
.k-claim{margin:0 0 24px;padding:15px 18px;border:1px solid rgb(74 222 128/.4);border-radius:12px;background:rgb(74 222 128/.07);font:600 22px/1.25 var(--sans);color:#fff}
.k-chain{margin:0 0 26px;padding:0;list-style:none;display:grid;grid-template-columns:repeat(3,1fr);gap:26px}
.k-chain li{position:relative;display:grid;gap:8px;padding:16px 12px;border:1px solid var(--line-2);border-radius:12px;background:#060912;text-align:center}
.k-chain li+li::before{content:"";position:absolute;left:-22px;top:50%;width:17px;border-top:2.5px solid var(--orchid)}
.k-chain li+li::after{content:"";position:absolute;left:-8px;top:calc(50% - 6px);border:6.5px solid transparent;border-left:9px solid var(--orchid);border-right:0}
.k-chain li.lead{border-color:rgb(229 140 255/.65);background:rgb(229 140 255/.12);box-shadow:0 0 34px -8px rgb(229 140 255/.65)}
.k-chain b{font:700 20px/1.1 var(--sans);color:#fff}
.k-chain span{font:600 18px/1.2 var(--mono);color:var(--acc)}
.k-frames{margin:0;padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:9px}
.k-frames li{padding:9px 13px;border:1px solid var(--line-2);border-radius:9px;background:#060912;font:500 17px/1 var(--mono);color:var(--soft)}
.k-floors .floors{gap:16px}
.k-floors .fl-at,.k-floors .fl-cap{font-size:15px;white-space:nowrap}.k-floors .fl-pct{font-size:34px}
.k-floors+.k-hint{font-size:16px;white-space:nowrap}.k-floors+.k-hint code{font-size:16px}
.k-floors .fl-col{height:200px}
.k-floors .fl-key{display:none}
`;
