/**
 * Share cards: what each page shows when its link is posted. One frame for all of them (the mark, a headline, a line
 * of copy, the address) and art drawn for the page's subject from the same facts and engine as the site.
 *
 * stills.ts photographs them in Chrome at 1200 × 630 (Open Graph) and 1200 × 600 (X).
 */
import { DOCS, groups } from "./docs";
import * as F from "./facts";
import { rewrite, type Answer } from "./figures/classifier";
import { fleet, usable } from "./figures/selection";
import { circuitDiagram, rabsFloors, rabsRounds } from "./diagrams";
import { escape, install, mark } from "./layout";
import { highlight } from "./parts";

export interface Card {
  id: string;
  /** The small label beside the mark. */
  kicker: string;
  /** The headline; *stars* mark the part drawn in the accent gradient. */
  title: string;
  sub: string;
  url: string;
  /** A site colour token for the glow and the headline gradient. */
  accent: string;
  art: string;
  /** Art without the glass panel around it. */
  bare?: boolean;
  /** Markup under the line of copy. */
  extra?: string;
  /** What the card shows, for og:image:alt. */
  alt: string;
}

export const SIZES = { og: 630, x: 600 } as const;

const em = (s: string) => escape(s).replace(/\*(.+?)\*/g, "<em>$1</em>");
const c = (s: string) => `<code>${escape(s)}</code>`;

/* ---------- Art ---------- */
const term = (label: string, body: string) =>
  `<div class="k-term"><div class="k-bar"><i></i><i></i><i></i><span>${escape(label)}</span></div><div class="k-body">${body}</div></div>`;
const line = (cmd: string, cls = "") => `<p class="k-cmd${cls ? ` ${cls}` : ""}"><span class="k-ps">$</span>${highlight(cmd, "bash")}</p>`;
const out = (s: string, cls = "") => `<p class="k-out${cls ? ` ${cls}` : ""}">${s}</p>`;

function library() {
  let n = 0;
  const col = (names: readonly string[]) =>
    names
      .map((g) => {
        const docs = DOCS.filter((d) => d.group === g);
        return `<p class="k-g">${g}</p><ol>${docs.map((d) => `<li><span class="n">${String(++n).padStart(2, "0")}</span><b>${escape(d.title)}</b></li>`).join("")}</ol>`;
      })
      .join("");
  return `<div class="k-toc"><div>${col(groups.slice(0, 1))}</div><div>${col(groups.slice(1))}</div></div>`;
}

function quickstart() {
  // The installer's address is shortened to fit; everything else is the command as the site gives it.
  const short = install.replace(/"https:\/\/raw\.githubusercontent\.com\/[^"]+"/, "…/install.sh");
  return term(
    "zsh",
    line(short, "k-long") +
      line("rch init") +
      F.initSteps.map((s, i) => out(`<span class="k-ok">✓</span> Step ${i + 1}/${F.initSteps.length}: ${escape(s)}`)).join("") +
      line("rch doctor"),
  );
}

function workerKit() {
  const units = [32, 64, 48]
    .map((cores, i) => `<div class="k-unit"><span class="k-led"></span><span class="k-led dim"></span><b>worker ${i + 1}</b><span class="k-vent"></span><small>${cores} cores</small></div>`)
    .join("");
  const needs = ["Linux, reachable over SSH with a key", "rsync and zstd", "The toolchains your projects use", "8+ cores and NVMe help"];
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
  return `${term("~/.ssh/config", `<pre class="k-pre">${text}</pre>`)}<div class="k-link"><span class="k-box">your machine</span><span class="k-wire"><small>ssh · rsync + zstd</small></span><span class="k-box cool">rch-worker-1</span></div>`;
}

function workersToml() {
  const toml = `[[workers]]\nid = "worker-1"\nhost = "rch-worker-1"\nuser = "ubuntu"\ntotal_slots = 16\npriority = 100\ntags = ["ssd", "fast"]`;
  const slots = fleet()
    .slice(0, 3)
    .map((w) => {
      const u = usable(w);
      return `<div class="k-slots"><b>${w.name}</b><span>${Array.from({ length: 16 }, (_, i) => `<i class="${i < Math.round((w.used / u) * 16) ? "on" : ""}"></i>`).join("")}</span><small>${w.used}/${u}</small></div>`;
    })
    .join("");
  return term("~/.config/rch/workers.toml", `<pre class="k-pre">${highlight(toml)}</pre>`) + `<div class="k-slotset">${slots}</div>`;
}

function verify() {
  const checks: [string, string][] = [
    ["Is the hook installed?", "rch hook status"],
    ["Is the daemon up and reachable?", "rch daemon status"],
    ["Do you have healthy workers?", "rch status --workers"],
    ["Do you see active/recent builds?", "rch status --jobs"],
  ];
  return term("Quick checks · 2 minutes", checks.map(([q, cmd]) => out(`# ${escape(q)}`, "k-c") + line(cmd)).join(""));
}

function migration(ask: (cmd: string) => Answer) {
  const cmds = ["cargo build --release", "cd crates/api && cargo clippy", "cargo test 2>&1 | tail -20", "cargo fmt"];
  return `<ol class="k-rw">${cmds
    .map((cmd) => {
      const to = rewrite(cmd, ask(cmd).hook, F.confidenceThreshold);
      const shown = to ? escape(to).replace("rch exec -- ", '<mark>rch exec -- </mark>') : escape(cmd);
      return `<li class="${to ? "sent" : "kept"}"><span class="from">${escape(cmd)}</span><span class="to"><i>${to ? "→ worker" : "stays here"}</i><code>${shown}</code></span></li>`;
    })
    .join("")}</ol>`;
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
    .join("")}</ol></div><p class="k-hint">${c("rch config show --sources")} shows where each value came from</p>`;
}

function circuit() {
  return `<div class="k-circuit">${circuitDiagram()}</div>`;
}

function monitoring() {
  const rows = fleet()
    .map((w) => {
      const u = Math.max(1, usable(w));
      const pct = Math.min(100, (w.used / u) * 100);
      return `<li><span class="k-dot ${w.errorRate > 0.05 ? "warn" : ""}"></span><b>${w.name}</b><span class="k-meter"><i style="width:${pct.toFixed(0)}%"></i></span><small>${w.used}/${u} slots</small><small>${w.latencyMs} ms</small></li>`;
    })
    .join("");
  // Each is in the code or ships in the repo: the /metrics endpoint, the OTLP exporter, doctor webhooks (Slack,
  // PagerDuty or generic JSON) and docs/observability/grafana-dashboard.json.
  const sinks = ["Prometheus", "OpenTelemetry", "Webhooks", "PagerDuty", "Grafana"];
  return `<div class="k-fleet"><p class="k-head k-cap">Slots, health and latency, per worker</p><ul>${rows}</ul></div><ul class="k-chips"><li class="lab">Works with</li>${sinks.map((x) => `<li>${x}</li>`).join("")}</ul>`;
}

function errors() {
  const max = Math.max(...F.errorRanges.map((r) => r.codes));
  return `<div class="k-errs"><p class="k-head"><b>${F.errorCodes}</b> error codes, each with steps to fix it</p><ul>${F.errorRanges
    .map((r) => `<li><code>${r.range}</code><b>${r.name}</b><span class="k-meter"><i style="width:${((r.codes / max) * 100).toFixed(0)}%"></i></span><small>${r.codes}</small></li>`)
    .join("")}</ul><p class="k-hint">${c("rch error explain RCH-E100")}</p></div>`;
}

function rabsCache() {
  return term("worker cache", line("RCH_RABS_WORKER_CACHE=1 rch exec -- cargo check", "k-long")) +`<div class="k-rounds">${rabsRounds()}</div>`;
}

/** The one claim, and who may do what: workers offer, the coordinator commits, the store writes once. */
function rabsTrust() {
  const roles: [h: string, does: string, how: string][] = [
    ["Worker", "offers", "a prepared result"],
    ["Coordinator", "commits", "the only role that can"],
    ["Store", "writes once", "by content digest"],
  ];
  return `<p class="k-claim"><span class="k-ok">✓</span>One trusted fleet, run by one administrator</p><ol class="k-chain">${roles
    .map(([h, does, how], i) => `<li${i === 1 ? ' class="lead"' : ""}><b>${h}</b><span>${does}</span><small>${how}</small></li>`)
    .join("")}</ol><p class="k-g">Every frame a worker can send</p><ul class="k-frames">${F.rabs.workerFrames.map((f) => `<li>${f}</li>`).join("")}</ul><p class="k-hint">None of them commits a result.</p>`;
}

function rabsSampling() {
  return `<div class="k-floors">${rabsFloors()}</div><p class="k-hint">${c("RABS_SPRT_SAMPLING=1")} · ${F.rabs.sprt.perStep.toLocaleString("en-US")} clean comparisons per step</p>`;
}

function reference() {
  const cmds =["exec", "diagnose", "admit", "doctor", "status", "workers", "jobs", "queue", "config", "error", "shim", "init", "daemon", "fleet", "cache", "hook"];
  return `<ul class="k-cmds">${cmds.map((x) => `<li><span>rch</span> ${x}</li>`).join("")}</ul>`;
}

/* ---------- The cards ---------- */
export const homeCard: Card = {
  id: "home",
  kicker: `v${F.latest.version.replace(/^v/, "")}`,
  title: "Move agent builds *off your machine*.",
  sub: "A Claude Code hook that runs cargo, gcc, make and go builds on your own Linux servers.",
  url: "rch-tool.com",
  accent: "--cool",
  art: "",
  bare: true,
  alt: "Move agent builds off your machine. Agents on one machine send their builds through rch to a rack of six workers while the machine's CPU stays nearly idle, and cargo test --workspace becomes rch exec -- cargo test --workspace.",
};

/** The home card's proof: what the hook does to one real command. */
export function homeExtra(ask: (cmd: string) => Answer) {
  const cmd = "cargo test --workspace";
  const to = rewrite(cmd, ask(cmd).hook, F.confidenceThreshold);
  if (!to) throw new Error(`cards: the classifier no longer sends "${cmd}" to a worker`);
  return `<div class="c-rw"><code class="from">${escape(cmd)}</code><code class="to">${escape(to).replace("rch exec -- ", "<mark>rch exec -- </mark>")}</code></div>`;
}

export function cards(ask: (cmd: string) => Answer): Card[] {
  const art: Record<string, [accent: string, title: string, art: string, alt: string]> = {
    quickstart: ["--amber", "Quick *start*", quickstart(), `A terminal: the installer, then rch init through its ${F.initSteps.length} steps, then rch doctor.`],
    "worker-infrastructure": ["--teal", "What a *worker* is", workerKit(), "Three worker machines and what each needs: Linux over SSH with a key, rsync and zstd, your toolchains, 8+ cores."],
    ssh: ["--cool", "SSH *setup*", ssh(), "An ~/.ssh/config entry for rch-worker-1, and the link to it from your machine: ssh, rsync and zstd."],
    workers: ["--cool", "Set up *workers*", workersToml(), "A workers.toml entry, and the slots in use on three workers."],
    verify: ["--ok", "Verify it *works*", verify(), "Four quick checks: rch hook status, rch daemon status, rch status --workers and rch status --jobs."],
    migration: ["--amber", "Moving to *RCH*", migration(ask), "Commands an agent runs and what Claude Code runs instead: builds gain rch exec --, cargo fmt stays local."],
    config: ["--violet", "*Configuration*", precedence(), "Configuration layers from built-in defaults up to command-line flags; the higher layer wins."],
    "circuit-breaker": ["--no", "Circuit *breaker*", circuit(), "The circuit breaker's three states, closed, open and half-open, and what moves a worker between them."],
    monitoring: ["--teal", "*Monitoring*", monitoring(), `${fleet().length} workers with slots in use, health and latency, and what it works with: Prometheus, OpenTelemetry, webhooks, PagerDuty and Grafana.`],
    troubleshooting: ["--heat", "*Troubleshooting*", errors(), `The ${F.errorCodes} RCH error codes by category: ${F.errorRanges.map((r) => `${r.name.toLowerCase()} ${r.codes}`).join(", ")}.`],
    reference: ["--violet", "The *reference*", reference(), "Sixteen rch subcommands, from exec, diagnose and admit to cache and hook."],
    rabs: ["--orchid", "RABS through *RCH*", rabsCache(), `RCH_RABS_WORKER_CACHE=1 rch exec -- cargo check, and the ${F.rabs.perAction.comparisons + 2} rounds before a first hit: execute and commit, verify ${F.rabs.perAction.comparisons === 2 ? "twice" : `${F.rabs.perAction.comparisons} times`}, then serve with rustc skipped.`],
    "rabs-trust": ["--orchid", "RABS *trust model*", rabsTrust(), `The one claim, a single trusted fleet run by one administrator, and who may do what: a worker offers a result, only the coordinator commits it, and the store writes it once by digest. The ${F.rabs.workerFrames.length} frames a worker can send: ${F.rabs.workerFrames.join(", ")}; none of them commits.`],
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

/** The card's own markup. The home card's art slot is filled with the live hero figure. */
export const markup = (k: Card, h: number) =>
  `<div class="sc${k.bare ? " bare" : ""}" style="--acc:var(${k.accent});--h:${h}px" data-h="${h}"><div class="c-left"><div class="c-brand">${mark}<span>RCH</span><span class="c-kick${/^v\d/.test(k.kicker) ? " ver" : ""}">${escape(k.kicker)}</span></div><div class="c-main"><h1 class="c-title">${em(k.title)}</h1><p class="c-sub">${escape(k.sub)}</p>${k.extra ?? ""}</div><p class="c-foot"><span class="c-url">${escape(k.url)}</span></p></div><div class="c-art">${k.art}</div></div>`;

export const page = (k: Card, h: number) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/home.css"><link rel="stylesheet" href="/__card.css"></head><body>${markup(k, h)}</body></html>`;

/** Shrinks the headline until the left column fits, and says whether it does. Runs in the page. */
export function fit() {
  const card = document.querySelector<HTMLElement>(".sc")!;
  const left = card.querySelector<HTMLElement>(".c-left")!;
  const h1 = card.querySelector<HTMLElement>(".c-title")!;
  const foot = card.querySelector<HTMLElement>(".c-foot")!;
  let size = 84;
  // Too wide if a word runs past the column; too tall if the address is pushed out of it.
  const over = () => h1.scrollWidth > h1.clientWidth + 1 || foot.getBoundingClientRect().bottom > left.getBoundingClientRect().bottom + 1;
  h1.style.fontSize = `${size}px`;
  while (over() && size > 44) h1.style.fontSize = `${(size -= 2)}px`;
  return { size, fits: !over() };
}

export const CSS = `
html,body{margin:0;background:#05070d;overflow:hidden}
.sc{position:relative;width:1200px;height:var(--h);box-sizing:border-box;display:grid;grid-template-columns:500px minmax(0,1fr);gap:40px;padding:50px 56px 46px 64px;overflow:hidden;isolation:isolate;color:var(--text);
background:radial-gradient(560px 440px at 80% 50%,color-mix(in srgb,var(--acc) 22%,transparent),transparent 72%),radial-gradient(520px 360px at -6% 112%,rgb(255 138 61/.15),transparent 70%),radial-gradient(420px 300px at 18% 30%,color-mix(in srgb,var(--acc) 6%,transparent),transparent 70%),linear-gradient(180deg,#070a13,#05070d 60%)}
.sc[data-h="600"]{padding-block:42px 38px}
.sc::before{content:"";position:absolute;inset:0;z-index:-1;background-image:radial-gradient(rgb(196 212 255/.11) 1px,transparent 1px);background-size:26px 26px;-webkit-mask-image:radial-gradient(70% 90% at 78% 50%,#000,transparent 75%);mask-image:radial-gradient(70% 90% at 78% 50%,#000,transparent 75%)}
.sc::after{content:"";position:absolute;left:0;right:0;top:0;height:3px;background:linear-gradient(90deg,var(--amber),var(--acc) 55%,transparent)}
.c-left{display:flex;flex-direction:column;min-width:0;min-height:0}
.c-brand{display:flex;align-items:center;gap:13px;font:800 31px/1 var(--sans);letter-spacing:-.025em;color:#fff}
.c-brand .mark{width:52px;height:39px;overflow:visible}
.c-kick{margin-left:10px;padding:8px 13px;border:1px solid var(--line-2);border-radius:999px;background:rgb(255 255 255/.03);font:600 15px/1 var(--mono);letter-spacing:.13em;text-transform:uppercase;color:var(--soft)}
.c-kick.ver{text-transform:none;letter-spacing:.04em;color:var(--amber-2);border-color:rgb(255 181 71/.35)}
.c-main{margin-block:auto;padding-block:18px}
.c-title{margin:0;font:800 84px/.98 var(--sans);letter-spacing:-.05em;color:#fff;text-wrap:balance;overflow-wrap:normal}
.c-title em{font-style:normal;background:linear-gradient(95deg,var(--amber) 0%,var(--acc) 85%);-webkit-background-clip:text;background-clip:text;color:transparent;padding-right:.04em}
.c-sub{margin:22px 0 0;font:400 26px/1.36 var(--sans);color:var(--soft);text-wrap:pretty}
.c-foot{display:flex;align-items:center;gap:12px;margin:0;font:600 20px/1 var(--mono);color:var(--amber-2)}
.c-foot::before{content:"";width:9px;height:9px;border-radius:50%;background:var(--amber);box-shadow:0 0 12px var(--amber)}
.c-art{position:relative;align-self:center;min-width:0;padding:26px 28px;border:1px solid var(--line-2);border-radius:22px;background:linear-gradient(180deg,rgb(16 23 42/.92),rgb(8 12 22/.94));box-shadow:0 40px 90px -30px rgb(0 0 0/.85),0 0 0 1px rgb(255 255 255/.02) inset,0 1px 0 rgb(255 255 255/.06) inset}
.c-art::before,.c-art::after{content:"";position:absolute;width:14px;height:14px;border:1.5px solid var(--line-3)}
.c-art::before{left:10px;top:10px;border-right:0;border-bottom:0;border-radius:4px 0 0 0}
.c-art::after{right:10px;bottom:10px;border-left:0;border-top:0;border-radius:0 0 4px 0}
.bare .c-art{align-self:stretch;margin:-50px -56px -46px -40px;padding:0;border:0;border-radius:0;background:none;box-shadow:none}
.bare[data-h="600"] .c-art{margin-block:-42px -38px}
.bare .c-art::before,.bare .c-art::after{content:none}
.bare .c-art .hero-scene{position:absolute;inset:0 0 0 30px;margin:0;aspect-ratio:auto}
.bare .c-art .hero-scene canvas,.bare .c-art .pins{opacity:1;transition:none}
.bare .c-art .hero-scene::after{background:linear-gradient(90deg,#05070d,rgb(5 7 13/0) 4%),linear-gradient(to bottom,rgb(5 7 13/.7),rgb(5 7 13/0) 8%),linear-gradient(to top,rgb(5 7 13/.7),rgb(5 7 13/0) 8%)}
.bare .c-art .pin.hook{display:none}
.c-rw{display:flex;flex-direction:column;gap:8px;margin-top:24px;padding:14px 18px;border:1px solid rgb(92 200 255/.28);border-radius:14px;background:rgb(6 9 18/.8)}
.c-rw code{font:500 18px/1.2 var(--mono);white-space:nowrap}
.c-rw .from{color:var(--muted)}
.c-rw .to{color:var(--text)}.c-rw mark{background:rgb(92 200 255/.16);color:var(--cool-2);border-radius:4px;padding:1px 4px}
.c-art code,.c-art pre{font-family:var(--mono)}
.k-ok{color:var(--ok);margin-right:10px}
/* Terminal */
.k-term{border:1px solid var(--line-2);border-radius:14px;background:#060912;overflow:hidden}
.k-bar{display:flex;align-items:center;gap:7px;padding:11px 14px;border-bottom:1px solid var(--line);background:rgb(255 255 255/.025)}
.k-bar i{width:11px;height:11px;border-radius:50%;background:#ff5f57}.k-bar i:nth-child(2){background:#febc2e}.k-bar i:nth-child(3){background:#28c840}
.k-bar span{margin-left:10px;font:500 14px/1 var(--mono);color:var(--muted)}
.k-body{padding:14px 18px 16px}
.k-cmd,.k-out{margin:0;font:500 16.5px/1.62 var(--mono);white-space:pre;overflow:hidden;text-overflow:ellipsis}
.k-cmd{color:var(--text)}.k-ps{color:var(--amber);margin-right:10px}.k-cmd.k-long{font-size:14px}
.k-out{color:var(--soft);font-size:15.5px}.k-out.k-c{color:var(--faint);margin-top:6px}.k-out.k-c:first-child{margin-top:0}
.k-pre{margin:0;padding:16px 20px;font:500 18px/1.6 var(--mono);color:var(--text);white-space:pre}
/* Library */
.k-toc{display:grid;grid-template-columns:1fr 1fr;gap:6px 28px}
.k-g{margin:0 0 8px;font:600 13.5px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--acc)}
.k-toc div>.k-g:not(:first-child){margin-top:20px}
.k-toc ol{margin:0;padding:0;list-style:none;display:grid;gap:7px}
.k-toc li{display:flex;align-items:baseline;gap:12px;padding:9px 12px;border:1px solid var(--line);border-radius:10px;background:rgb(255 255 255/.025)}
.k-toc .n{font:600 14px/1 var(--mono);color:var(--faint)}.k-toc b{font:600 19px/1.2 var(--sans);color:#fff}
/* Workers kit */
.k-rack{display:grid;gap:10px;padding:14px;border:1px solid var(--line-2);border-radius:14px;background:#060912}
.k-unit{display:flex;align-items:center;gap:10px;height:46px;padding:0 16px;border:1px solid rgb(45 212 191/.35);border-radius:9px;background:linear-gradient(180deg,rgb(45 212 191/.08),rgb(45 212 191/.02));box-shadow:0 0 22px -8px rgb(45 212 191/.5)}
.k-led{width:9px;height:9px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok)}.k-led.dim{background:var(--teal);opacity:.5;box-shadow:none}
.k-unit b{margin-left:6px;font:600 17px/1 var(--mono);color:#fff}
.k-vent{flex:1;height:14px;margin:0 8px;background:repeating-linear-gradient(90deg,rgb(196 212 255/.16) 0 2px,transparent 2px 7px);border-radius:2px}
.k-unit small{font:500 15px/1 var(--mono);color:var(--soft)}
.k-checks{margin:20px 0 0;padding:0;list-style:none;display:grid;gap:11px;font:500 20px/1.3 var(--sans);color:var(--soft)}
/* SSH */
.k-link{display:flex;align-items:center;margin-top:22px}
.k-box{padding:12px 16px;border:1px solid rgb(255 181 71/.5);border-radius:10px;background:rgb(255 181 71/.07);font:600 16px/1 var(--mono);color:var(--amber-2);white-space:nowrap}
.k-box.cool{border-color:rgb(92 200 255/.5);background:rgb(92 200 255/.08);color:var(--cool-2)}
.k-wire{position:relative;flex:1;height:2px;margin:0 10px;background:repeating-linear-gradient(90deg,var(--amber) 0 6px,transparent 6px 11px)}
.k-wire::after{content:"";position:absolute;right:-2px;top:-5px;border:6px solid transparent;border-left:9px solid var(--cool);border-right:0}
.k-wire small{position:absolute;left:50%;top:-26px;transform:translateX(-50%);font:500 14px/1 var(--mono);color:var(--muted);white-space:nowrap}
/* Slots */
.k-slotset{display:grid;gap:9px;margin-top:16px}
.k-slots{display:grid;grid-template-columns:70px 1fr 54px;align-items:center;gap:12px;font:600 15px/1 var(--mono)}
.k-slots b{color:#fff}.k-slots small{color:var(--muted);text-align:right}
.k-slots span{display:grid;grid-template-columns:repeat(16,1fr);gap:3px}
.k-slots i{height:16px;border-radius:3px;background:rgb(196 212 255/.08)}.k-slots i.on{background:var(--cool);box-shadow:0 0 8px rgb(92 200 255/.5)}
/* Rewrites */
.k-rw{margin:0;padding:0;list-style:none;display:grid;gap:12px}
.k-rw li{min-width:0;overflow:hidden;padding:12px 16px;border:1px solid var(--line);border-radius:12px;background:#060912}
.k-rw li.sent{border-color:rgb(92 200 255/.32)}
.k-rw .from{display:block;font:500 15.5px/1.3 var(--mono);color:var(--muted)}
.k-rw .to{display:flex;align-items:baseline;gap:12px;min-width:0;margin-top:7px}
.k-rw .to i{flex:none;width:78px;font:600 12.5px/1 var(--mono);font-style:normal;letter-spacing:.02em;color:var(--cool)}
.k-rw .kept .to i{color:var(--amber)}
.k-rw code{min-width:0;font:500 16px/1.3 var(--mono);color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.k-rw mark{background:rgb(92 200 255/.16);color:var(--cool-2);border-radius:4px;padding:1px 3px}
/* Precedence */
.k-stack{display:grid;grid-template-columns:44px 1fr;gap:16px}
.k-axis{display:flex;flex-direction:column;align-items:center;gap:8px;font:600 12.5px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.k-axis b:first-child{color:var(--violet)}
.k-axis i{flex:1;width:2px;background:linear-gradient(var(--violet),rgb(171 157 255/.1))}
.k-stack ol{margin:0;padding:0;list-style:none;display:grid;gap:10px}
.k-stack li{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:15px 18px;border:1px solid rgb(171 157 255/calc(.55 - var(--i) * .09));border-radius:12px;background:rgb(171 157 255/calc(.16 - var(--i) * .028));margin-left:calc(var(--i) * 10px)}
.k-stack li b{font:600 19px/1 var(--sans);color:#fff}
.k-stack li code{font:500 15px/1 var(--mono);color:var(--soft)}
.k-hint{margin:18px 0 0;font:400 16px/1.4 var(--sans);color:var(--muted)}
.k-hint code{font-size:15px;color:var(--amber-2)}
/* Circuit */
.k-circuit svg.chart{max-width:none;width:100%}
.k-circuit .nt{font-size:15px}
/* Fleet status */
.k-head{margin:0 0 14px;font:500 16px/1 var(--mono);color:var(--amber-2)}
.k-head b{font:800 30px/1 var(--sans);color:#fff;margin-right:6px}
.k-errs .k-head{font:500 19px/1 var(--sans);color:var(--soft)}
.k-fleet ul,.k-errs ul{margin:0;padding:0;list-style:none;display:grid;gap:10px}
.k-fleet li{display:grid;grid-template-columns:12px 74px 1fr 96px 60px;align-items:center;gap:12px;padding:12px 14px;border:1px solid var(--line);border-radius:11px;background:#060912;font:500 15px/1 var(--mono)}
.k-fleet li b{color:#fff;font-size:16px}.k-fleet small{color:var(--muted);text-align:right}
.k-dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok)}.k-dot.warn{background:var(--amber);box-shadow:0 0 8px var(--amber)}
.k-meter{height:12px;border-radius:6px;background:rgb(196 212 255/.08);overflow:hidden}
.k-meter i{display:block;height:100%;border-radius:6px;background:linear-gradient(90deg,rgb(45 212 191/.6),var(--teal))}
.k-chips{margin:18px 0 0;padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:8px}
.k-chips li{padding:8px 12px;border:1px solid var(--line-2);border-radius:999px;font:500 14.5px/1 var(--mono);color:var(--soft)}
.k-chips li.lab{padding-inline:0 4px;border:0;font:600 12.5px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--muted);align-self:center}
.k-head.k-cap{font:500 17px/1 var(--sans);color:var(--soft)}
/* Errors */
.k-errs li{display:grid;grid-template-columns:58px 96px 1fr 34px;align-items:center;gap:14px;font:500 16px/1 var(--mono)}
.k-errs li code{color:var(--heat)}.k-errs li b{font:600 18px/1 var(--sans);color:#fff}.k-errs li small{color:var(--soft);text-align:right;font-size:16px}
.k-errs .k-meter{height:18px;border-radius:5px}.k-errs .k-meter i{border-radius:5px;background:linear-gradient(90deg,rgb(255 138 61/.45),var(--heat))}
/* Reference */
.k-cmds{margin:0;padding:0;list-style:none;display:grid;grid-template-columns:repeat(2,1fr);gap:9px}
.k-cmds li{padding:11px 14px;border:1px solid var(--line);border-radius:10px;background:#060912;font:600 17px/1 var(--mono);color:#fff}
.k-cmds li span{color:var(--violet);font-weight:500}
/* RABS */
.k-rounds{margin-top:18px}
.k-rounds .rounds{grid-template-columns:1fr 1fr;gap:12px}
.k-rounds .rounds li{gap:7px;padding:12px 14px;border:1px solid var(--line);border-radius:12px;background:#060912}
.k-rounds .rounds li::before{content:none}
.k-rounds .rounds p{display:none}
.k-rounds .r-n{font-size:13px}.k-rounds .rounds b{font-size:19px}.k-rounds .r-c{font-size:14px}
.k-claim{margin:0 0 22px;padding:14px 16px;border:1px solid rgb(74 222 128/.35);border-radius:12px;background:rgb(74 222 128/.06);font:600 19px/1.3 var(--sans);color:#fff}
.k-chain{margin:0 0 24px;padding:0;list-style:none;display:grid;grid-template-columns:repeat(3,1fr);gap:30px}
.k-chain li{position:relative;display:grid;gap:6px;padding:14px 14px 15px;border:1px solid var(--line-2);border-radius:12px;background:#060912}
.k-chain li+li::before{content:"";position:absolute;left:-25px;top:50%;width:20px;border-top:2px solid var(--orchid)}
.k-chain li+li::after{content:"";position:absolute;left:-9px;top:calc(50% - 5px);border:6px solid transparent;border-left:8px solid var(--orchid);border-right:0}
.k-chain li.lead{border-color:rgb(229 140 255/.6);background:rgb(229 140 255/.1);box-shadow:0 0 34px -10px rgb(229 140 255/.6)}
.k-chain b{font:700 19px/1.1 var(--sans);color:#fff}
.k-chain span{font:600 15px/1.2 var(--mono);color:var(--acc)}
.k-chain small{font:400 14px/1.3 var(--sans);color:var(--muted)}
.k-frames{margin:0;padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:8px}
.k-frames li{padding:8px 12px;border:1px solid var(--line-2);border-radius:9px;background:#060912;font:500 15px/1 var(--mono);color:var(--soft)}
.k-floors .floors{gap:16px}
.k-floors .fl-at,.k-floors .fl-cap{font-size:14px}.k-floors .fl-pct{font-size:26px}
.k-floors .fl-col{height:220px}
.k-floors .fl-key{display:none}
`;
