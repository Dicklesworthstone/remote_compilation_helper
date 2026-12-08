import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { body, chapters } from "./chapters";
import * as D from "./diagrams";
import type { Ask } from "./diagrams";
import * as F from "./facts";
import { rewrite } from "./figures/classifier";
import { describe, MODEL, opening } from "./figures/storm";
import { escape, repo } from "./layout";
import { icon, range, seg } from "./parts";

export const homeNav = chapters
  .map((c) => `<a href="#${c.id}" data-spy="${c.id}" style="--chapter:${c.colour}"><span class="dot" aria-hidden="true"></span>${c.short}</a>`)
  .join("");

/** The stats under the hero. Each is read from the source and opens the part of the page that shows it. */
const stats = (): [n: string, label: string, note: string, to: string][] => {
  const deps = F.rabs.measured.depCount;
  return [
    [String(F.kinds.length), "kinds of build caught", "Cargo, rustc, gcc and g++, clang, make, CMake, Ninja, Meson, Go, Bun tests, tsc and Nix.", "#hook"],
    // facts.ts stops the build on a weight this list doesn't name.
    [String(F.signals.length), "signals pick the worker", "Speed, free slots, failures, cache warmth, latency, priority and free disk.", "#fleet"],
    [String(F.exits.testFailures), `stays ${F.exits.testFailures}`, `A failing cargo test exits ${F.exits.testFailures} on the worker and ${F.exits.testFailures} on your machine. rch keeps ${F.exits.artifacts} for outputs that didn’t come back and ${F.exits.refused} for a refusal worth retrying.`, "#trip"],
    [String(F.secretExcludes.length), "credential patterns", "Keys, .env files and registry tokens stay out of every upload by default.", "#leaves"],
    [String(D.catalogCounts().codes), "codes with next steps", "Errors, doctor findings and incidents, each with what to do, in text or JSON.", "#codes"],
    [`${deps}/${deps}`, "registry dependencies served by RABS", "From its verified cache in a real cargo check, metadata byte-identical to stock Cargo’s.", "#rabs"],
  ];
};

/* ---------- The hero's scene ---------- */

/** The hero's first frame, photographed from the live scene by `bun run stills`: wide for desktops, tall for phones. */
export const POSTERS = {
  wide: { file: "media/hero.webp", w: 1920, h: 1200 },
  tall: { file: "media/hero-tall.webp", w: 780, h: 980 },
};
const site = resolve(import.meta.dir, "..");
/** A poster's address with its content hash, so a new photograph is never hidden behind a cached one. */
function posterSrc(file: string) {
  const disk = join(site, file);
  return existsSync(disk) ? `/${file}?v=${new Bun.CryptoHasher("sha256").update(readFileSync(disk)).digest("hex").slice(0, 10)}` : undefined;
}
function poster() {
  const wide = posterSrc(POSTERS.wide.file);
  const tall = posterSrc(POSTERS.tall.file);
  if (!wide) return "";
  const source = tall ? `<source media="(max-width: 639px)" srcset="${tall}" width="${POSTERS.tall.w}" height="${POSTERS.tall.h}">` : "";
  return `<picture>${source}<img src="${wide}" width="${POSTERS.wide.w}" height="${POSTERS.wide.h}" alt="" fetchpriority="high"></picture>`;
}

/** Commands the hook pin shows, each with the real classifier's answer as this page was built. */
export const HOOK_COMMANDS = ["cargo test --workspace", "go test ./...", "make -j16", "gcc -O2 -c main.c", "cargo build --release", "cargo fmt --check"];

function hookPin(ask: Ask) {
  const cmds = HOOK_COMMANDS.map((cmd, i) => {
    const h = ask(cmd).hook;
    const to = rewrite(cmd, h, F.confidenceThreshold);
    if (i === 0 && !to) throw new Error(`home: the classifier no longer sends "${cmd}" to a worker`);
    const head = to ? `<span class="k">${escape(h.kind ?? "")}</span> confidence <b>${h.confidence.toFixed(2)}</b>` : `<span class="k">${escape(h.reason)}</span>`;
    const ran = to ? escape(to).replace("rch exec -- ", "<mark>rch exec --</mark> ") : "runs on your machine";
    return `<div class="cmd${i === 0 ? " on" : ""}${to ? "" : " kept"}"><p class="pin-k">${head}</p><code class="from">${escape(cmd)}</code><code class="to">${ran}</code></div>`;
  });
  return `<div class="pin hook" data-pin="hook" data-place="above" data-align="end"><p class="pin-h"><span class="pin-t">The hook decides</span><span class="ev real">Real classifier</span></p><div class="cmds">${cmds.join("")}</div></div>`;
}

const pin = (name: string, label: string, value: string, place: string, align: string) =>
  `<div class="pin" data-pin="${name}" data-place="${place}" data-align="${align}"><span class="pin-t">${label}</span><b data-v="${name}">${value}</b><span class="ev model">Modelled</span></div>`;

export function hero(ask: Ask) {
  // The page opens on the same model state the script starts from, so nothing jumps when it takes over.
  const agents = 10;
  const { on, off } = opening(agents);
  const c = on.counts();
  const pct = (x: number) => `${Math.round(x * 100)}%`;
  const pins = [
    hookPin(ask),
    pin("cpu", "Local CPU demand", pct(on.cpu), "below", "end"),
    pin("worker", `worker ${MODEL.workers} · slots in use`, `${on.held(MODEL.workers - 1)} of ${MODEL.slots}`, "below", "end"),
  ].join("");
  // The console does nothing until storm.ts mounts, which turns every `.console` button and input on.
  const mode = D.inert(seg("mode", "Where builds run", [["off", "Without RCH"], ["on", "With RCH"]], "on"));
  const dial = D.inert(range("agents", "Agents building", 1, MODEL.agents, 1, agents, String(agents), `${agents} agents`));
  return `
<section class="hero" aria-labelledby="hero-title" id="fig-storm" data-fig="storm" data-mode="on">
<div class="hero-scene">${poster()}<canvas class="base" aria-hidden="true"></canvas><canvas class="live" role="img" aria-label="${escape(describe(on, true))}"></canvas><div class="pins" aria-hidden="true">${pins}</div></div>
<div class="wrap hero-copy" data-avoid><p class="pill"><span class="dot on" aria-hidden="true"></span>Build offloading for coding agents<i></i><a class="ver" href="${repo}/releases/latest">v${escape(F.latest.version)}</a></p>
<h1 class="d1" id="hero-title">Move agent builds <em class="g">off your machine</em>.</h1>
<p class="lede">RCH is a hook for Claude Code. When an agent runs <code>cargo test</code>, <code>gcc</code>, <code>make</code> or <code>go build</code>, RCH runs it on one of your Linux servers over SSH, streams the output back as it happens and copies the build outputs into your project. To the agent it looks like a local build, down to the exit code.</p>
<div class="cta"><a class="btn go" href="#install">Install${icon("down")}</a><a class="btn" href="/docs/">${icon("book")}Read the docs</a></div></div>
<div class="wrap console-wrap" data-needs-js><div class="console" data-avoid="box"><div class="console-mode"><p class="micro">Where builds run</p>${mode}</div><div class="console-dials">${dial}</div><div class="console-out"><p class="tally"><b data-n="cpu">${pct(on.cpu)}</b> local CPU demand</p><div class="tallybar" aria-hidden="true"><i data-bar="cpu" style="transform:scaleX(${Math.min(1, on.cpu / 4).toFixed(3)})"></i></div><p class="tallykeys"><span class="other" data-n="other">${pct(off.cpu)} without RCH</span><span class="here"><b data-n="here">${c.here}</b> building here</span><span class="fleet"><b data-n="fleet">${c.fleet}</b> on the fleet</span><span class="wait"><b data-n="waiting">${c.waiting}</b> waiting</span></p></div><button type="button" class="console-pause" data-pause disabled aria-label="Pause the animation" aria-pressed="false"><span class="on">${icon("pause")}</span><span class="off">${icon("play")}</span></button><p class="sr" role="status" data-status></p></div>
<p class="console-note">A live model in your browser: ${MODEL.cores} local cores, ${F.numberWord(MODEL.workers)} ${MODEL.slots * MODEL.perBuild}-core workers, builds that each want ${MODEL.perBuild} cores for ${MODEL.work[0]} to ${MODEL.work[1]} seconds, and ${MODEL.up + MODEL.down} seconds for every round trip. The hook’s answers come from rch’s real classifier, run on each command when this page was built.</p></div>
<noscript><div class="wrap"><p class="console-note">In the model behind this picture, ${F.numberWord(agents)} agents building at once on ${MODEL.cores} cores ask for several times the cores the machine has. With RCH the same builds run on the fleet, and local demand stays near zero.</p></div></noscript>
</section>
<div class="wrap"><ul class="stats">${stats()
    .map(([n, label, note, to]) => `<li><a href="${to}"><b>${n}</b><strong>${label}</strong><span>${note}</span></a></li>`)
    .join("")}</ul></div>`;
}

const close = () => `
<section class="close" aria-labelledby="close-title"><div class="wrap"><div class="reveal"><p class="kick"><span class="dot on" aria-hidden="true"></span>Rust · MIT with an OpenAI/Anthropic rider</p><h2 class="d2" id="close-title">Start with <em class="g">one server</em>.</h2><p class="lede">One Linux box you can reach over SSH is enough to try it. Add workers as your agent count grows; rch spreads the builds across them, and your own machine stays responsive.</p><div class="cta"><a class="btn go" href="/docs/quickstart/">${icon("book")}Quick start</a><a class="btn" href="${repo}">${icon("star")}Star on GitHub</a></div></div>
<div class="paths">${[
  ["Set up workers", "/docs/workers/", "Hardware, SSH users, toolchains and slots."],
  ["SSH keys", "/docs/ssh/", "Keys, agent forwarding and the config rch reads."],
  ["Configuration", "/docs/config/", "Every file, layer and setting, with precedence."],
  ["Troubleshooting", "/docs/troubleshooting/", "What `rch doctor` checks, and what to do next."],
  ["Full reference", "/docs/reference/", "The README: commands, modes and contracts."],
]
  .map(([h, to, t]) => `<a class="path reveal" href="${to}"><h3>${h}${icon("right")}</h3><p>${t!.replace(/`(.+?)`/g, "<code>$1</code>")}</p></a>`)
  .join("")}</div></div></section>`;

export function home(firstClassifier: string, factsJson: string, testConfidence: number, ask: Ask) {
  return `<script type="application/json" id="facts">${factsJson.replaceAll("<", "\\u003c")}</script>${hero(ask)}${body(firstClassifier, testConfidence, ask)}${close()}`;
}
