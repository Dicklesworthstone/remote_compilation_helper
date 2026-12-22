/** The nine chapters of the home page. Numbers come from facts.ts; diagrams from diagrams.ts. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { captured } from "./data/captured";
import { OUTCOME, scenarios } from "./data/failopen";
import { steps, WHERE } from "./data/trip";
import * as D from "./diagrams";
import * as F from "./facts";
import { blob, escape, install } from "./layout";
import { chapterClose, chapterOpen, code, copy, figure, icon, range, section, seg, toggle, type Chapter } from "./parts";
import { rewrite } from "./figures/classifier";
import { FLOOR_GB, fleet, GB_PER_SLOT, pick, row, score, TERMS, type Weights } from "./figures/selection";
import * as T from "./figures/trace";
import { detail, patternList, render as renderTree, tally } from "./figures/transfer";

export const chapters: Chapter[] = [
  {
    id: "storm",
    number: "01",
    label: "The problem",
    short: "Storm",
    icon: "storm",
    colour: "var(--heat)",
    title: "Many agents, *one set of cores*.",
    thesis: "Ten agents in ten worktrees start ten compilers on the same cores, and everything slows down, your editor included. RCH sends those builds to your own servers.",
    index: [["record", "On record"], ["storm-run", "A storm through RCH"], ["routes", "What goes where"]],
  },
  {
    id: "hook",
    number: "02",
    label: "The hook",
    short: "Hook",
    icon: "hook",
    colour: "var(--amber)",
    title: "It sees each command *before the shell does*.",
    thesis: "Claude Code asks rch about every Bash command first. A build comes back as `rch exec -- <command>`; anything else runs exactly as typed.",
    index: [["fig-classifier", "Try the classifier"], ["tiers", "Five checks"], ["exchange", "The exchange"]],
  },
  {
    id: "fleet",
    number: "03",
    label: "The fleet",
    short: "Fleet",
    icon: "fleet",
    colour: "var(--cool)",
    title: "A score for every worker, *on every build*.",
    thesis: "rchd, the daemon on your machine, tracks every worker’s free slots, health, latency, disk and recent builds, and scores the whole fleet for each build.",
    index: [["fig-selection", "The score"], ["busy", "Under load"]],
  },
  {
    id: "trip",
    number: "04",
    label: "The round trip",
    short: "Round trip",
    icon: "trip",
    colour: "var(--teal)",
    title: "Output streams back. *Binaries land in target/.*",
    thesis: "rsync and zstd send the source, SSH runs the command, output streams back as it prints, and the build outputs land in your project. The exit code is the build’s own.",
    index: [["fig-trip", "One cargo test"], ["leaves", "What leaves"], ["recover", "Dropped links"]],
  },
  {
    id: "failopen",
    number: "05",
    label: "Fail-open",
    short: "Fail-open",
    icon: "shield",
    colour: "var(--ok)",
    title: "When rch can’t place a build, *it runs here*.",
    thesis: "A build rch can’t place runs on your machine, and one that may already have run never runs twice. Every failure gets a stable code and the steps to fix it.",
    index: [["fig-failopen", "Six failures"], ["codes", "Every error code"]],
  },
  {
    id: "agents",
    number: "06",
    label: "For agents",
    short: "Agents",
    icon: "agent",
    colour: "var(--violet)",
    title: "Output an agent *can act on*.",
    thesis: "One JSON envelope for every command, a code and a fix for every error, and a dry run that names the worker and why every other one said no.",
    index: [["fig-agents", "Real output"], ["ways", "Three ways in"], ["asks", "What agents ask"]],
  },
  {
    id: "numbers",
    number: "07",
    label: "The numbers",
    short: "Numbers",
    icon: "gauge",
    colour: "var(--sky)",
    title: "What the fleet *buys you*.",
    thesis: "Every build that leaves takes its CPU, memory and linker with it. On fleet-sized builds, the trip through rch also beat building on the server itself.",
    index: [["fig-bench", "Measured"], ["gate", "The speed gate"], ["compare", "Alternatives"]],
  },
  {
    id: "rabs",
    number: "08",
    label: "RABS",
    short: "RABS",
    icon: "cache",
    colour: "var(--orchid)",
    title: "A build cache that *verifies before it serves*.",
    thesis: "RABS caches single rustc calls under a SHA-256 key of everything that can change the output, and serves a result only after independent runs have matched it exactly. Turn it on one command at a time.",
    index: [["fig-rabs-why", "Change one thing"], ["rabs-key", "The key"], ["rabs-plan", "What it caches"], ["rabs-trust", "Before the first hit"], ["rabs-roles", "Who commits"], ["rabs-proven", "Proven on real builds"]],
  },
  {
    id: "install",
    number: "09",
    label: "Install",
    short: "Install",
    icon: "download",
    colour: "var(--amber)",
    title: "One line *to install*.",
    thesis: "Puts `rch`, `rchd`, `rch-hook` and `rch-wkr` in `~/.local/bin`, registers the Claude Code hook and adds the `rch` skill for Claude Code and Codex.",
    index: [["setup", "rch init"], ["needs", "What you need"]],
  },
];
const ch = (id: string) => chapters.find((c) => c.id === id)!;

/** Values the figure data refers to as `{name}`, set from the source when the page is rendered. */
const vars: Record<string, string> = {};
function fill(s: string) {
  return s.replace(/\{(\w+)\}/g, (_, k: string) => {
    if (!(k in vars)) throw new Error(`chapters: no value for {${k}}`);
    return vars[k]!;
  });
}
const wrap = (s: string) => `<div class="wrap">${s}</div>`;

/* ---------- 01 The problem ---------- */
/** rchd's own queue limit (`default_max_queue_depth`), beside which the storm figure's note sets storm_control's. */
function rchdQueueDepth() {
  const m = readFileSync(join(F.repoRoot, "rchd/src/config.rs"), "utf8").match(/fn default_max_queue_depth\(\) -> usize \{\s*(\d+)\s*\}/);
  if (!m) throw new Error("chapters: rchd/src/config.rs no longer has default_max_queue_depth; update the storm figure's note");
  return Number(m[1]);
}

function storm(ask: D.Ask) {
  const S = F.recordedStorm;
  // storm_control's own queue defaults (StormConfig::new), as its engine reports them.
  const stormQ = D.stormDefaults();
  return (
    chapterOpen(ch("storm")) +
    section({
      id: "record",
      eyebrow: "On record",
      title: `One repository, *${S.rustc} compilers*.`,
      kicker: `A committed \`jobs = -1\` met a ${S.threads}-thread host. RCH’s cargo shim now caps every local build it runs at ${S.capJobs} jobs.`,
      more: ["Read it in shim.rs", blob("rch/src/commands/shim.rs")],
      body: figure({
        name: "record",
        todo: "One setting, before and after the cap.",
        kinds: ["record"],
        className: "record",
        still: true,
        body: D.incident(),
        note: `From the notes on shim version 3 in [rch/src/commands/shim.rs](${blob("rch/src/commands/shim.rs")}) and its regression test, \`local_fallbacks_cap_parallelism\`. The shim catches the builds that find it first on \`PATH\`, rch’s own local fallbacks included; \`rch shim install\` sets it up, and the installer does so on a dispatcher. The cap is read from the shim when this site is built.`,
      }),
    }) +
    section({
      id: "storm-run",
      eyebrow: "A storm through RCH",
      title: "Start every agent *at the same instant*.",
      kicker: "RCH’s own load simulator, compiled from its Rust source. Every agent asks for a worker at time zero; the five checks from RCH’s storm tests grade the result.",
      more: ["Read storm_control.rs", blob("rch-common/src/storm_control.rs")],
      body: figure({
        name: "storm-run",
        todo: "Pick a storm, or set the agents, workers and queue yourself.",
        kinds: ["rch", "live"],
        className: "storm-run",
        body: D.stormRun(),
        note: `Runs [\`simulate_storm\`](${blob("rch-common/src/storm_control.rs")}) and \`check_all_invariants\`, compiled to WebAssembly from rch-common (commit ${F.enginePackages.storm.commit.slice(0, 8)}, ${F.enginePackages.storm.date}). Each job carries a real rch-common job id and queue guidance; the worker pool is storm_control’s model of rchd’s: slots, eligibility, \`speed / (1 + recent picks)\` fairness and a bounded queue, with storm_control’s defaults of ${stormQ.max_queue_depth} waiting for up to ${stormQ.queue_timeout_ms / 1000} s (rchd’s are ${rchdQueueDepth()} and ${D.duration(F.queue.timeout)}). Every job takes one second of virtual time.`,
      }),
    }) +
    section({
      id: "routes",
      eyebrow: "What goes where",
      title: "Builds leave. *Everything else stays.*",
      kicker: "Every chip was checked against the real classifier when this page was built.",
      body: `<div class="reveal">${D.sorter(ask)}</div>`,
    }) +
    chapterClose
  );
}

/* ---------- 02 The hook ---------- */
const PRESETS: [group: string, cmds: string[]][] = [
  ["Builds", ["cargo test --workspace", "cd crates/api && cargo clippy -- -D warnings", "RUST_BACKTRACE=1 cargo t", "cargo build 2>&1 | tail -20", "cargo build --release && ./target/release/app", 'bash -c "cargo check"', "go test ./...", "make -j32", "tsc --noEmit"]],
  ["Stay local", ["git status", "cargo install ripgrep", "bun install", "cargo fmt --check", "cargo watch -x test", "for i in 1 2 3; do cargo test; done", "npm test"]],
];
export const FIRST_COMMAND = "cargo test --workspace";

function hook(first: string, ask: D.Ask) {
  // Each preset sits under what the real classifier does with it; the build stops if one changes sides.
  for (const [g, cmds] of PRESETS)
    for (const c of cmds) {
      const sent = typeof rewrite(c, ask(c).hook, F.confidenceThreshold) === "string";
      if (sent !== (g === "Builds")) throw new Error(`chapters: the classifier preset "${c}" ${sent ? "now goes to a worker" : "now stays local"}; move it out of "${g}"`);
    }
  const presets = PRESETS.map(
    ([g, cmds]) =>
      `<div class="presets"><p class="micro">${g}</p><div>${cmds.map((c) => `<button type="button" class="tag mono" data-cmd="${escape(c)}" aria-pressed="${c === FIRST_COMMAND}">${escape(c)}</button>`).join("")}</div></div>`,
  ).join("");
  // What each of the five checks holds, from the source; and what one classification costs, from Criterion.
  const B = F.classifierBench;
  const checks: [n: string, big: string, label: string][] = [
    ["2", String(F.keywords.length), "build tools a command must start with"],
    ["3", String(F.neverIntercept.length), "never-intercept patterns: installs, watchers, servers"],
    ["4", String(F.kinds.length), `build kinds, sent at confidence ${F.confidenceThreshold} or more`],
  ];
  const strip = `<div class="cls-stats" id="tiers"><p class="micro">Five checks, cheapest first<span>: empty, shell structure, keyword, never-intercept, full classification</span></p><dl>${checks
    .map(([n, big, label]) => `<div><dt><span class="t-n">Check ${n}</span>${label}</dt><dd class="num">${big}</dd></div>`)
    .join("")}<div class="speed"><dt><span class="t-n">Speed</span><a class="txt" href="${blob(B.file)}">one classification, across ${B.runs} Criterion timings</a></dt><dd class="num">${B.minUs.toFixed(2)}–${B.maxUs.toFixed(1)}<small>µs</small></dd></div></dl></div>`;
  return (
    chapterOpen(ch("hook")) +
    wrap(
      figure({
        name: "classifier",
        todo: "Type a command an agent might run, or pick one.",
        kinds: ["rch", "live"],
        className: "classifier",
        note: `Runs \`classify_command\` from [rch-common/src/patterns.rs](${blob("rch-common/src/patterns.rs")}) (commit ${F.engine.commit.slice(0, 8)}, ${F.engine.date}), compiled to WebAssembly. Nothing you type leaves the page. This preview uses the defaults. Your installed hook also checks local policy, the execution allowlist and any configured job rules. A rewrite asks \`rch exec\` to find a worker. Actual placement depends on your fleet.`,
        body: `<div class="cls"><label class="prompt-in"><span aria-hidden="true">$</span><span class="sr">Command</span><input type="text" value="${escape(FIRST_COMMAND)}" spellcheck="false" autocomplete="off" autocapitalize="off" disabled></label><div class="cls-out" data-out>${first}</div><div class="cls-presets" data-needs-js>${presets}<a class="cls-to" href="#fig-exchange" data-to-exchange>See the exact reply rch sends Claude Code${icon("down")}</a></div><p class="sr" role="status" data-status></p></div>${strip}`,
      }),
    ) +
    section({
      id: "exchange",
      eyebrow: "The exchange",
      title: "One event in, *one line out*.",
      kicker: "Claude Code sends each Bash call to rch as JSON. No reply, and the command runs as typed; one line back, and that line swaps in the new command.",
      body: figure({
        name: "exchange",
        todo: "Pick what the agent runs, or edit the command in the event.",
        kinds: ["rch", "live"],
        className: "exchange",
        body: D.exchange(),
        note: `Runs \`HookInput\`, \`HookOutput\` and \`to_hook_json\` from [rch-common/src/protocol.rs](${blob("rch-common/src/protocol.rs")}) on the classifier’s verdict. The preview follows [the shared hook decision](${blob("rch-common/src/hook_decision.rs")}) with Unix defaults and no custom job rules (commit ${F.enginePackages.hook.commit.slice(0, 8)}, ${F.enginePackages.hook.date}). The build checks both hook entry points for changes. Commands naming \`RCH_REQUIRE_REMOTE\` need the installed hook to determine whether a local step is allowed.`,
      }),
    }) +
    chapterClose
  );
}

/* ---------- 03 The fleet ---------- */
function fleetChapter() {
  const W = F.weights as Weights;
  if (F.disk.floorGb !== FLOOR_GB || F.disk.perSlotGb !== GB_PER_SLOT) throw new Error("chapters: the selection figure's disk policy no longer matches the source");
  const scored = fleet().map((w) => score(w, false, W));
  const best = pick(scored);
  const termName: Record<string, string> = { speed: "speed", slots: "free slots × load", health: "health", cache: "cache warmth", network: "latency", priority: "priority" };
  const legend = `<ul class="legend">${TERMS.map((t) => `<li class="t-${t}">${termName[t]}</li>`).join("")}<li class="t-disk">free disk</li><li class="lost">penalty</li></ul>`;
  const formula = `<p class="formula"><span class="sr">The balanced score: </span><span class="t-speed">${W.speed}·speed</span> + <span class="t-slots">${W.slots}·free·load</span> + <span class="t-health">${W.health}·health</span> + <span class="t-cache">${W.cache}·cache</span> + <span class="t-network">${W.network}·latency</span> + <span class="t-priority">${W.priority}·priority</span><br>× ${W.halfOpen} if the circuit is half-open, × ${1 - W.preV3} on x86 without AVX2, × (1 − pressure and reliability penalties)<br>+ <span class="t-disk">${W.disk}·free disk</span></p>`;
  return (
    chapterOpen(ch("fleet")) +
    wrap(
      figure({
        name: "selection",
        todo: "Change the fleet and watch which worker gets the build.",
        kinds: ["live", "source"],
        className: "selection",
        note: `Weights and curves are read from [rchd/src/selection.rs](${blob("rchd/src/selection.rs")}) and \`rch-common/src/types.rs\` when this site is built. The four workers are made up and share one priority, so that term adds the same ${W.priority} to each.`,
        body: `<div class="sel-controls">${seg("kind", "Command", [["build", "cargo build"], ["test", "cargo test"]], "build")}${range("age", "bolt last built here", 0, 100, 1, 20, "18 min ago")}${range("busy", "bolt’s busy slots", 0, 32, 1, 4, "4 of 32", "4 of 32 busy")}<div class="toggles">${toggle("halfopen", "atlas: circuit half-open")}${toggle("prev3", "drift: CPU without AVX2", true)}</div></div>${legend}<ol class="workers" data-workers>${scored.map((s) => row(s, s === best, W)).join("")}</ol><p class="said" data-said aria-live="polite">${best ? `${best.worker.name} gets the build with ${best.total.toFixed(2)}.` : ""}</p>${formula}`,
      }),
    ) +
    section({
      id: "busy",
      eyebrow: "When the fleet is busy",
      title: "Four rules that keep it *honest under load*.",
      kicker: "Every curve and threshold here is read from RCH’s source when this site is built.",
      body: D.instruments(),
    }) +
    chapterClose
  );
}

/* ---------- 04 The round trip ---------- */
function trip() {
  const lane = `<div class="lane" data-lane data-where="here" aria-hidden="true"><span class="here">Your machine</span><span class="link"><i></i><b>SSH · rsync · zstd</b></span><span class="there">Worker</span></div>`;
  const list = steps
    .map((s, i) => `<li role="presentation"><button type="button" role="tab" data-step="${i}" data-where="${s.where}" aria-selected="${i === 0}" aria-controls="step-${s.id}" id="tab-${s.id}"><span class="num">${i + 1}</span><span><b>${escape(s.title)}</b><small>${WHERE[s.where]}</small></span></button></li>`)
    .join("");
  const panels = steps
    .map((s, i) => `<div class="step${i === 0 ? " on" : ""}" data-panel id="step-${s.id}" role="tabpanel" aria-labelledby="tab-${s.id}"><p class="micro">${i + 1} · ${WHERE[s.where]}</p><h3 class="step-title">${escape(s.title)}</h3><p>${copy(fill(s.text))}</p>${code(s.shown, { lang: s.lang, label: s.label })}</div>`)
    .join("");
  return (
    chapterOpen(ch("trip")) +
    wrap(
      figure({
        name: "trip",
        todo: "Step through one cargo test, from the agent’s call to its exit code.",
        kinds: ["example"],
        className: "trip",
        body: `${lane}<div class="trip-grid"><ol class="steps" role="tablist" aria-label="Steps" aria-orientation="vertical">${list}</ol><div class="trip-view">${panels}<div class="trip-nav"><button type="button" class="btn sm" data-prev>${icon("left")}Back</button><span class="num" data-at>1 of ${steps.length}</span><button type="button" class="btn sm" data-next><span>Next</span>${icon("right")}</button></div></div></div>`,
        note: "A worked example: the project, worker name and test output are made up. The hook exchange is abridged from what rch sends.",
      }),
    ) +
    section({
      id: "leaves",
      eyebrow: "What leaves your machine",
      title: "Keys and .env files *stay home*.",
      kicker: `The upload skips build output, dependency folders and ${F.secretExcludes.length} credential-file patterns at any depth, by default.`,
      body: figure({
        name: "transfer",
        todo: "Pick a file in this project, and see the rule that decides it.",
        kinds: ["live", "source"],
        className: "transfer",
        body: `<div class="tree-grid"><div class="tree-col">${tally(F.buildExcludes, F.secretExcludes)}<ul class="tree" aria-label="Project files">${renderTree(F.buildExcludes, F.secretExcludes)}</ul></div><div class="tree-side"><div class="tree-detail" data-detail aria-live="polite">${detail(".env", F.buildExcludes, F.secretExcludes)}</div>${patternList(F.buildExcludes, F.secretExcludes, ".env")}</div></div>`,
        note: `Patterns are the defaults from \`default_excludes()\` in [rch-common/src/types.rs](${blob("rch-common/src/types.rs")}), read when this site is built. A \`.rchignore\` file adds patterns; an explicit \`exclude_patterns\` list replaces the defaults.`,
      }),
    }) +
    section({
      id: "recover",
      eyebrow: "Dropped connections",
      title: "A lost link? *Find the original job.*",
      kicker: "RCH records the wrapper ID before asking a worker to build. Use `rch jobs show <wrapper-id>` to inspect it. Recovery can collect pending files without running the build again. A finished job can still have missing outputs.",
      body: figure({ name: "recover", todo: "One build, from its lease to its report, with the link cut mid-build.", className: "recover", still: true, body: D.recovery() }),
    }) +
    chapterClose
  );
}

/* ---------- 05 Fail-open ---------- */
function failopen() {
  const n = D.catalogCounts();
  // Each failure carries both answers at a glance; the cases spell them out side by side.
  const SHORT: Record<string, string> = { local: "Runs here", remote: "Remote", refused: "Refused", held: "Held" };
  const pill = (mode: string, s: (typeof scenarios)[0]["normal"]) => `<em class="o-${s.outcome}"><span class="sr">${mode}: </span>${SHORT[s.outcome]}</em>`;
  const picks = scenarios
    .map(
      (s, i) =>
        `<button type="button" class="rx-pick fo-pick" data-scenario="${s.id}" aria-pressed="${i === 0}"><b>${escape(s.label)}</b><small>${escape(s.example)}</small><span class="fo-two">${pill("Default", s.normal)}${pill("Strict", s.strict)}</span></button>`,
    )
    .join("");
  const side = (name: string, s: (typeof scenarios)[0]["normal"]) =>
    `<div class="side ${name} is-${s.outcome}"><p class="side-h"><span class="micro">${name === "normal" ? "Default" : "Strict"}</span>${name === "strict" ? "<code>RCH_REQUIRE_REMOTE=1</code>" : ""}</p><p class="outcome ${s.outcome}">${OUTCOME[s.outcome]}</p>${s.line ? `<pre class="line"><code>${escape(s.line)}</code></pre>` : ""}<p class="side-t">${copy(fill(s.text))}</p><p class="exit"><span>Exit</span><b>${escape(s.exit)}</b></p></div>`;
  const cases = scenarios
    .map((s, i) => `<div class="case${i === 0 ? " on" : ""}" data-case="${s.id}"><h3 class="case-title">${escape(s.label)}</h3>${side("normal", s.normal)}${side("strict", s.strict)}</div>`)
    .join("");
  return (
    chapterOpen(ch("failopen")) +
    wrap(
      figure({
        name: "failopen",
        todo: "Pick what goes wrong, and see both modes answer.",
        kinds: ["live", "example"],
        className: "failopen",
        body: `<div class="rx fo"><div class="rx-picks"><p class="micro rx-g" id="fo-g"><i aria-hidden="true"></i>Something goes wrong</p><div class="rx-list" role="group" aria-labelledby="fo-g">${picks}</div><p class="fo-key" aria-hidden="true"><span>Default</span><span>Strict</span></p></div>
<div class="rx-main"><div class="fo-mode" data-needs-js>${seg("mode", "Mode", [["normal", "Default"], ["strict", "Strict"]], "normal")}</div><div class="fo-cases">${cases}</div><p class="fo-strict">${copy(`Use \`RCH_REQUIRE_REMOTE=1\` or \`--require-remote\` to forbid local fallback. Exit ${F.exits.refused} can also come from the program. Check the receipt and the original job before retrying.`)}</p></div></div>`,
        note: "Worker names are examples; each line is what rch prints on that path. The hook stays quiet by default: `RCH_VISIBILITY=summary` shows the `[RCH] local (…)` lines, and refusals and failures always print.",
      }),
    ) +
    section({
      id: "codes",
      eyebrow: "Every error code",
      title: "Every code says *what to do next*.",
      kicker: `${n.codes} codes in ${n.categories} categories, each with a name and the steps to take. \`rch error explain\` prints one; add \`--json\` and an agent reads the same answer.`,
      more: ["Read explain.rs", blob("rch-common/src/errors/explain.rs")],
      body: figure({
        name: "catalog",
        todo: `Search all ${n.codes} codes, or pick one a build might meet.`,
        kinds: ["rch", "live"],
        className: "catalog",
        body: D.catalog(),
        note: `Runs \`lookup\`, \`render_human\` and \`list_all\` from [rch-common/src/errors/explain.rs](${blob("rch-common/src/errors/explain.rs")}) over the error catalog, the reliability codes and the incident registry, compiled to WebAssembly (commit ${F.enginePackages.catalog.commit.slice(0, 8)}, ${F.enginePackages.catalog.date}). The JSON is that answer in rch’s \`ApiResponse\` envelope, exactly as \`--json\` prints it. Hollow cells are reliability findings that need no action.`,
      }),
    }) +
    chapterClose
  );
}

/* ---------- 06 For agents ---------- */
function highlightJson(src: string) {
  return escape(src)
    .replace(/(&quot;[^&]*?&quot;)(\s*:)/g, '<span class="tk-k">$1</span>$2')
    .replace(/(:\s*)(&quot;.*?&quot;)/g, '$1<span class="tk-s">$2</span>')
    .replace(/\b(true|false|null)\b/g, '<span class="tk-n">$1</span>')
    .replace(/(:\s*)(-?\d+(?:\.\d+)?)/g, '$1<span class="tk-n">$2</span>');
}

function agents() {
  const capture = (id: string) => captured.find((c) => c.id === id) ?? fail(`no ${id} capture`);
  const fail = (what: string): never => {
    throw new Error(`chapters: ${what}`);
  };
  const diagnose = T.parse<T.Diagnose>(capture("diagnose").text);
  const capabilities = T.parse<T.Capabilities>(capture("capabilities").text);
  const problems = T.check(diagnose, capabilities, (path) => readFileSync(join(F.repoRoot, path), "utf8"));
  if (problems.length) fail(`the captured output no longer matches RCH (${problems.join("; ")}); capture it again or update src/figures/trace.ts`);
  const drawn: Record<string, string> = { diagnose: T.diagnose(diagnose), capabilities: T.capabilities(capabilities) };
  const tabs = captured.map((c, i) => `<button type="button" role="tab" id="cap-tab-${c.id}" aria-controls="cap-${c.id}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}">${escape(c.command.split(" ").slice(0, 3).join(" ").replace(/"$/, ""))}</button>`).join("");
  // Panels after the first start hidden, as tabs.ts leaves them, so the figure is its final height from the first paint;
  // home.css shows them all when scripts don't run.
  const panels = captured
    .map((c, i) => {
      const source = c.from.source !== undefined
        ? `Exit codes from ${escape(c.from.source)}`
        : `Captured from rch ${escape(c.from.build)} on ${escape(c.from.date)}`;
      const summary = c.from.source !== undefined ? "JSON example" : "The raw JSON, as printed";
      return `<div role="tabpanel" id="cap-${c.id}" aria-labelledby="cap-tab-${c.id}"${i === 0 ? "" : " hidden"}><div class="cap-head"><p class="cmd"><span aria-hidden="true">$ </span>${escape(c.command)}</p><p class="why">${copy(c.note)}</p><p class="cap-from">${source}</p></div>${drawn[c.id] ?? fail(`no drawing for ${c.id}`)}<details class="cap-raw"><summary>${summary} <small>${c.text.split("\n").length} lines, abridged</small></summary><pre tabindex="0"><code>${highlightJson(c.text)}</code></pre></details></div>`;
    })
    .join("");
  return (
    chapterOpen(ch("agents")) +
    wrap(
      figure({
        name: "agents",
        todo: "See how RCH chose a worker and how to interpret the exit code.",
        kinds: ["captured", "source"],
        className: "agents",
        body: `<div class="term"><div class="term-bar"><div class="term-tabs" role="tablist" aria-label="Commands">${tabs}</div><a class="term-link" href="#codes"><code>rch error explain</code><span>runs live in chapter 05</span>${icon("right")}</a></div>${panels}</div>`,
        note: "The routing example uses a real run with renamed workers. The exit codes come from the CLI source. Both examples omit fields and mark shortened lists with “…”. The site checks each reason code, policy and exit code against RCH’s source.",
      }),
    ) +
    section({
      id: "ways",
      eyebrow: "Three ways in",
      title: "Claude Code, *and everyone else*.",
      kicker: "The hook covers Claude Code. Codex, scripts and CI reach the same pipeline through the cargo shim or `rch exec`.",
      body: figure({ name: "ways", todo: "Three ways in, one pipeline to the fleet.", className: "ways-fig", still: true, body: D.lanes() }),
    }) +
    section({
      id: "asks",
      eyebrow: "What agents ask",
      title: "Six commands that *answer questions*.",
      body: D.features(),
    }) +
    chapterClose
  );
}

/* ---------- 07 The numbers ---------- */
function numbers() {
  const s = (ms: number) => (ms < 10_000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms / 1000)} s`);
  const name: Record<string, string> = { "cold-check": "cold check", "cold-build": "cold build", "incremental-check": "incremental check" };
  const repos = [...new Set(F.bench.rows.map((r) => r.repo))];
  const one = (r: (typeof F.bench.rows)[number]) => {
    const max = Math.max(r.stock.ms, r.rch.ms);
    const ratio = r.stock.ms / r.rch.ms;
    const better = ratio >= 1;
    const badge = better ? `${ratio.toFixed(2)}× faster` : `${(1 / ratio).toFixed(1)}× slower`;
    return `<li><p class="b-label"><b>${name[r.scenario]}</b>${r.stock.runs > 1 ? ` <small>mean of ${r.stock.runs}</small>` : ""}<span class="badge ${better ? "up" : "down"}">${badge}</span></p><div class="b-bars"><span class="b-row"><span class="b-name">On the server</span><span class="b-track"><i class="stock" style="width:${((r.stock.ms / max) * 100).toFixed(2)}%"></i></span><span class="num">${s(r.stock.ms)}</span></span><span class="b-row"><span class="b-name">Through rch exec</span><span class="b-track"><i class="rch" style="width:${((r.rch.ms / max) * 100).toFixed(2)}%"></i></span><span class="num">${s(r.rch.ms)}</span></span></div></li>`;
  };
  // A check that takes under the speed gate's threshold on the server belongs on your own machine (see #gate), so the
  // chart shows the builds the fleet is for. Each shown row must be a win; the build fails if that stops being true.
  const small = (r: (typeof F.bench.rows)[number]) => r.stock.ms < F.speedGate.minLocalMs;
  const shown = F.bench.rows.filter((r) => !small(r));
  if (shown.some((r) => r.rch.ms > r.stock.ms)) throw new Error("chapters: a fleet-sized benchmark row is no longer faster through rch; rewrite the numbers chapter");
  const tiny = F.bench.rows.filter(small);
  const rows = repos.map((repo) => `<div class="b-col"><h3 class="b-repo">${repo === "rch-workspace" ? "The rch workspace" : repo}</h3><ul>${shown.filter((r) => r.repo === repo).map(one).join("")}</ul></div>`).join("");
  const toolchain = F.bench.toolchain.replace(/^rustc /, "");
  const gains = shown.map((r) => r.stock.ms / r.rch.ms);
  const coldLo = (Math.floor(Math.min(...gains) * 10) / 10).toFixed(1);
  // Both ends rounded down, so the range never claims more than was measured.
  const coldHi = (Math.floor(Math.max(...gains) * 10) / 10).toFixed(1);
  // One number when both ends round to the same tenth: "1.2×", not "1.2–1.2×".
  const gain = coldLo === coldHi ? coldLo : `${coldLo}–${coldHi}`;
  // Each cell: how well the tool covers that column (yes, part, no, or nothing to mark), and what it does.
  type Cell = [mark: "y" | "p" | "n" | "", text: string];
  const head = ["What runs elsewhere", "Your build files", "Shared cache", "Languages"];
  const compare: [tool: string, cells: Cell[]][] = [
    ["RCH", [["y", "The whole command: compile, link, run tests"], ["y", "Unchanged: cargo, make, go, bun"], ["p", "Warm per-project targets on each worker; opt-in RABS adds a verified rustc cache"], ["", "Rust, C, C++, Go, Bun tests, TypeScript checks, Nix"]]],
    ["sccache", [["p", "Individual compiler calls, cached and optionally distributed; tests run locally"], ["y", "Unchanged; set as a compiler wrapper"], ["y", "Local disk, S3, Redis and others"], ["", "Rust, C, C++, CUDA"]]],
    ["distcc, icecream", [["p", "C and C++ compile steps; linking stays local"], ["y", "Unchanged; set as CC"], ["n", "None"], ["", "C, C++"]]],
    ["Bazel, Buck2 remote execution", [["y", "Any action, tests included"], ["n", "Rewritten as BUILD or BUCK rules"], ["y", "Built in"], ["", "Anything with rules"]]],
  ];
  const said = { y: "Yes", p: "Partly", n: "No" } as const;
  const cell = ([m, t]: Cell, i: number) =>
    `<td data-label="${escape(head[i]!)}">${m ? `<span class="mk ${m}" aria-hidden="true">${icon(m === "n" ? "cross" : m === "p" ? "dash" : "check")}</span><span class="sr">${said[m]}: </span>` : ""}${escape(t)}</td>`;
  const table = `<div class="tablewrap reveal"><table class="compare"><thead><tr><th scope="col"><span class="sr">Tool</span></th>${head.map((h) => `<th scope="col">${h}</th>`).join("")}</tr></thead><tbody>${compare
    .map(([tool, cells]) => `<tr${tool === "RCH" ? ' class="us"' : ""}><th scope="row">${tool}</th>${cells.map(cell).join("")}</tr>`)
    .join("")}</tbody></table></div>`;
  const saved = Math.round(shown.reduce((t, r) => t + r.stock.ms - r.rch.ms, 0) / 1000);
  const strip = `<dl class="bench-strip"><div class="lead"><dt>faster wall time than building on the server itself</dt><dd class="num">${gain}×</dd></div><div><dt>fleet-sized builds, ${repos.length} repositories</dt><dd class="num">${shown.length}</dd></div><div><dt>of wall time saved across them</dt><dd class="num">${saved} s</dd></div><div class="key"><dt>Legend</dt><dd><span class="stock">On the server</span><span class="rch">Through rch exec</span></dd></div></dl>`;
  return (
    chapterOpen(ch("numbers")) +
    wrap(
      figure({
        name: "bench",
        todo: "Wall time for one build, run on the server itself and sent through rch to the fleet.",
        kinds: ["measured"],
        className: "bench",
        still: true,
        body: `${strip}<div class="bars">${rows}</div>${tiny.length ? `<p class="bench-gate">${copy(`Checks under ${F.speedGate.minLocalMs / 1000} s belong at your desk, and the [speed gate](#gate) can keep them there.`)}</p>` : ""}`,
        note: `Measured on \`${F.bench.host}\` with rustc ${toolchain}, one run per scenario, incremental checks averaged over two, before counting the cores your own machine keeps free. Source: [${F.benchFile}](${blob(F.benchFile)}).`,
      }),
    ) +
    section({
      id: "gate",
      eyebrow: "The speed gate",
      title: "The point is *concurrency*.",
      kicker: "Reserved slots mean the fifth agent’s build never takes cores from the first four, or from you. When your desk is quicker, the speed gate keeps small builds home.",
      body: figure({ name: "gate", todo: "Four questions, asked before a build leaves.", kinds: ["source"], className: "gate-fig", still: true, body: D.speedGate(), note: `The rules of [rch/src/hook/speed_gate.rs](${blob("rch/src/hook/speed_gate.rs")}); the thresholds are read from RCH’s defaults when this site is built.` }),
    }) +
    section({
      id: "compare",
      eyebrow: "Alternatives",
      title: "Next to *sccache, distcc and Bazel*.",
      kicker: "RCH moves the whole command, tests included, and leaves your build files alone.",
      body: table,
    }) +
    chapterClose
  );
}

/* ---------- 08 RABS ---------- */
function rabsChapter() {
  const R = F.rabs;
  const M = R.measured;
  const k = R.perAction.comparisons;
  const P = F.enginePackages.rabs;
  const engine = `compiled to WebAssembly from rabs-key and rabs-protocol (commit ${P.commit.slice(0, 8)}, ${P.date})`;
  return (
    chapterOpen(ch("rabs")) +
    wrap(
      figure({
        name: "rabs-why",
        todo: "Change one thing about a cached compile, and watch the key.",
        kinds: ["rabs", "live"],
        className: "rabs-why",
        body: D.rabsWhy(),
        note: `Real RABS key code running on sample inputs: [\`live_dependency_key\`](${blob("rabs-key/src/live_dependency.rs")}) and the diff \`rch why miss\` prints, ${engine}. The compile is itoa 1.0.15’s \`cargo check\` as rabs-key’s own tests write it.`,
      }),
    ) +
    section({
      id: "rabs-key",
      eyebrow: "The key",
      title: "Everything that can change *the output*.",
      kicker: "Twelve component digests, each with its own domain, hashed into one action key. A new key epoch starts an empty namespace instead of reinterpreting old entries.",
      body: `<div class="panel reveal">${D.rabsKey()}</div>`,
    }) +
    section({
      id: "rabs-plan",
      eyebrow: "What it caches",
      title: "It caches *only what it can prove*.",
      kicker: "RABS takes one narrow class: dependency compiles whose every input it can capture. Anything else gets a typed reason code and runs exactly as it would without RABS.",
      body: figure({
        name: "rabs-plan",
        todo: "Pick a rustc call and see whether RABS takes it.",
        kinds: ["rabs", "live"],
        className: "rabs-plan",
        body: D.rabsPlan(),
        note: `Runs [\`plan_dependency_action\`](${blob("rabs-key/src/live_dependency.rs")}) and its serving gate, \`check_dependency_cache_read_closure\`, ${engine}, on calls built like rabs-key’s own tests.`,
      }),
    }) +
    section({
      id: "rabs-trust",
      eyebrow: "Before the first hit",
      title: `${F.numberWord(k)[0]!.toUpperCase()}${F.numberWord(k).slice(1)} matching runs *before the first hit*.`,
      kicker: `A result is served only after ${F.numberWord(k)} independent runs have matched it. Every eligible dependency climbed this ladder through RCH on ${M.when}, each round in a fresh target directory.`,
      body: `${figure({
        name: "rabs",
        todo: "Pick what RABS already knows about one rustc call.",
        kinds: ["example"],
        className: "rabs",
        body: D.rabsPath(),
        note: "`rabsd` holds the edge and coordinator roles in one daemon. Through RCH, each worker keeps its own cache; the shared-coordinator route, `cargo rabs --rabs-canonical-remote`, shares eligible dependency compiles between clients.",
      })}<div class="panel reveal rounds-panel">${D.rabsRounds()}</div><div class="panel reveal fl-panel"><div class="fl-head"><p class="micro">Optional · <code>RABS_SPRT_SAMPLING=1</code></p><h4>Verify less as clean evidence grows</h4><p>${copy(`Each window of ${R.sprt.perStep.toLocaleString("en-US")} clean comparisons lowers the share of hits that run again. One mismatch at any step stops the class.`)}</p></div>${D.rabsFloors()}<p class="fl-note">Each step is the run of clean comparisons that ${D.sprtModel()} needs to accept the class as clean. With the option off, every new comparison allows ${R.fixedLimit} replays.</p></div>`,
    }) +
    section({
      id: "rabs-roles",
      eyebrow: "Who commits",
      title: "Workers offer. *The coordinator commits.*",
      kicker: "The edge and the coordinator share one daemon, `rabsd`, with their authority, state and protocol kept apart.",
      body: D.rabsRoles(),
    }) +
    section({
      id: "rabs-proven",
      eyebrow: "Proven on real builds",
      title: "Proven on *real builds*.",
      kicker: `Through RCH on ${M.when}, \`${M.command}\` took every eligible dependency up the ${F.numberWord(k + 2)}-round ladder: execute and commit, verify ${k === 2 ? "twice" : `${F.numberWord(k)} times`}, then serve with rustc skipped.`,
      more: ["The RABS docs", "/docs/rabs/"],
      body: `${D.rabsProven()}${code(
        `# Each Linux worker needs rabs-wrap and rabsd beside rch-wkr or on its PATH.
RCH_RABS_WORKER_CACHE=1 rch exec -- cargo check   # one command, through RCH

# cargo-rabs comes with install.sh --with-rabs (Linux, GNU).
cargo rabs --rabs-remote check                     # the same route from Cargo, remote only

# These read the RABS store on the machine they run on.
rch why miss --prior-key A --current-key B --cas-root DIR   # which inputs changed
rch rabs gc plan                                   # what a cleanup would reclaim`,
        { lang: "bash", label: "Try it on one command" },
      )}`,
    }) +
    chapterClose
  );
}

/* ---------- 09 Install ---------- */
function installChapter() {
  const about: Record<string, string> = {
    "Initialize configuration": "config files in `~/.config/rch`",
    "Discover potential workers": "hosts from `~/.ssh/config`",
    "Add discovered workers": "you pick which join",
    "Probe worker connectivity": "SSH and what each has",
    "Deploy worker binary": "`rch-wkr` on each worker",
    "Synchronize Rust toolchain": "this project’s toolchain",
    "Start daemon": "`rchd` tracks the fleet",
    "Install Claude Code hook": "the PreToolUse entry",
  };
  const unsaid = F.initSteps.filter((s) => !(s in about));
  if (unsaid.length) throw new Error(`chapters: rch init has steps the install chapter doesn't describe (${unsaid.join(", ")}); add them to its list`);
  const steps = F.numberWord(F.initSteps.length);
  // The copy button names what it copies; parts.ts would name it after the label.
  const label = "macOS or Linux";
  const command = code(install, { lang: "bash", label, prompt: true });
  const named = command.replace(`aria-label="Copy: ${label}"`, 'aria-label="Copy the install command"');
  if (named === command) throw new Error("chapters: the install command's copy button is no longer named after its label; rename it in installChapter");
  return (
    chapterOpen(ch("install")) +
    wrap(`<div class="install-cmd">${named}</div>`) +
    section({
      id: "setup",
      eyebrow: "Then",
      title: "Run *rch init*.",
      kicker: `${steps[0]!.toUpperCase()}${steps.slice(1)} steps, then an optional test compilation. It asks before adding workers or deploying to them; \`rch init --yes\` takes the defaults.`,
      body: `<div class="panel reveal">${D.initTimeline(about)}</div>${code(`rch doctor                            # health check; --fix repairs what it can
rch status --workers --jobs           # the fleet right now
rch diagnose "cargo build --release"  # what would happen, and why`, { lang: "bash", label: "Check it" })}`,
    }) +
    section({
      id: "needs",
      eyebrow: "What you need",
      title: "One Linux box *is enough to start*.",
      body: D.needs(),
    }) +
    chapterClose
  );
}

export function body(firstClassifier: string, testConfidence: number, ask: D.Ask) {
  Object.assign(vars, {
    conf: testConfidence.toFixed(2),
    threshold: String(F.confidenceThreshold),
    secrets: String(F.secretExcludes.length),
    queue: D.duration(F.queue.timeout),
    attempts: String(F.maxRemoteAttempts),
  });
  return storm(ask) + hook(firstClassifier, ask) + fleetChapter() + trip() + failopen() + agents() + numbers() + rabsChapter() + installChapter();
}
