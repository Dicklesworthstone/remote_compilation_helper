/**
 * The exchange with Claude Code: one PreToolUse event on rch's stdin, and the one line (or nothing) rch prints back,
 * from the `hook` export of engine/pkg/hook. That runs rch-common/src/protocol.rs (HookInput, HookOutput and
 * `to_hook_json`, which carries the agent's other tool fields through a rewrite) on the verdict of the real
 * classifier, following `process_hook_command_with_jobs_hint` in rch-common/src/hook_decision.rs with default configuration.
 *
 * Build time renders the first preset with the same functions; src/engine.test.ts pins what each preset shows.
 */
import init, { hook } from "../../engine/pkg/hook.js";

export interface Reply {
  /** Exactly what `rch hook` prints: one JSON line, or "" to let the command run as typed. */
  stdout: string;
  /** "unmodelled": the command mentions RCH_REQUIRE_REMOTE and needs the installed policy check. */
  outcome: "allow" | "rewrite" | "rewrite-ask" | "unmodelled";
  stderr: string[];
  reason: string;
  classification: { is_compilation: boolean; confidence: number; kind: string | null; reason: string } | null;
}
export type Extra = Record<string, string | number | boolean>;
export interface Preset {
  id: string;
  group: "approve" | "ask" | "local";
  label: string;
  command: string;
  /** The Bash tool's other fields, as the agent set them. */
  extra: Extra;
  why: string;
  /** What the page claims: the outcome, the command Claude Code ends up running, and any stderr line. */
  expect: { outcome: Reply["outcome"]; runs: string; stderr: string[] };
}

export const GROUPS: [Preset["group"], string][] = [
  ["approve", "Rewritten and approved"],
  ["ask", "Rewritten, your rules decide"],
  ["local", "Runs as typed"],
];

export const PRESETS: Preset[] = [
  {
    id: "test",
    group: "approve",
    label: "A test run, ten-minute timeout",
    command: "cargo test -p api",
    extra: { timeout: 600000, description: "Run the API tests" },
    why: "A plain build is rewritten and approved in one answer. The agent’s timeout and description ride along in updatedInput, so a ten-minute test run keeps its ten minutes.",
    expect: { outcome: "rewrite", runs: "rch exec -- cargo test -p api", stderr: [] },
  },
  {
    id: "cd",
    group: "ask",
    label: "cd, then build",
    command: "cd /data/projects/app && cargo build --release",
    extra: {},
    why: "The rewrite keeps your cd in front of the build. rch leaves out permissionDecision, so that cd still passes through your own permission rules.",
    expect: { outcome: "rewrite-ask", runs: "cd /data/projects/app && rch exec -- cargo build --release", stderr: [] },
  },
  {
    id: "chain",
    group: "ask",
    label: "Build, then test",
    command: "cargo build && cargo test",
    extra: {},
    why: "Each build in the chain gets its own rch exec. Your shell still decides whether to run the second command after &&.",
    expect: { outcome: "rewrite-ask", runs: "rch exec -- cargo build && rch exec -- cargo test", stderr: [] },
  },
  {
    id: "fmt",
    group: "ask",
    label: "Format, then build",
    command: "cargo fmt && cargo build",
    extra: {},
    why: "cargo fmt rewrites files in your checkout, so it stays here, and with `RCH_VISIBILITY=summary` rch says so on stderr. The build after it still gets its own rch exec.",
    expect: { outcome: "rewrite-ask", runs: "cargo fmt && rch exec -- cargo build", stderr: ["[RCH] local (compound segment not offloadable: 'cargo fmt')"] },
  },
  {
    id: "tail",
    group: "ask",
    label: "Output into tail",
    command: "cargo test 2>&1 | tail -40",
    extra: {},
    why: "Commands such as tail, head, grep and tee only handle the output. The hook delegates the build to rch exec and keeps the pipe on your side.",
    expect: { outcome: "rewrite-ask", runs: "rch exec -- cargo test 2>&1 | tail -40", stderr: [] },
  },
  {
    id: "jq",
    group: "local",
    label: "Output into jq",
    command: "cargo build --message-format=json | jq .reason",
    extra: {},
    why: "jq isn’t one of the pagers rch trusts after a build, so the whole line runs as typed; with `RCH_VISIBILITY=summary`, rch adds a one-line note on stderr.",
    expect: { outcome: "allow", runs: "cargo build --message-format=json | jq .reason", stderr: ["[RCH] local (piped command)"] },
  },
  {
    id: "git",
    group: "local",
    label: "Not a build",
    command: "git status",
    extra: {},
    why: "No build keyword. rch prints nothing at all, and an empty answer lets Claude Code run the command as typed.",
    expect: { outcome: "allow", runs: "git status", stderr: [] },
  },
  {
    id: "install",
    group: "local",
    label: "An install",
    command: "cargo install ripgrep",
    extra: {},
    why: "cargo install puts a binary on your machine, so it’s on the never-intercept list. Empty stdout again.",
    expect: { outcome: "allow", runs: "cargo install ripgrep", stderr: [] },
  },
];
export const FIRST = "test";

/** The PreToolUse event Claude Code writes to the hook's stdin, shortened to the fields that matter here. */
export const event = (command: string, extra: Extra = {}) => ({
  session_id: "4f1c9e2a-7b3d-4e8a-9c61-2d5f0a8b3e17",
  cwd: "/data/projects/app",
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command, ...extra },
});

/** rch's answer to one event; the wasm must be initialized first (`ready()` in a page, `initSync` in Bun). */
export const reply = (command: string, extra: Extra, threshold: number): Reply => JSON.parse(hook(JSON.stringify(event(command, extra)), threshold));

/** The command Claude Code runs after this answer. */
export const runs = (command: string, r: Reply): string => (r.stdout ? JSON.parse(r.stdout).hookSpecificOutput.updatedInput.command : command);

/** What the page claims about a preset, checked against rch: "" when they agree. */
export function disagrees(p: Preset, r: Reply) {
  const got = { outcome: r.outcome, runs: runs(p.command, r), stderr: r.stderr };
  return JSON.stringify(got) === JSON.stringify(p.expect) ? "" : `${p.id}: rch now says ${JSON.stringify(got)}`;
}

/** Loads hook.wasm once, from the address build.ts gives it. */
let loading: Promise<unknown> | undefined;
export function ready() {
  if (!loading) {
    const facts = JSON.parse(document.getElementById("facts")!.textContent!);
    loading = init({ module_or_path: facts.engine.packages.hook.wasm });
  }
  return loading;
}

/* ---------- Where the rewrite inserted `rch exec -- ` ---------- */
const EXEC_PREFIX = "rch exec -- ";
/**
 * The rewritten command cut into [text, inserted] runs, found by removing `rch exec -- ` where the original has none.
 * The hook only ever inserts that token, so some set of its occurrences, removed, gives back the original.
 */
export function insertions(before: string, after: string): [string, boolean][] {
  if (before === after) return [[after, false]];
  const k = (after.length - before.length) / EXEC_PREFIX.length;
  const at: number[] = [];
  for (let i = after.indexOf(EXEC_PREFIX); i >= 0; i = after.indexOf(EXEC_PREFIX, i + 1)) at.push(i);
  if (Number.isInteger(k) && k > 0 && at.length <= 12)
    for (let mask = 1; mask < 1 << at.length; mask++) {
      const picked = at.filter((_, i) => mask & (1 << i));
      if (picked.length !== k) continue;
      let rest = "";
      let from = 0;
      for (const p of picked) {
        rest += after.slice(from, p);
        from = p + EXEC_PREFIX.length;
      }
      if (rest + after.slice(from) !== before) continue;
      const out: [string, boolean][] = [];
      from = 0;
      for (const p of picked) {
        if (p > from) out.push([after.slice(from, p), false]);
        out.push([EXEC_PREFIX, true]);
        from = p + EXEC_PREFIX.length;
      }
      if (from < after.length) out.push([after.slice(from), false]);
      return out;
    }
  return [[after, false]];
}

/* ---------- Markup ---------- */
const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
/** Copy with its `backticked` names set as code. */
const inline = (s: string) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");
/** One JSON value as highlighted HTML; a string's text is escaped the way JSON writes it. */
const inner = (s: string) => esc(JSON.stringify(s).slice(1, -1));

/*
 * The command box sits inside the event's JSON string, and reads as one: a newline the agent's command holds is shown
 * as \n, as it travels on stdin, and `\n`, `\"` or `\\` typed in it stand for what JSON says they do. What JSON
 * wouldn't accept (a bare quote, a lone backslash) stands for itself, so typing a command as-is works. A paste is a
 * command, not JSON, so it goes in as JSON writes it (`fromPaste`).
 */
const CONTROL = /[\u0000-\u001f]/g;
/** Control characters, a newline among them, written as JSON escapes; everything else as it is. */
export const escapeControls = (s: string) => s.replace(CONTROL, (c) => JSON.stringify(c).slice(1, -1));
const ESCAPES: Record<string, string> = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
/** The command the box holds: its JSON escapes read, anything else as typed. */
export const fromBox = (s: string) => s.replace(/\\(["\\/bfnrt]|u[0-9a-fA-F]{4})/g, (_, e: string) => (e[0] === "u" ? String.fromCharCode(parseInt(e.slice(1), 16)) : (ESCAPES[e] ?? e)));
/** A command as the box shows it: as JSON writes it. */
export const toBox = (s: string) => JSON.stringify(s).slice(1, -1);
/**
 * What a paste puts in the box: the pasted command as JSON writes it, so a line continuation's backslash or a
 * `printf "\n"` means what it did. Text copied out of the box itself (`copied`) is box text already, and goes back as is.
 */
export const fromPaste = (text: string, copied = "") => (text === copied ? text : toBox(text));
/**
 * A command as a shell holds it, for the views outside the JSON: each control character, a newline among them, is a
 * glyph set apart from the text, so a real newline never reads like a typed `\n`.
 */
const CONTROL_NAME: Record<string, [glyph: string, name: string]> = { "\n": ["⏎", "newline"], "\t": ["⇥", "tab"], "\r": ["␍", "carriage return"] };
const shell = (s: string) =>
  esc(s).replace(CONTROL, (c) => {
    const [glyph, name] = CONTROL_NAME[c] ?? [String.fromCharCode(0x2400 + c.charCodeAt(0)), `control character ${c.charCodeAt(0)}`];
    return `<span class="xh-ctl" role="img" aria-label="${name}">${glyph}</span>`;
  });
function scalar(v: unknown) {
  if (typeof v === "string") return `<span class="tk-s">"${inner(v)}"</span>`;
  return `<span class="tk-n">${esc(String(v))}</span>`;
}
type Line = { depth: number; html: string; cls?: string; note?: string };
/** Pretty-prints an object one line per field, with a class and a margin note where `mark` gives one. */
function lines(v: Record<string, unknown>, mark: (path: string, value: unknown) => Partial<Line> & { value?: string }, depth = 0, path = "", out: Line[] = [], tail = "") {
  out.push({ depth, html: depth === 0 ? "{" : "" });
  const keys = Object.keys(v);
  keys.forEach((key, i) => {
    const p = path ? `${path}.${key}` : key;
    const value = v[key];
    const comma = i < keys.length - 1 ? "," : "";
    const k = `<span class="tk-k">"${inner(key)}"</span>: `;
    if (value && typeof value === "object") {
      out.push({ depth: depth + 1, html: `${k}{`, ...mark(p, value) });
      const sub: Line[] = [];
      lines(value as Record<string, unknown>, mark, depth + 1, p, sub, comma);
      out.push(...sub.slice(1));
    } else {
      const m = mark(p, value);
      out.push({ depth: depth + 1, html: `${k}${m.value ?? scalar(value)}${comma}`, cls: m.cls, note: m.note });
    }
  });
  out.push({ depth, html: `}${tail}` });
  return out;
}
const draw = (ls: Line[]) =>
  ls.map((l) => `<span class="xj-l${l.cls ? ` ${l.cls}` : ""}" style="--d:${l.depth}"><span class="xj-c">${l.html}</span>${l.note ? `<em class="xj-note">${esc(l.note)}</em>` : ""}</span>`).join("");

/** The event, with the command as a field the reader can edit. Rendered once per preset, so typing keeps focus. */
export function stdin(command: string, extra: Extra) {
  const ls = lines(event(command, extra), (p) => {
    if (p === "tool_name") return { cls: "read", note: "rch reads" };
    if (p === "tool_input.command")
      return {
        cls: "read cmd",
        note: "rch reads",
        value: `<span class="tk-s xh-q">"<textarea rows="1" cols="${Math.max(6, toBox(command).length)}" aria-label="The command the agent runs" spellcheck="false" autocomplete="off" autocapitalize="off" disabled>${esc(toBox(command))}</textarea>"</span>`,
      };
    if (p.startsWith("tool_input.")) return { cls: "carry", note: "carried over" };
    return p === "tool_input" ? {} : { cls: "quiet" };
  });
  return `<div class="xh-pane xh-in"><p class="xh-bar"><span class="micro">stdin</span><span>Claude Code → rch hook</span></p><pre class="xj"><code>${draw(ls)}</code></pre></div>`;
}

/** rch's side: what it prints, and what that makes Claude Code do. */
export function stdout(command: string, r: Reply) {
  let body: string;
  if (r.stdout) {
    const out = JSON.parse(r.stdout) as { hookSpecificOutput: { updatedInput: { command: string } } };
    const after = out.hookSpecificOutput.updatedInput.command;
    const ls = lines(out, (p) => {
      if (p === "hookSpecificOutput.updatedInput.command")
        return {
          cls: "changed",
          note: "rewritten",
          value: `<span class="tk-s">"${insertions(command, after)
            .map(([text, ins]) => (ins ? `<ins>${inner(text)}</ins>` : inner(text)))
            .join("")}"</span>`,
        };
      if (p === "hookSpecificOutput.permissionDecision") return { cls: "approve", note: "approves it" };
      if (p.startsWith("hookSpecificOutput.updatedInput.")) return { cls: "carry", note: "carried over" };
      return {};
    });
    const bytes = new TextEncoder().encode(`${r.stdout}\n`).length;
    body = `<pre class="xj"><code>${draw(ls)}</code></pre><div class="xh-raw"><p class="micro">The line as printed · ${bytes} bytes</p><pre tabindex="0"><code>${esc(r.stdout)}</code></pre></div>`;
  } else if (r.outcome === "unmodelled") {
    body = `<div class="xh-empty"><p class="xh-nothing">Not shown.</p><p>The command mentions RCH_REQUIRE_REMOTE. The installed hook checks each local step and may refuse the command.</p></div>`;
  } else {
    body = `<div class="xh-empty"><p class="xh-nothing">Nothing.</p><p>An empty stdout lets the command run exactly as the agent typed it.</p></div>`;
  }
  const err = r.stderr.length
    ? `<div class="xh-err"><p class="micro">stderr · with RCH_VISIBILITY=summary</p>${r.stderr.map((l) => `<code>${esc(l)}</code>`).join("")}</div>`
    : "";
  return `<div class="xh-pane xh-out ${r.stdout ? "has-line" : "is-empty"}"><p class="xh-bar"><span class="micro">stdout</span><span>rch hook → Claude Code</span></p>${body}${err}</div>`;
}

/** The verdict and the command Claude Code ends up running. */
export function verdict(command: string, r: Reply, why: string) {
  const sent = r.outcome === "rewrite" || r.outcome === "rewrite-ask";
  const unmodelled = r.outcome === "unmodelled";
  const after = runs(command, r);
  const c = r.classification;
  const decision =
    r.outcome === "rewrite"
      ? `<code class="xh-chip ok">"permissionDecision": "allow"</code>`
      : r.outcome === "rewrite-ask"
        ? `<code class="xh-chip ask">no permissionDecision</code>`
        : unmodelled
          ? `<code class="xh-chip">RCH_REQUIRE_REMOTE</code>`
          : `<code class="xh-chip">stdout empty</code>`;
  const kind = c?.is_compilation ? `<code class="xh-chip kind">${esc(c.kind ?? "")} · ${c.confidence.toFixed(2)}</code>` : "";
  const diff = sent
    ? `<p class="xh-was"><span aria-hidden="true">−</span><code>${shell(command)}</code><span class="sr">before</span></p><p class="xh-now"><span aria-hidden="true">+</span><code>${insertions(command, after)
        .map(([t, ins]) => (ins ? `<ins>${esc(t)}</ins>` : shell(t)))
        .join("")}</code><span class="sr">after</span></p>`
    : `<p class="xh-same"><code>${shell(command) || "&nbsp;"}</code><span>${unmodelled ? "not shown" : "as typed"}</span></p>`;
  return `<div class="xh-verdict ${sent ? "is-sent" : "is-local"}"><p class="xh-word">${sent ? "Rewritten for rch exec" : unmodelled ? "Not modelled here" : "Runs locally"}</p><p class="xh-chips">${decision}${kind}<span class="xh-reason">${esc(r.reason)}</span></p>${why ? `<p class="xh-why">${inline(why)}</p>` : ""}</div>
<div class="xh-runs"><p class="micro">${unmodelled ? "Input command" : "With default settings"}</p>${diff}</div>`;
}

/** The timing line under the answer; the page is built with it at its widest numbers (diagrams.ts timeLine). */
export const timingLine = (us: string, n: string, unit = "µs") => `Parsed, classified and answered in your browser in <b class="num">${us} ${unit}</b>, the mean of ${n} runs.`;

/** A mean time given in µs, as at most three digits and a unit, so it is never wider than the "000 µs" held for it. */
const took = (us: number): [string, string] =>
  us < 9.95 ? [us.toFixed(1), "µs"] : us < 999.5 ? [String(Math.round(us)), "µs"] : [(us / 1000).toFixed(us < 9950 ? 1 : 0), "ms"];

export const said = (r: Reply, command: string) =>
  r.outcome === "unmodelled"
    ? `Not modelled here: the command ${r.reason}.`
    : r.outcome === "allow"
      ? `Runs locally as typed: ${r.reason}.`
      : `Rewritten for rch exec${r.outcome === "rewrite-ask" ? ", your permission rules decide" : ", approved"}. ${runs(command, r)}.`;

/* ---------- In the page ---------- */
export default async function mount(root: HTMLElement) {
  const facts = JSON.parse(document.getElementById("facts")!.textContent!);
  const threshold: number = facts.confidenceThreshold;
  await ready();
  const top = root.querySelector<HTMLElement>("[data-verdict]")!;
  const left = root.querySelector<HTMLElement>("[data-in]")!;
  const right = root.querySelector<HTMLElement>("[data-reply]")!;
  const status = root.querySelector<HTMLElement>("[data-status]")!;
  const time = root.querySelector<HTMLElement>("[data-time]")!;
  const buttons = [...root.querySelectorAll<HTMLButtonElement>("[data-preset]")];
  let preset: Preset | undefined = PRESETS.find((p) => p.id === FIRST)!;
  let extra: Extra = preset.extra;
  let speak: ReturnType<typeof setTimeout> | undefined;

  const answer = (command: string, delay: number) => {
    // Browsers round performance.now(), so time a batch of calls for a few milliseconds and report the mean.
    let r!: Reply;
    let n = 0;
    const t0 = performance.now();
    do {
      r = reply(command, extra, threshold);
      n++;
    } while (performance.now() - t0 < 4 && n < 5000);
    const us = ((performance.now() - t0) * 1000) / n;
    if (preset && command === preset.command) {
      const wrong = disagrees(preset, r);
      if (wrong) console.warn(`exchange: ${wrong}`);
    }
    top.innerHTML = verdict(command, r, preset && command === preset.command ? preset.why : "");
    right.innerHTML = stdout(command, r);
    left.dataset.outcome = r.outcome;
    const [value, unit] = took(us);
    time.innerHTML = timingLine(value, n.toLocaleString("en-US"), unit);
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.preset === preset?.id && command === preset?.command));
    clearTimeout(speak);
    speak = setTimeout(() => (status.textContent = said(r, command)), delay);
  };
  // The command is one line that wraps inside the event; browsers without `field-sizing` get its height from script.
  let input!: HTMLTextAreaElement;
  /** The last text copied or cut out of the box, which a paste puts back as it was. */
  let copied = "";
  let queued = 0;
  const sized = CSS.supports("field-sizing", "content");
  const fit = () => {
    input.cols = Math.max(6, input.value.length);
    if (sized) return;
    input.style.height = "auto";
    input.style.height = `${input.scrollHeight}px`;
  };
  const wire = () => {
    input = left.querySelector("textarea")!;
    input.disabled = false;
    fit();
    input.addEventListener("keydown", (e) => e.key === "Enter" && e.preventDefault());
    // A paste goes in as JSON writes it (fromPaste). insertText keeps the box's undo history and sends `input`.
    const keep = () => (copied = input.value.slice(input.selectionStart, input.selectionEnd));
    input.addEventListener("copy", keep);
    input.addEventListener("cut", keep);
    input.addEventListener("paste", (e) => {
      const text = e.clipboardData?.getData("text/plain");
      if (!text) return;
      e.preventDefault();
      const put = fromPaste(text, copied);
      if (!document.execCommand("insertText", false, put)) {
        input.setRangeText(put, input.selectionStart, input.selectionEnd, "end");
        input.dispatchEvent(new Event("input"));
      }
    });
    input.addEventListener("input", () => {
      // A dropped newline stays in the command, shown as the \n it is on stdin; the caret stays where it was.
      if (/[\u0000-\u001f]/.test(input.value)) {
        const caret = escapeControls(input.value.slice(0, input.selectionEnd)).length;
        input.value = escapeControls(input.value);
        input.setSelectionRange(caret, caret);
      }
      fit();
      queued ||= requestAnimationFrame(() => {
        queued = 0;
        answer(fromBox(input.value), 600);
      });
    });
  };
  /** A new event: rebuilt around the command, because its fields change with the preset. */
  const load = (command: string, more: Extra, from?: Preset) => {
    preset = from;
    extra = more;
    left.innerHTML = stdin(command, extra);
    wire();
    answer(command, 0);
  };
  root.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-preset]");
    if (!b) return;
    const p = PRESETS.find((x) => x.id === b.dataset.preset)!;
    load(p.command, p.extra, p);
  });
  // The classifier above can hand its command over: it sets data-command and sends `rch:command`.
  root.addEventListener("rch:command", () => root.dataset.command !== undefined && load(root.dataset.command, {}));
  for (const b of buttons) b.disabled = false;
  wire();
  if (root.dataset.command !== undefined) load(root.dataset.command, {});
  else answer(fromBox(input.value), 0);
}
