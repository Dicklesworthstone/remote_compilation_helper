/**
 * The error catalog: every code `rch error explain` knows, from engine/pkg/catalog. That is rch-common's
 * errors/explain.rs compiled to WebAssembly (`lookup`, `render_human`, `list_all`, `known_categories`) over the
 * `RCH-E` error catalog, the `RCH-R` reliability codes and the `RCH-I` incident registry.
 *
 * The page shows all of them at once, grouped by category and coloured by namespace; a search over code, name and
 * words; and one code as a card, as the text `rch error explain CODE` prints, and as the JSON an agent gets with
 * `--json`. Build time renders the overview and the first preset with the same functions, so the figure reads in
 * full before any script runs, and src/engine.test.ts pins the counts and what each preset shows.
 */
import init, { categories, codes, explain } from "../../engine/pkg/catalog.js";

export type Namespace = "error" | "reliability" | "incident";
/** `CodeExplanation`, the `--json` wire shape. */
export interface Code {
  code: string;
  namespace: Namespace;
  name: string;
  category: string;
  description: string;
  remediation: string[];
  requires_restart?: boolean;
  doc_url?: string;
}
export interface Explained {
  explanation: Code | null;
  /** Exactly what `rch error explain CODE` prints. */
  human: string | null;
}

/** The engine's calls; the wasm must be initialized first (`ready()` in a page, `initSync` in Bun). */
export const lookup = (code: string): Explained => JSON.parse(explain(code));
export const catalog = (category = ""): Code[] => JSON.parse(codes(category));
export const categoryNames = (): string[] => JSON.parse(categories());

/** How `render_human` names each namespace, and the letter its codes carry. */
export const NS: Record<Namespace, { letter: string; range: string }> = {
  error: { letter: "E", range: "RCH-Ennn" },
  reliability: { letter: "R", range: "RCH-Rnnn" },
  incident: { letter: "I", range: "RCH-Innn" },
};
const BAND: Namespace[] = ["error", "reliability", "incident"];
/** The remediation a reliability code gives when its finding needs nothing done. */
export const ALL_CLEAR = "No action needed.";
export const calm = (c: Code) => c.remediation.length === 1 && c.remediation[0] === ALL_CLEAR;

/* ---------- The presets, and what the page says about each ---------- */
export interface Preset {
  code: string;
  label: string;
  group: "here" | "fleet";
  /** What the page claims about the code. Build time and the tests hold RCH to it. */
  expect: { name: string; namespace: Namespace; category: string };
}
export const GROUPS: [Preset["group"], string][] = [
  ["here", "When a build stays here"],
  ["fleet", "When a worker has trouble"],
];
export const PRESETS: Preset[] = [
  { code: "RCH-I010", label: "rchd isn’t running", group: "here", expect: { name: "DaemonSocketRefused", namespace: "incident", category: "daemon" } },
  { code: "RCH-I003", label: "No free slots", group: "here", expect: { name: "InsufficientSlots", namespace: "incident", category: "capacity" } },
  { code: "RCH-I011", label: "It ran here instead", group: "here", expect: { name: "LocalFallback", namespace: "incident", category: "fallback" } },
  { code: "RCH-I012", label: "Strict mode refused", group: "here", expect: { name: "ProofRefusal", namespace: "incident", category: "proof" } },
  { code: "RCH-E104", label: "SSH timed out", group: "fleet", expect: { name: "SshTimeout", namespace: "error", category: "network" } },
  { code: "RCH-E400", label: "rsync failed", group: "fleet", expect: { name: "TransferRsyncFailed", namespace: "error", category: "transfer" } },
  { code: "RCH-I007", label: "Wrong OS or arch", group: "fleet", expect: { name: "OsArchMismatch", namespace: "incident", category: "worker_binary" } },
  { code: "RCH-R101", label: "Disk pressure critical", group: "fleet", expect: { name: "WorkerDiskPressureCritical", namespace: "reliability", category: "disk_pressure" } },
];
export const FIRST = "RCH-I010";

/** What the page claims about a preset, checked against the engine: "" when they agree. */
export function disagrees(p: Preset, e: Explained) {
  const c = e.explanation;
  const got = c ? { name: c.name, namespace: c.namespace, category: c.category } : null;
  return JSON.stringify(got) === JSON.stringify(p.expect) ? "" : `${p.code}: rch now says ${JSON.stringify(got)}`;
}

/** Loads catalog.wasm once, from the address build.ts gives it. */
let loading: Promise<unknown> | undefined;
export function ready() {
  if (!loading) {
    const facts = JSON.parse(document.getElementById("facts")!.textContent!);
    loading = init({ module_or_path: facts.engine.packages.catalog.wasm });
  }
  return loading;
}

/* ---------- Grouping and search ---------- */
export interface Group {
  name: string;
  /** The namespace most of its codes are in, which places the group in the overview. */
  ns: Namespace;
  codes: Code[];
}
/** Categories in namespace bands (errors, reliability, incidents), each in code order; a group's own codes too. */
export function groups(all: Code[]): Group[] {
  const by = new Map<string, Code[]>();
  for (const c of all) by.set(c.category, [...(by.get(c.category) ?? []), c]);
  const order = (a: Code, b: Code) => BAND.indexOf(a.namespace) - BAND.indexOf(b.namespace) || a.code.localeCompare(b.code);
  return [...by]
    .map(([name, cs]) => {
      const n = (ns: Namespace) => cs.filter((c) => c.namespace === ns).length;
      const ns = BAND.reduce((best, x) => (n(x) > n(best) ? x : best), BAND[0]!);
      return { name, ns, codes: [...cs].sort(order) };
    })
    .sort((a, b) => BAND.indexOf(a.ns) - BAND.indexOf(b.ns) || a.codes.find((c) => c.namespace === a.ns)!.code.localeCompare(b.codes.find((c) => c.namespace === b.ns)!.code));
}

const haystack = (c: Code) => `${c.code} ${c.name} ${c.category} ${c.description} ${c.remediation.join(" ")}`.toLowerCase();
/** Codes whose code, name, category or words contain every term, best first: code, then name, then the rest. */
export function matches(all: Code[], query: string, category = "") {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const rank = (c: Code) => {
    const code = c.code.toLowerCase();
    const t = terms[0] ?? "";
    if (code === t || code === `rch-${t}`) return 0;
    if (code.includes(t)) return 1;
    if (c.name.toLowerCase().includes(t)) return 2;
    if (c.category.includes(t)) return 3;
    return c.description.toLowerCase().includes(t) ? 4 : 5;
  };
  return all
    .filter((c) => (!category || c.category === category) && terms.every((t) => haystack(c).includes(t)))
    .map((c) => [rank(c), c] as const)
    .sort((a, b) => a[0] - b[0] || a[1].code.localeCompare(b[1].code))
    .map(([, c]) => c);
}

/* ---------- Markup ---------- */
export const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
/** Catalog text with its `backticked` commands set as code. */
const inline = (s: string) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");
const nsClass = (ns: Namespace) => `ns-${NS[ns].letter.toLowerCase()}`;

const cell = (c: Code, selected: string) =>
  `<button type="button" class="ec-c ${nsClass(c.namespace)}${calm(c) ? " calm" : ""}${c.code === selected ? " on" : ""}" data-code="${c.code}" aria-label="${c.code} ${esc(c.name)}"${c.code === selected ? ' aria-current="true"' : ""} tabindex="${c.code === selected ? 0 : -1}"></button>`;

/** Every code, grouped by category: a chip per category, then a cell per code. */
export function overview(all: Code[], selected: string) {
  return groups(all)
    .map(
      (g, i) =>
        `<span class="ec-grp" data-group="${g.name}"><span class="ec-lead"><button type="button" class="ec-cat ${nsClass(g.ns)}" data-chip="${g.name}" aria-pressed="false" tabindex="${i === 0 ? 0 : -1}"><b>${g.name}</b><span class="num">${g.codes.length}</span></button>${cell(g.codes[0]!, selected)}</span>${g.codes
          .slice(1)
          .map((c) => cell(c, selected))
          .join("")}</span>`,
    )
    .join("");
}

/** The legend: each namespace's colour and count, and the all-clear codes. */
export function legend(all: Code[]) {
  const n = (ns: Namespace) => all.filter((c) => c.namespace === ns).length;
  return `<ul class="ec-legend" aria-label="Namespaces">${BAND.map((ns) => `<li class="${nsClass(ns)}"><i aria-hidden="true"></i><code>RCH-${NS[ns].letter}</code>${ns}<b class="num">${n(ns)}</b></li>`).join("")}<li class="calm"><i aria-hidden="true"></i>no action needed<b class="num">${all.filter(calm).length}</b></li></ul>`;
}

/** The overview's caption: the whole list, or what the filter leaves. */
export function readout(all: Code[], shown: number, query: string, category: string) {
  const cats = new Set(all.map((c) => c.category)).size;
  if (!query.trim() && !category) return `<span class="ec-cli"><code>rch error list</code></span><span><b class="num">${all.length}</b> known codes in <b class="num">${cats}</b> categories</span>`;
  const what = [query.trim() ? `match <q>${esc(query.trim())}</q>` : "", category ? `in <code>${esc(category)}</code>` : ""].filter(Boolean).join(" ");
  return `<span><b class="num">${shown}</b> of ${all.length} ${what}</span><button type="button" class="ec-clear" data-clear>Show all</button>`;
}

/** One code as a card: what it is, and what to do about it. */
export function card(c: Code, docs: Record<string, string>) {
  // A reliability code's description is its one remediation step; the card says it once.
  const same = c.remediation.length === 1 && c.remediation[0] === c.description;
  const slug = c.doc_url?.match(/^https:\/\/rch\.dev\/docs\/([\w-]+)$/)?.[1];
  const doc = slug && docs[slug] ? `<a class="ec-doc" href="/docs/${slug}/">${esc(docs[slug]!)}<span aria-hidden="true"> →</span></a>` : "";
  const facts = [
    ["category", `<code>${esc(c.category)}</code>`],
    ["namespace", `<code>${c.namespace}</code>`],
    ...(c.requires_restart === undefined ? [] : [["requires_restart", `<code class="${c.requires_restart ? "yes" : "no"}">${c.requires_restart}</code>`]]),
  ];
  return `<div class="ec-card ${nsClass(c.namespace)}${calm(c) ? " calm" : ""}"><div class="ec-id"><p class="ec-code">${c.code}</p><p class="ec-name">${esc(c.name)}</p></div>
<dl class="ec-facts">${facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>
${same ? "" : `<p class="ec-desc">${inline(c.description)}</p>`}<p class="micro ec-todo">What to do · ${c.remediation.length} step${c.remediation.length === 1 ? "" : "s"}</p>
<ol class="ec-steps">${c.remediation.map((s, i) => `<li><span class="num" aria-hidden="true">${i + 1}</span><span>${inline(s)}</span></li>`).join("")}</ol>${doc ? `<p class="ec-docs"><span class="micro">Guide</span>${doc}</p>` : ""}</div>`;
}

/** `rch error explain CODE --json`: the answer inside rch's `ApiResponse` envelope, in its field order. */
export const envelope = (c: Code, apiVersion: string, timestamp: number) => ({ api_version: apiVersion, timestamp, command: "error.explain", success: true, data: c });

/** A JSON value as highlighted HTML whose text is exactly `JSON.stringify(v, null, 2)`, as serde_json's pretty printer writes it. */
export function json(v: unknown, indent = ""): string {
  if (v === null || typeof v === "number" || typeof v === "boolean") return `<span class="tk-n">${String(v)}</span>`;
  if (typeof v === "string") return `<span class="tk-s">${esc(JSON.stringify(v))}</span>`;
  const next = `${indent}  `;
  if (Array.isArray(v)) return v.length ? `[\n${v.map((x) => next + json(x, next)).join(",\n")}\n${indent}]` : "[]";
  const entries = Object.entries(v as Record<string, unknown>).filter(([, x]) => x !== undefined);
  return entries.length ? `{\n${entries.map(([k, x]) => `${next}<span class="tk-k">${esc(JSON.stringify(k))}</span>: ${json(x, next)}`).join(",\n")}\n${indent}}` : "{}";
}

/** The text `rch error explain` prints, with its labels picked out. */
function human(text: string) {
  return text
    .replace(/\n$/, "")
    .split("\n")
    .map((line, i) => {
      if (i === 0) {
        const m = line.match(/^(\S+)(\s+)(.*)$/);
        return m ? `<b class="ec-hc">${esc(m[1]!)}</b>${m[2]}<b class="ec-hn">${esc(m[3]!)}</b>` : esc(line);
      }
      return esc(line)
        .replace(/^(Category:|Requires restart:|Description:|Remediation:|Reference:)/, '<span class="tk-k">$1</span>')
        .replace(/(Namespace:)/, '<span class="tk-k">$1</span>');
    })
    .join("\n");
}

/** The terminal: the command, and what it prints as text or as JSON. */
export function terminal(e: Explained, mode: "text" | "json", apiVersion: string, timestamp: number) {
  const c = e.explanation!;
  const body = mode === "json" ? json(envelope(c, apiVersion, timestamp)) : human(e.human!);
  return `<p class="ec-cmd"><span aria-hidden="true">$ </span><code>rch error explain ${c.code}${mode === "json" ? " --json" : ""}</code></p><pre class="ec-out ${nsClass(c.namespace)}" tabindex="0" aria-label="${mode === "json" ? "JSON output" : "Text output"}"><code>${body}</code></pre>`;
}

/** The timing line under the answer; the page is built with it at its widest numbers (diagrams.ts timeLine). */
export const timingLine = (us: string, n: string, unit = "µs") => `Looked up and printed by RCH’s own explainer in your browser in <b class="num">${us} ${unit}</b>, the mean of ${n} lookups.`;

/** A mean time given in µs, as at most three digits and a unit, so it is never wider than the "000 µs" held for it. */
const took = (us: number): [string, string] =>
  us < 9.95 ? [us.toFixed(1), "µs"] : us < 999.5 ? [String(Math.round(us)), "µs"] : [(us / 1000).toFixed(us < 9950 ? 1 : 0), "ms"];

/** One sentence for screen readers. */
export const said = (c: Code) => `${c.code}, ${c.name}, ${c.category}. ${c.remediation.length} ${c.remediation.length === 1 ? "step" : "steps"}: ${c.remediation.join(" ")}`;

/* ---------- In the page ---------- */
export default async function mount(root: HTMLElement) {
  await ready();
  const $ = <T extends HTMLElement>(sel: string) => root.querySelector<T>(sel)!;
  const frame = $<HTMLElement>("[data-api]");
  const api = frame.dataset.api!;
  const docs: Record<string, string> = JSON.parse(frame.dataset.docs ?? "{}");
  const all = catalog();
  const input = $<HTMLInputElement>("[data-search]");
  // The drop-down: the listbox holds only the matches; the line under it says what's left out, or why there are none.
  const list = $<HTMLElement>("[data-list]");
  const box = list.querySelector<HTMLElement>("[role=listbox]")!;
  const more = list.querySelector<HTMLElement>("[data-more]")!;
  const map = $<HTMLElement>("[data-map]");
  const read = $<HTMLElement>("[data-readout]");
  const cardOut = $<HTMLElement>("[data-card]");
  const termOut = $<HTMLElement>("[data-term]");
  const status = $<HTMLElement>("[data-status]");
  const time = $<HTMLElement>("[data-time]");
  const presets = [...root.querySelectorAll<HTMLButtonElement>("[data-preset]")];
  const cells = [...map.querySelectorAll<HTMLButtonElement>(".ec-c")];
  const chips = [...map.querySelectorAll<HTMLButtonElement>("[data-chip]")];
  const groupEls = [...map.querySelectorAll<HTMLElement>("[data-group]")];
  const modes = [...root.querySelectorAll<HTMLButtonElement>('[data-seg="ec-mode"] button')];
  const order = groups(all).flatMap((g) => g.codes.map((c) => c.code));
  if (cells.map((c) => c.dataset.code).join() !== order.join()) console.warn("catalog: the page's overview no longer matches rch error list");

  let current = lookup(map.querySelector<HTMLElement>(".ec-c.on")?.dataset.code ?? FIRST);
  let mode: "text" | "json" = "text";
  let query = "";
  let category = "";
  let shown = all;
  let active = -1;
  let speak: ReturnType<typeof setTimeout> | undefined;
  const announce = (text: string, delay = 0) => {
    clearTimeout(speak);
    speak = setTimeout(() => (status.textContent = text), delay);
  };

  const paintTerm = () => (termOut.innerHTML = terminal(current, mode, api, Math.floor(Date.now() / 1000)));
  const select = (code: string, speakIt = true) => {
    // Browsers round performance.now(), so time a batch of lookups for a few milliseconds and report the mean.
    let e!: Explained;
    let n = 0;
    const t0 = performance.now();
    do {
      e = lookup(code);
      n++;
    } while (performance.now() - t0 < 3 && n < 2000);
    const us = ((performance.now() - t0) * 1000) / n;
    if (!e.explanation) return;
    current = e;
    const c = e.explanation;
    cardOut.innerHTML = card(c, docs);
    paintTerm();
    for (const el of cells) {
      const on = el.dataset.code === c.code;
      el.classList.toggle("on", on);
      if (on) el.setAttribute("aria-current", "true");
      else el.removeAttribute("aria-current");
      el.tabIndex = on ? 0 : -1;
    }
    for (const b of presets) b.setAttribute("aria-pressed", String(b.dataset.preset === c.code));
    const [value, unit] = took(us);
    time.innerHTML = timingLine(value, n.toLocaleString("en-US"), unit);
    const p = presets.length && PRESETS.find((x) => x.code === c.code);
    if (p) {
      const wrong = disagrees(p, e);
      if (wrong) console.warn(`catalog: ${wrong}`);
    }
    if (speakIt) announce(said(c));
  };

  /* The filter: the search box and the category chips dim every code they leave out. */
  const filter = () => {
    shown = matches(all, query, category);
    const hit = new Set(shown.map((c) => c.code));
    const on = !!(query.trim() || category);
    map.classList.toggle("is-filtered", on);
    for (const el of cells) el.classList.toggle("hit", hit.has(el.dataset.code!));
    for (const g of groupEls) g.classList.toggle("none", on && !shown.some((c) => c.category === g.dataset.group));
    for (const ch of chips) ch.setAttribute("aria-pressed", String(ch.dataset.chip === category));
    read.innerHTML = readout(all, shown.length, query, category);
  };
  // Closed by a pick or by Escape, the list stays closed until the reader types again or presses an arrow.
  let shut = false;
  const open = () => document.activeElement === input && query.trim() !== "" && !shut;
  const option = (i: number) => box.querySelectorAll<HTMLElement>("[role=option]")[i];
  const LIMIT = 60;
  const paintList = () => {
    const isOpen = open();
    input.setAttribute("aria-expanded", String(isOpen));
    list.hidden = !isOpen;
    if (!isOpen) {
      active = -1;
      input.removeAttribute("aria-activedescendant");
      return;
    }
    box.innerHTML = shown
      .slice(0, LIMIT)
      .map((c, i) => `<li role="option" id="ec-o-${c.code}" data-code="${c.code}" class="${nsClass(c.namespace)}" aria-selected="${i === active}"><b>${c.code}</b><span>${esc(c.name)}</span><small>${esc(c.category)}</small></li>`)
      .join("");
    box.hidden = !shown.length;
    more.textContent = !shown.length ? "No code matches. Try a code such as E104, or a word such as timeout." : shown.length > LIMIT ? `and ${shown.length - LIMIT} more: add a word to narrow it` : "";
    more.hidden = !more.textContent;
  };
  const move = (to: number) => {
    const n = Math.min(shown.length, LIMIT);
    if (!n) return;
    active = (to + n) % n;
    box.querySelectorAll("[role=option]").forEach((o, i) => o.setAttribute("aria-selected", String(i === active)));
    const o = option(active)!;
    input.setAttribute("aria-activedescendant", o.id);
    // Keep the active option in view inside the list without scrolling the page.
    if (o.offsetTop < list.scrollTop) list.scrollTop = o.offsetTop;
    else if (o.offsetTop + o.offsetHeight > list.scrollTop + list.clientHeight) list.scrollTop = o.offsetTop + o.offsetHeight - list.clientHeight;
  };
  const pickFromList = (code: string) => {
    shut = true;
    paintList();
    select(code);
  };
  const clear = () => {
    query = "";
    category = "";
    input.value = "";
    filter();
    paintList();
  };

  input.addEventListener("input", () => {
    query = input.value;
    active = -1;
    shut = false;
    filter();
    paintList();
    announce(query.trim() ? `${shown.length} ${shown.length === 1 ? "code matches" : "codes match"}.` : `All ${all.length} codes.`, 700);
  });
  input.addEventListener("focus", paintList);
  input.addEventListener("blur", () => {
    list.hidden = true;
    input.setAttribute("aria-expanded", "false");
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      if (!query.trim()) return;
      e.preventDefault();
      if (list.hidden) {
        shut = false;
        paintList();
      }
      move(active < 0 ? (e.key === "ArrowDown" ? 0 : -1) : active + (e.key === "ArrowDown" ? 1 : -1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      const c = shown[Math.max(0, active)];
      if (c && query.trim()) pickFromList(c.code);
    } else if (e.key === "Escape") {
      if (!list.hidden) {
        shut = true;
        paintList();
      } else if (query) {
        clear();
        announce(`All ${all.length} codes.`);
      }
    }
  });
  // Options keep focus in the box: pressing one must not blur it before the click lands.
  list.addEventListener("mousedown", (e) => e.preventDefault());
  list.addEventListener("click", (e) => {
    const o = (e.target as HTMLElement).closest<HTMLElement>("[role=option]");
    if (o) pickFromList(o.dataset.code!);
  });

  /* The overview: hover or focus a code to read it here; arrow keys move along the codes and the chips. */
  const caption = (c: Code | undefined) =>
    (read.innerHTML = c
      ? `<span class="ec-peek ${nsClass(c.namespace)}"><b>${c.code}</b> ${esc(c.name)} <small>${esc(c.category)}</small></span>${query.trim() || category ? `<button type="button" class="ec-clear" data-clear>Show all</button>` : ""}`
      : readout(all, shown.length, query, category));
  const byCode = new Map(all.map((c) => [c.code, c]));
  // Hover is for a mouse; a tap selects instead, and a touch has no pointerleave to put the caption back.
  map.addEventListener("pointerover", (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>(".ec-c");
    if (el && e.pointerType === "mouse") caption(byCode.get(el.dataset.code!));
  });
  map.addEventListener("pointerleave", (e) => e.pointerType === "mouse" && caption(undefined));
  // Keyboard focus reads the code out; a tap's focus must not touch the page between press and release.
  // Focus is followed as it arrives, because an element that has lost it no longer matches :focus-visible.
  let peeking = false;
  map.addEventListener("focusin", (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>(".ec-c");
    peeking = !!el?.matches(":focus-visible");
    if (peeking) caption(byCode.get(el!.dataset.code!));
  });
  map.addEventListener("focusout", (e) => {
    // Moving on to another code captions that one; leaving the codes puts the caption back.
    if (peeking && !(e.relatedTarget as HTMLElement | null)?.closest?.(".ec-c")) {
      peeking = false;
      caption(undefined);
    }
  });
  const rove = (set: HTMLButtonElement[], from: HTMLButtonElement, key: string, usable: (b: HTMLButtonElement) => boolean) => {
    const pool = set.filter((b) => b === from || usable(b));
    const at = pool.indexOf(from);
    const to = key === "Home" ? 0 : key === "End" ? pool.length - 1 : at + (key === "ArrowRight" || key === "ArrowDown" ? 1 : -1);
    const next = pool[Math.max(0, Math.min(pool.length - 1, to))];
    if (!next || next === from) return;
    from.tabIndex = -1;
    next.tabIndex = 0;
    next.focus();
  };
  map.addEventListener("keydown", (e) => {
    if (!["ArrowRight", "ArrowLeft", "ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    const el = e.target as HTMLButtonElement;
    if (el.classList.contains("ec-c")) {
      e.preventDefault();
      rove(cells, el, e.key, (b) => !map.classList.contains("is-filtered") || b.classList.contains("hit"));
    } else if (el.dataset.chip) {
      e.preventDefault();
      rove(chips, el, e.key, () => true);
    }
  });

  root.addEventListener("click", (e) => {
    const t = e.target as HTMLElement;
    const p = t.closest<HTMLButtonElement>("[data-preset]");
    if (p) {
      if (query || category) clear();
      return select(p.dataset.preset!);
    }
    const el = t.closest<HTMLButtonElement>(".ec-c");
    if (el) {
      select(el.dataset.code!);
      // The caption over the overview names what was picked: on a phone the card sits above, out of sight.
      return caption(byCode.get(el.dataset.code!));
    }
    const chip = t.closest<HTMLButtonElement>("[data-chip]");
    if (chip) {
      category = category === chip.dataset.chip ? "" : chip.dataset.chip!;
      for (const ch of chips) ch.tabIndex = ch === chip ? 0 : -1;
      filter();
      const c = current.explanation;
      if (category && shown.length && !shown.some((x) => x.code === c?.code)) select(shown[0]!.code, false);
      announce(category ? `${category}: ${shown.length} ${shown.length === 1 ? "code" : "codes"}, showing ${current.explanation!.code}.` : `All ${all.length} codes.`);
      return;
    }
    if (t.closest("[data-clear]")) {
      // The caption is rewritten without the button; a keyboard's focus moves on to the search box, not to the page.
      const keyboard = read.contains(document.activeElement) && document.activeElement!.matches(":focus-visible");
      clear();
      if (keyboard) input.focus();
      announce(`All ${all.length} codes.`);
      return;
    }
    const m = t.closest<HTMLButtonElement>('[data-seg="ec-mode"] button');
    if (m) {
      mode = m.dataset.v as "text" | "json";
      for (const b of modes) b.setAttribute("aria-pressed", String(b === m));
      paintTerm();
      announce(mode === "json" ? "Showing the JSON an agent gets." : "Showing the text rch error explain prints.");
    }
  });

  for (const el of [input, ...presets, ...cells, ...chips, ...modes]) el.disabled = false;
  // The first code is already on the page from the build; this lookup times it here.
  select(current.explanation!.code, false);
}
