/** Small HTML builders shared by the home page and the docs. All text passes through `escape`. */

const esc = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

const ICONS = {
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/>',
  down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  right: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  left: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
  out: '<path d="M8 6h10v10M18 6 6 18"/>',
  pause: '<path d="M9 5v14M15 5v14"/>',
  play: '<path d="M8 5.5v13l10.5-6.5z"/>',
  menu: '<path d="M4 8h16M4 16h16"/>',
  copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="2.4"/><path d="M15.5 8.5V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7.5a2 2 0 0 0 2 2h2.5"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  cross: '<path d="M6 6l12 12M18 6 6 18"/>',
  dash: '<path d="M6.5 12h11"/>',
  star: '<path d="m12 3.6 2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/>',
  book: '<path d="M4 5a2 2 0 0 1 2-2h13v15H6a2 2 0 0 0-2 2zM4 19a2 2 0 0 0 2 2h13v-3"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.6"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15h4.5"/>',
  storm: '<path d="M7 17.5a4.5 4.5 0 1 1 1.2-8.8A6 6 0 0 1 19.7 11 3.5 3.5 0 0 1 18 17.5"/><path d="m12.5 13-2 3.5h3l-2 3.5"/>',
  hook: '<path d="M8 3v9a4 4 0 0 0 8 0V9"/><path d="m13 11.5 3-3 3 3"/>',
  fleet: '<rect x="3.5" y="4" width="17" height="4.6" rx="1.4"/><rect x="3.5" y="9.7" width="17" height="4.6" rx="1.4"/><rect x="3.5" y="15.4" width="17" height="4.6" rx="1.4"/><path d="M7 6.3h.01M7 12h.01M7 17.7h.01"/>',
  trip: '<path d="M4 8h13l-3-3M20 16H7l3 3"/>',
  shield: '<path d="M12 3 5 6v5.5c0 4.4 3 8 7 9.5 4-1.5 7-5.1 7-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  agent: '<rect x="4" y="7" width="16" height="12" rx="3"/><path d="M12 7V4M9 12.5h.01M15 12.5h.01M9.5 16h5"/>',
  gauge: '<path d="M4.5 17a8 8 0 1 1 15 0"/><path d="m12 13 3.5-4"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
  hub: '<circle cx="12" cy="12" r="2.8"/><circle cx="5" cy="5.5" r="1.9"/><circle cx="19" cy="5.5" r="1.9"/><circle cx="12" cy="20.2" r="1.9"/><path d="m6.5 7 3.4 3.1M17.5 7l-3.4 3.1M12 14.8v3.5"/>',
  cache: '<ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v6c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6"/><path d="M4.5 12v6c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-6"/>',
} as const;
export type Icon = keyof typeof ICONS;

export const icon = (name: Icon) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]}</svg>`;

/** A heading with one phrase picked out: `Run builds *elsewhere*.` */
export const title = (s: string) => esc(s).replace(/\*(.+?)\*/g, '<em class="g">$1</em>');

/** Inline copy: `code`, **bold** and [links](url). The text is ours, and is escaped all the same. */
export const copy = (s: string) =>
  esc(s)
    .replace(/`(.+?)`/g, "<code>$1</code>")
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\[(.+?)\]\((.+?)\)/g, (_, text, to) => `<a class="txt" href="${to}">${text}</a>`);

/** Paragraphs from a list of copy strings. */
export const paras = (...ps: string[]) => ps.map((p) => `<p>${copy(p)}</p>`).join("");

export interface Chapter {
  id: string;
  number: string;
  label: string;
  short: string;
  icon: Icon;
  colour: string;
  title: string;
  thesis: string;
  /** The sections the opener links to: [element id, label]. */
  index: [id: string, label: string][];
}

/** A chapter's opening band: kicker, title, a short lede, chips to its sections, and its number drawn large in outline. */
export const chapterOpen = (c: Chapter) => `
<div class="chapter" data-chapter="${c.id}" style="--chapter:${c.colour}">
<section class="opener" aria-labelledby="${c.id}-title"><div class="wrap" id="${c.id}"><span class="opener-num" aria-hidden="true">${c.number}</span><div class="reveal">
<p class="kick"><span class="dot on" aria-hidden="true"></span><span class="num">${c.number}</span>${esc(c.label)}</p>
<h2 class="d2" id="${c.id}-title">${title(c.title)}</h2><p class="lede">${copy(c.thesis)}</p>
<ul class="opener-index" aria-label="In this chapter">${c.index.map(([id, label]) => `<li><a href="#${id}">${esc(label)}${icon("down")}</a></li>`).join("")}</ul></div></div></section>`;
export const chapterClose = "</div>";

export function section(o: {
  id: string;
  eyebrow: string;
  title: string;
  kicker?: string;
  more?: [text: string, href: string];
  body: string;
}) {
  const more = o.more ? `<a class="more" href="${o.more[1]}">${esc(o.more[0])}${icon("right")}</a>` : "";
  return `<section class="sec" id="${o.id}" aria-labelledby="${o.id}-title"><div class="wrap"><div class="sec-head reveal"><div><p class="kick small"><span class="dot on" aria-hidden="true"></span>${esc(o.eyebrow)}</p><h3 class="d3" id="${o.id}-title">${title(o.title)}</h3>${o.kicker ? `<p class="kicker">${copy(o.kicker)}</p>` : ""}</div>${more}</div><div class="sec-body">${o.body}</div></div></section>`;
}

/** The small tag on a figure: whether it runs, and on what. */
export type Kind = "live" | "rch" | "rabs" | "example" | "measured" | "captured" | "source" | "record";
const KIND: Record<Kind, string> = {
  live: "Interactive",
  rch: "Runs RCH’s Rust in your browser",
  rabs: "Runs RABS’s Rust in your browser",
  example: "Worked example",
  measured: "Measured",
  captured: "Captured from a real run",
  source: "Numbers from RCH’s source",
  record: "On record in RCH’s source",
};

/** A figure: one line that says what to do with it, the thing itself, and a footnote where one helps. */
export function figure(o: { name: string; todo: string; kinds?: Kind[]; note?: string; body: string; className?: string; still?: boolean }) {
  return `<figure class="fig reveal ${o.className ?? ""}" id="fig-${o.name}"${o.still ? "" : ` data-fig="${o.name}"`}>
<header class="fig-head"><p class="todo">${esc(o.todo)}</p>${(o.kinds ?? []).map((k) => `<span class="tagged ${k}">${KIND[k]}</span>`).join("")}</header>
<div class="fig-body">${o.body}</div>${o.note ? `<figcaption class="fig-foot">${copy(o.note)}</figcaption>` : ""}</figure>`;
}

export const seg = (name: string, label: string, options: [value: string, text: string][], on: string) =>
  `<div class="seg" role="group" aria-label="${esc(label)}" data-seg="${name}">${options
    .map(([v, text]) => `<button type="button" data-v="${v}" aria-pressed="${v === on}">${esc(text)}</button>`)
    .join("")}</div>`;

/**
 * A slider. Its name comes from the visible label; `aria-valuetext` carries the readout, which scripts keep current.
 * `autocomplete="off"` keeps the browser from restoring an old position on Back, under a readout written for this one.
 */
export const range = (name: string, label: string, min: number, max: number, step: number, value: number, shown: string, spoken = shown) =>
  `<div class="range" data-range="${name}"><span><b id="range-${name}">${esc(label)}</b><output aria-hidden="true">${esc(shown)}</output></span><input type="range" autocomplete="off" aria-labelledby="range-${name}" aria-valuetext="${esc(spoken)}" min="${min}" max="${max}" step="${step}" value="${value}" style="--p:${((value - min) / (max - min)) * 100}%"></div>`;

export const toggle = (name: string, label: string, on = false) =>
  `<button type="button" class="toggle" data-toggle="${name}" aria-pressed="${on}"><i aria-hidden="true"></i>${esc(label)}</button>`;

/* ---------- Code ---------- */

/** A light tokenizer for the shell, TOML and JSON the site shows: comments, strings, flags and numbers. */
export function highlight(src: string, lang = "") {
  const out: string[] = [];
  const rules: [RegExp, string][] = [
    [/^#[^\n]*/, "tk-c"],
    [/^\/\/[^\n]*/, "tk-c"],
    [/^"(?:[^"\\\n]|\\.)*"/, "tk-s"],
    [/^'[^'\n]*'/, "tk-s"],
    [/^--?[A-Za-z][\w-]*/, "tk-k"],
    // A number stands alone: the digits in id_ed25519, worker1, x86_64 or 2.1.37 are part of a name or a version.
    [/^\d+(?:\.\d+)?(?![\w.])/, "tk-n"],
    [/^(?:true|false|null)\b/, "tk-n"],
  ];
  const comments = lang !== "json";
  let i = 0;
  let plain = "";
  const flush = () => {
    if (plain) out.push(esc(plain));
    plain = "";
  };
  outer: while (i < src.length) {
    const rest = src.slice(i);
    const atWordStart = i === 0 || /[\s(=[{,:]/.test(src[i - 1]!);
    // `rest` starts mid-text, so a match can't see the character before it; this is what \b would have checked. A `-`,
    // `/` or `.` right after a letter or digit is inside a name, a path or a version (rch-worker-1, /data/2024, v2.1);
    // after a space, as in `= -1`, it isn't.
    const before = src[i - 1] ?? "";
    const afterWord = /\w/.test(before) || (/[-/.]/.test(before) && /\w/.test(src[i - 2] ?? ""));
    for (const [re, cls] of rules) {
      if (cls === "tk-c" && (!comments || !atWordStart)) continue;
      if (cls === "tk-k" && !atWordStart) continue;
      if (cls === "tk-n" && afterWord) continue;
      const m = rest.match(re);
      if (m) {
        flush();
        out.push(`<span class="${cls}">${esc(m[0])}</span>`);
        i += m[0].length;
        continue outer;
      }
    }
    plain += src[i];
    i++;
  }
  flush();
  return out.join("");
}

/** A code block with a copy button. `prompt` marks the lines a reader would type. */
export const code = (src: string, o: { lang?: string; label?: string; prompt?: boolean } = {}) =>
  `<div class="code${o.prompt ? " prompt" : ""}"><div class="code-bar" data-pagefind-ignore><span class="code-label">${esc(o.label ?? o.lang ?? "")}</span><button type="button" class="copy" data-copy="${esc(src)}" aria-label="Copy${o.label ? `: ${esc(o.label)}` : ""}">${icon("copy")}<span>Copy</span></button></div><pre tabindex="0"><code${o.lang ? ` data-lang="${esc(o.lang)}"` : ""}>${highlight(src, o.lang)}</code></pre></div>`;
