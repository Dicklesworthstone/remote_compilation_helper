/**
 * The docs: the repository's own Markdown, rendered as it is. Links to other rendered docs stay on the site; links to
 * anything else go to the file on GitHub. Slugs match the paths rch's error catalog uses for its doc links.
 */
import MarkdownIt from "markdown-it";
import { readFileSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { repoRoot } from "./facts";
import { blob, escape, repo } from "./layout";
import { code, icon } from "./parts";

export interface Doc {
  slug: string;
  file: string;
  group: (typeof groups)[number];
  title: string;
  blurb: string;
}

export const DOCS: Doc[] = [
  { slug: "quickstart", file: "docs/QUICKSTART.md", group: "Start", title: "Quick start", blurb: "One worker, the daemon and the hook, from zero." },
  { slug: "worker-infrastructure", file: "docs/guides/worker-infrastructure.md", group: "Start", title: "What a worker is", blurb: "What machine you need, and where to get one." },
  { slug: "ssh", file: "docs/guides/ssh-setup.md", group: "Start", title: "SSH setup", blurb: "Keys, config entries and connection checks." },
  { slug: "workers", file: "docs/guides/workers.md", group: "Start", title: "Set up workers", blurb: "Requirements, workers.toml, toolchains and slots." },
  { slug: "verify", file: "docs/guides/verification.md", group: "Start", title: "Verify it works", blurb: "Prove a build really ran remotely." },
  { slug: "migration", file: "docs/guides/migration.md", group: "Start", title: "Moving to RCH", blurb: "From local builds to the fleet, step by step." },
  { slug: "config", file: "docs/guides/configuration.md", group: "Operate", title: "Configuration", blurb: "Files, layers, precedence and every setting." },
  { slug: "circuit-breaker", file: "docs/guides/circuit-breaker.md", group: "Operate", title: "Circuit breaker", blurb: "How flaky workers are skipped and brought back." },
  { slug: "monitoring", file: "docs/guides/monitoring.md", group: "Operate", title: "Monitoring", blurb: "Status commands, metrics and alerts." },
  { slug: "troubleshooting", file: "docs/TROUBLESHOOTING.md", group: "Operate", title: "Troubleshooting", blurb: "Symptoms, causes and fixes." },
  { slug: "reference", file: "README.md", group: "Reference", title: "Reference", blurb: "The README: every command, mode and contract." },
  { slug: "rabs", file: "docs/rabs-rch-worker-cache.md", group: "RABS", title: "RABS through RCH", blurb: "Turn on the verified rustc cache on each worker, one command at a time." },
  { slug: "rabs-trust", file: "docs/rabs-trust-model-v1.md", group: "RABS", title: "RABS trust model", blurb: "The one fleet RABS trusts, and why only the coordinator can commit a result." },
  { slug: "rabs-sampling", file: "docs/rabs-sprt-sampling.md", group: "RABS", title: "Verification floors", blurb: "The opt-in ladder that verifies fewer hits as clean evidence grows." },
];

/** GitHub's heading slugs, so links written against GitHub keep working here. */
export function slugify(text: string) {
  return text
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");
}

export interface Rendered {
  doc: Doc;
  html: string;
  toc: { level: number; id: string; text: string }[];
  /** When the file last changed in git. */
  date: string;
}

function source(doc: Doc) {
  let md = readFileSync(join(repoRoot, doc.file), "utf8");
  if (doc.file === "README.md") {
    // The README opens with images, an install banner and badges that the site already shows.
    const at = md.indexOf("\n## TL;DR");
    if (at < 0) throw new Error("docs: README no longer has a TL;DR section to start from");
    md = md.slice(at + 1);
  } else {
    // The page has its own title; drop the file's first-level heading.
    md = md.replace(/^\s*# .*\n/, "");
  }
  return md;
}

function lastChanged(file: string) {
  const p = Bun.spawnSync(["git", "-C", repoRoot, "log", "-1", "--format=%cs", "--", file], { stdout: "pipe" });
  return p.stdout.toString().trim() || "unknown";
}

/** A link's path in the repository, as GitHub reads it: from the root if it starts with "/", else from `from`'s folder. */
const inRepo = (path: string, from: string) => normalize(path.startsWith("/") ? path.slice(1) : join(dirname(from), path)).replace(/^\.\//, "");

/** Where a relative link in `from` should go on the site, or on GitHub. */
export function resolveLink(href: string, from: string) {
  if (/^[a-z]+:/i.test(href) || href.startsWith("#") || href.startsWith("//")) return href;
  const [path, hash] = href.split("#") as [string, string | undefined];
  if (!path) return href;
  const target = inRepo(path, from);
  const doc = DOCS.find((d) => d.file === target);
  if (doc) return `/docs/${doc.slug}/${hash ? `#${hash}` : ""}`;
  return `${blob(target)}${hash ? `#${hash}` : ""}`;
}

/** Where a relative image in `from` loads from: the file in the repository, as GitHub serves it raw. */
export function resolveImage(src: string, from: string) {
  if (/^[a-z]+:/i.test(src) || src.startsWith("//") || !src) return src;
  return `${repo}/raw/main/${inRepo(src, from)}`;
}

export function render(doc: Doc): Rendered {
  const md = new MarkdownIt({ html: false, linkify: true, typographer: false });
  const toc: Rendered["toc"] = [];
  const seen = new Map<string, number>();
  md.core.ruler.push("anchors", (state) => {
    const tokens = state.tokens;
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i]!;
      if (t.type !== "heading_open") continue;
      const inline = tokens[i + 1]!;
      const text = inline.children?.filter((c) => c.type === "text" || c.type === "code_inline").map((c) => c.content).join("") ?? inline.content;
      const base = slugify(text);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      const id = n ? `${base}-${n}` : base;
      t.attrSet("id", id);
      const level = Number(t.tag.slice(1));
      if (level <= 3) toc.push({ level, id, text });
    }
  });
  md.renderer.rules.heading_open = (tokens, i) => `<${tokens[i]!.tag} id="${tokens[i]!.attrGet("id")}">`;
  md.renderer.rules.heading_close = (tokens, i) => {
    const open = tokens[i - 2]!;
    return `<a class="anchor" href="#${open.attrGet("id")}" aria-label="Link to this section" data-pagefind-ignore>#</a></${tokens[i]!.tag}>`;
  };
  md.renderer.rules.fence = (tokens, i) => {
    const t = tokens[i]!;
    const lang = t.info.trim().split(/\s+/)[0] ?? "";
    return code(t.content.replace(/\n$/, ""), { lang: lang === "sh" || lang === "shell" ? "bash" : lang });
  };
  md.renderer.rules.code_block = (tokens, i) => code(tokens[i]!.content.replace(/\n$/, ""));
  md.renderer.rules.table_open = () => '<div class="tablewrap"><div class="tablescroll" tabindex="0"><table>';
  md.renderer.rules.table_close = () => "</table></div></div>";
  const link = md.renderer.rules.link_open ?? ((tokens, i, o, _e, self) => self.renderToken(tokens, i, o));
  md.renderer.rules.link_open = (tokens, i, o, e, self) => {
    const t = tokens[i]!;
    const href = resolveLink(String(t.attrGet("href") ?? ""), doc.file);
    t.attrSet("href", href);
    if (/^https?:/.test(href)) t.attrSet("rel", "noopener");
    return link(tokens, i, o, e, self);
  };
  const image = md.renderer.rules.image!;
  md.renderer.rules.image = (tokens, i, o, e, self) => {
    const t = tokens[i]!;
    t.attrSet("src", resolveImage(String(t.attrGet("src") ?? ""), doc.file));
    return image(tokens, i, o, e, self);
  };
  const html = md.render(source(doc));
  return { doc, html, toc, date: lastChanged(doc.file) };
}

/* ---------- Pages ---------- */

/** In the order DOCS lists them, so previous and next follow the rail. */
export const groups = ["Start", "Operate", "Reference", "RABS"] as const;

export function rail(current?: string) {
  return groups
    .map(
      (g) =>
        `<p class="micro">${g}</p><ul>${DOCS.filter((d) => d.group === g)
          .map((d) => `<li><a href="/docs/${d.slug}/"${d.slug === current ? ' aria-current="page"' : ""}>${escape(d.title)}</a></li>`)
          .join("")}</ul>`,
    )
    .join("");
}

export function page(r: Rendered) {
  const i = DOCS.indexOf(r.doc);
  const prev = DOCS[i - 1];
  const next = DOCS[i + 1];
  const toc = r.toc.filter((t) => t.level === 2);
  const onPage = toc.length > 2 ? `<nav class="onpage" aria-label="On this page"><p class="micro">On this page</p><ul>${toc.map((t) => `<li><a href="#${t.id}">${escape(t.text)}</a></li>`).join("")}</ul></nav>` : "";
  return `<div class="reader wrap"><nav class="rail" aria-label="Docs">${rail(r.doc.slug)}</nav><article class="reading" data-pagefind-body><header><p class="crumbs" data-pagefind-ignore><a href="/docs/">Docs</a> / ${r.doc.group}</p><h1 class="d3">${escape(r.doc.title)}</h1><p class="facts" data-pagefind-ignore>From <a href="${blob(r.doc.file)}"><code>${r.doc.file}</code></a> · <span class="nowrap">last changed ${r.date}</span> · <a href="${repo}/edit/main/${r.doc.file}">Suggest a change</a></p></header>${
    toc.length > 2
      ? `<details class="inline-toc" data-pagefind-ignore><summary>On this page <small>${toc.length} sections</small></summary><ul>${toc.map((t) => `<li><a href="#${t.id}">${escape(t.text)}</a></li>`).join("")}</ul></details>`
      : ""
  }<div class="prose">${r.html}</div><nav class="neighbors" aria-label="Previous and next" data-pagefind-ignore>${prev ? `<a href="/docs/${prev.slug}/"><small>${icon("left")}Previous</small>${escape(prev.title)}</a>` : "<span></span>"}${next ? `<a class="next" href="/docs/${next.slug}/"><small>Next${icon("right")}</small>${escape(next.title)}</a>` : ""}</nav></article>${onPage}</div>`;
}

export function library() {
  return `<div class="lib wrap"><header class="lib-head"><p class="kick"><span class="dot on" aria-hidden="true"></span>Docs</p><h1 class="d2">Run builds <em class="g">on your fleet</em>.</h1><p class="lede">Setup guides, operations, the full reference and the RABS cache, rendered from the Markdown in the repository. Press <kbd>/</kbd> to search all of it.</p></header>${groups
    .map(
      (g) =>
        `<section class="shelf" aria-labelledby="g-${g}"><h2 class="micro" id="g-${g}">${g}</h2><div class="cards">${DOCS.filter((d) => d.group === g)
          .map((d) => `<a class="card" href="/docs/${d.slug}/"><strong>${escape(d.title)}</strong><p>${escape(d.blurb)}</p><span class="micro asis">${d.file}</span></a>`)
          .join("")}</div></section>`,
    )
    .join("")}</div>`;
}

export const missing = `<div class="lib wrap"><header class="lib-head"><p class="kick"><span class="dot on" aria-hidden="true"></span>404</p><h1 class="d2">Not <em class="g">here</em>.</h1><p class="lede">That page doesn’t exist. Start from the home page or the docs.</p><div class="cta"><a class="btn go" href="/">Home</a><a class="btn" href="/docs/">Docs</a></div></header></div>`;
