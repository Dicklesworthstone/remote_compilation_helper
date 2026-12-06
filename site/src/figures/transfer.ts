/**
 * Which files of a project leave your machine. The patterns are rch's `default_excludes()`, read by the build; matching
 * follows rsync's exclude rules: a pattern without a slash matches a name at any depth, a trailing slash matches only
 * directories, and a pattern with an inner slash matches the end of the path.
 */
export interface Entry {
  path: string;
  dir?: boolean;
  /** Why a file that is sent matters, or what is inside a skipped directory. */
  note?: string;
}

/** A demo project. */
export const tree: Entry[] = [
  { path: "Cargo.toml" },
  { path: "Cargo.lock" },
  { path: "src", dir: true },
  { path: "src/main.rs" },
  { path: "src/routes.rs" },
  { path: "tests", dir: true },
  { path: "tests/api.rs" },
  { path: "fixtures", dir: true },
  { path: "fixtures/id_ed25519" },
  { path: "fixtures/id_ed25519.pub", note: "Public halves are not secret, and some builds read them." },
  { path: "scratch", dir: true },
  { path: "scratch/schema.sql", note: "Not excluded: folders like scratch/ and data/ can hold build inputs." },
  { path: ".cargo", dir: true },
  { path: ".cargo/config.toml", note: "Project Cargo configuration travels with the source." },
  { path: ".cargo/credentials.toml" },
  { path: ".env" },
  { path: ".env.local" },
  { path: ".npmrc" },
  { path: "deploy.pem" },
  { path: "target", dir: true, note: "Built on the worker, then the selected outputs come back into it." },
  { path: ".git", dir: true, note: "Large, and a partial copy isn’t reliable for build scripts anyway." },
  { path: "node_modules", dir: true, note: "Installed on the worker when a Bun or TypeScript build needs it." },
  { path: ".beads", dir: true, note: "Agent and issue-tracker state, not build input." },
];

function glob(p: string) {
  const re = p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]");
  return new RegExp(`^${re}$`);
}

/** The first pattern that excludes `entry`, if any. */
export function excludedBy(entry: Entry, patterns: string[]) {
  const parts = entry.path.split("/");
  for (const raw of patterns) {
    const dirOnly = raw.endsWith("/");
    const p = dirOnly ? raw.slice(0, -1) : raw;
    // A file inside an excluded directory is never visited.
    for (let i = 0; i < parts.length; i++) {
      const isDir = i < parts.length - 1 || !!entry.dir;
      if (dirOnly && !isDir) continue;
      const upto = parts.slice(0, i + 1);
      const hit = p.includes("/")
        ? (() => {
            const n = p.split("/").length;
            return upto.length >= n && glob(p).test(upto.slice(-n).join("/"));
          })()
        : glob(p).test(upto.at(-1)!);
      if (hit) return raw;
    }
  }
  return undefined;
}

export type Fate = "sent" | "skipped" | "secret";
export function fate(entry: Entry, build: string[], secret: string[]): { fate: Fate; by?: string } {
  const s = excludedBy(entry, secret);
  if (s) return { fate: "secret", by: s };
  const b = excludedBy(entry, build);
  if (b) return { fate: "skipped", by: b };
  return { fate: "sent" };
}

export const FATE: Record<Fate, string> = { sent: "Sent", skipped: "Not sent", secret: "Never sent" };

export function explain(entry: Entry, f: { fate: Fate; by?: string }) {
  if (f.fate === "secret")
    return `Matches <code>${f.by}</code>, one of the credential and key patterns rch never uploads. ${
      f.by!.includes("/") || f.by!.includes("*") ? "" : "A name without a slash matches at any depth."
    }`;
  if (f.fate === "skipped") return `Matches <code>${f.by}</code>. ${entry.note ?? ""}`;
  return `Uploaded; rsync sends only the parts that changed since the last build. ${entry.note ?? ""}`;
}

/** The tree as HTML, with every row's fate. */
export function render(build: string[], secret: string[], selected = ".env") {
  return tree
    .map((e) => {
      const f = fate(e, build, secret);
      const depth = e.path.split("/").length - 1;
      const name = e.path.split("/").at(-1)! + (e.dir ? "/" : "");
      return `<li><button type="button" class="file ${f.fate}" data-path="${e.path}" aria-pressed="${e.path === selected}" style="--depth:${depth}"><span class="name">${name}</span><span class="fate">${FATE[f.fate]}</span></button></li>`;
    })
    .join("");
}

/** How many rows of the demo tree meet each fate. */
export function tally(build: string[], secret: string[]) {
  const n: Record<Fate, number> = { sent: 0, skipped: 0, secret: 0 };
  for (const e of tree) n[fate(e, build, secret).fate]++;
  return `<p class="tally-row">${(["sent", "secret", "skipped"] as Fate[]).map((f) => `<span class="${f}"><b class="num">${n[f]}</b>${FATE[f].toLowerCase()}</span>`).join("")}</p>`;
}

/** The explanation for one row. */
export function detail(path: string, build: string[], secret: string[]) {
  const e = tree.find((x) => x.path === path)!;
  const f = fate(e, build, secret);
  return `<p class="micro">${e.path}${e.dir ? "/" : ""}</p><p class="verdict ${f.fate}">${FATE[f.fate]}</p><p>${explain(e, f)}</p>`;
}

/** Every default pattern, with the one that decides `path` lit. */
export function patternList(build: string[], secret: string[], path: string) {
  const by = fate(tree.find((x) => x.path === path)!, build, secret).by;
  const chips = (ps: string[]) => ps.map((p) => `<code data-pat="${p}"${p === by ? ' class="on"' : ""}>${p}</code>`).join("");
  return `<div class="pats"><p class="micro"><i class="secret"></i>Never sent <span class="num">${secret.length} patterns</span></p><div class="pat-chips secret">${chips(secret)}</div><p class="micro"><i class="skipped"></i>Not sent <span class="num">${build.length} patterns</span></p><div class="pat-chips skipped">${chips(build)}</div></div>`;
}

export default function mount(root: HTMLElement) {
  const { build, secret } = JSON.parse(document.getElementById("facts")!.textContent!).excludes as { build: string[]; secret: string[] };
  const box = root.querySelector<HTMLElement>("[data-detail]")!;
  const pats = [...root.querySelectorAll<HTMLElement>("[data-pat]")];
  const show = (path: string) => {
    const by = fate(tree.find((x) => x.path === path)!, build, secret).by;
    for (const b of root.querySelectorAll<HTMLButtonElement>("[data-path]")) b.setAttribute("aria-pressed", String(b.dataset.path === path));
    for (const p of pats) p.classList.toggle("on", p.dataset.pat === by);
    box.innerHTML = detail(path, build, secret);
  };
  root.addEventListener("click", (ev) => {
    const b = (ev.target as HTMLElement).closest<HTMLButtonElement>("[data-path]");
    if (b) show(b.dataset.path!);
  });
}
