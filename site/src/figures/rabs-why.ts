/**
 * Change one thing: a cached `cargo check` of itoa against the same compile with one thing changed, put through
 * `rabs_why_miss` (rabs-key's `live_dependency_key`, `why_miss` and `diff_breakdowns`: what `rch why miss` prints).
 * The page shows the twelve key components side by side, the two action keys, and RABS's own named causes.
 * build time renders the first preset with the same function, so the figure reads in full before any script runs.
 */
import { CHECK, esc, ready, short, WHY, whyDisagrees, whyMiss, type Request, type Why, type WhyPreset } from "./rabs-sample";

/** The twelve components of an action key, in rabs-protocol's order, as the page names them. */
export const COMPONENT: Record<string, string> = {
  normalized_invocation: "Compiler flags",
  virtual_working_directory: "Working directory",
  action_inputs: "Source files",
  negative_dependencies: "Paths probed, absent",
  dependency_inputs: "Dependency artifacts",
  toolchain: "Toolchain",
  output_platform: "Target platform",
  environment: "Environment",
  sandbox_semantic_policy: "Sandbox policy",
  build_path_semantic_policy: "Path policy",
  execution_semantics: "Execution contract",
  output_declarations: "Declared outputs",
};

/** A digest as a row of cells shaded by hex digit, so two equal digests look the same at a glance. */
export const strip = (hex: string, n = hex.length) =>
  `<span class="hx" aria-hidden="true" style="--n:${n}">${[...hex.slice(0, n)].map((d) => `<i class="h${d}"></i>`).join("")}</span>`;

/* ---------- What differs between the two requests, as a diff ---------- */
const PAIRED = new Set(["-C", "--crate-name", "--cfg", "--crate-type", "--out-dir", "-L", "--extern", "--cap-lints", "--target"]);
function flags(argv: string[]) {
  const out: string[] = [];
  for (let i = 1; i < argv.length; i++) out.push(PAIRED.has(argv[i]!) && i + 1 < argv.length ? `${argv[i]} ${argv[++i]}` : argv[i]!);
  return out;
}
type Line = [sign: "-" | "+", where: string, text: string];
export function changes(a: Request, b: Request): Line[] {
  const lines: Line[] = [];
  if (a.argv[0] !== b.argv[0]) lines.push(["-", "rustc", short(a.argv[0]!)], ["+", "rustc", short(b.argv[0]!)]);
  const fa = flags(a.argv);
  const fb = flags(b.argv);
  for (const f of fa) if (!fb.includes(f)) lines.push(["-", "flag", short(f)]);
  for (const f of fb) if (!fa.includes(f)) lines.push(["+", "flag", short(f)]);
  const ea = new Map(a.env);
  const eb = new Map(b.env);
  for (const [k, v] of a.env) if (eb.get(k) !== v) lines.push(["-", "env", `${k}=${short(v)}`]);
  for (const [k, v] of b.env) if (ea.get(k) !== v) lines.push(["+", "env", `${k}=${short(v)}`]);
  for (const f of b.files ?? []) {
    const was = a.files?.find((g) => g.path === f.path)?.text ?? "";
    if (was === f.text) continue;
    const la = was.split("\n");
    const lb = f.text.split("\n");
    for (let i = 0; i < Math.max(la.length, lb.length); i++)
      if (la[i] !== lb[i]) {
        if (la[i]) lines.push(["-", f.path, la[i]!.trim()]);
        if (lb[i]) lines.push(["+", f.path, lb[i]!.trim()]);
      }
  }
  const va = a.toolchain?.verbose_version.split("\n")[0];
  const vb = b.toolchain?.verbose_version.split("\n")[0];
  if (va !== vb) lines.push(["-", "rustc -vV", va ?? ""], ["+", "rustc -vV", vb ?? ""]);
  return lines;
}

/* ---------- The result ---------- */
const hexes = (hex: string) => hex.match(/.{16}/g)!.join(" ");

/** The comparison for one preset, as HTML. Throws when the engine's answer has a shape the page can't name. */
export function render(p: WhyPreset, r: Why) {
  const ck = r.cached.key;
  const rk = r.requested.key;
  if (!ck || !rk || !r.diff) throw new Error(`rabs-why: ${p.id} has no key (${r.requested.refusal?.message ?? r.cached.refusal?.message ?? "?"})`);
  const lit = new Set(ck.components.filter((c, i) => c.hex !== rk.components[i]?.hex).map((c) => c.name));
  const hit = r.diff.hit;
  const rows = ck.components
    .map((c, i) => {
      const name = COMPONENT[c.name];
      if (!name) throw new Error(`rabs-why: no name for the key component ${c.name}`);
      const other = rk.components[i]!;
      const on = lit.has(c.name);
      return `<tr${on ? ' class="lit"' : ""}><th scope="row"><span class="rw-n">${String(i + 1).padStart(2, "0")}</span><b>${name}</b>${on ? '<span class="sr">, changed</span>' : ""}<code>${c.name}</code></th><td>${strip(c.hex, 8)}<code>${c.hex.slice(0, 8)}</code></td><td>${strip(other.hex, 8)}<code>${other.hex.slice(0, 8)}</code><span class="rw-mark" aria-hidden="true">${on ? "≠" : "="}</span></td></tr>`;
    })
    .join("");
  const diff = changes(CHECK, p.requested)
    .map(([sign, where, text]) => `<li class="${sign === "+" ? "add" : "del"}"><span class="rw-s" aria-hidden="true">${sign === "+" ? "+" : "−"}</span><span class="rw-w">${esc(where)}</span><code>${esc(text)}</code><span class="sr">${sign === "+" ? "requested" : "cached"}</span></li>`)
    .join("");
  const causes = r.diff.causes.map((c) => `<li><code>${esc(c.code)}</code><span>${esc(c.explain)}</span></li>`).join("");
  const key = (who: string, k: typeof ck) => `<div class="rw-key"><p class="micro">${who}</p>${strip(k.action_key.hex)}<code>${hexes(k.action_key.hex)}</code></div>`;
  return `<div class="rw-top"><div class="rw-verdict ${hit ? "is-hit" : "is-miss"}"><p class="rw-word">${hit ? "Hit" : "Miss"}</p><p class="rw-what">${
    hit ? "Same twelve components, same key: the cached result is found." : `${lit.size} of ${ck.components.length} components changed, so rustc runs. RABS names the cause:`
  }</p>${hit ? "" : `<ul class="rw-causes">${causes}</ul>`}<p class="rw-why">${esc(p.why)}</p></div>
<div class="rw-diff"><p class="micro">What changed</p><ul>${diff}</ul><p class="rw-base"><span class="micro">Cached</span><span><code>cargo check</code> of itoa 1.0.15 from crates.io, action class <code>${esc(ck.action_class)}</code></span></p></div></div>
<div class="rw-tablewrap"><table class="rw-table"><caption class="sr">The twelve components of the action key, cached and requested</caption><thead><tr><th scope="col">Key component</th><th scope="col">Cached</th><th scope="col">Requested</th></tr></thead><tbody>${rows}</tbody></table></div>
<div class="rw-keys ${hit ? "same" : "differ"}">${key("Cached action key", ck)}<span class="rw-eq" aria-hidden="true">${hit ? "=" : "≠"}</span>${key("Requested action key", rk)}</div>
<p class="rw-domain">SHA-256 over key epoch ${ck.key_epoch}, the projection epoch, the action class and the ${ck.components.length} component digests, in the <code>${esc(ck.action_key.domain)}</code> domain.</p>`;
}

/** The timing line under the answer; the page is built with it at its widest numbers (diagrams.ts timeLine). */
export const timingLine = (ms: string) => `Both keys and the diff computed in your browser in <b class="num">${ms} ms</b>.`;

/** A time in milliseconds, never wider than the "0.00" the page is built with for anything under ten seconds. */
const millis = (ms: number) => (ms < 1 ? ms.toFixed(2) : ms < 99.95 ? ms.toFixed(1) : String(Math.round(ms)));

/** One sentence for screen readers. */
export const said = (p: WhyPreset, r: Why) =>
  r.diff?.hit ? `${p.label}: hit. Same action key.` : `${p.label}: miss. ${r.diff?.causes.map((c) => `${c.code}, ${c.explain}`).join("; ")}.`;

export default async function mount(root: HTMLElement) {
  await ready();
  const out = root.querySelector<HTMLElement>("[data-out]")!;
  const status = root.querySelector<HTMLElement>("[data-status]")!;
  const time = root.querySelector<HTMLElement>("[data-time]")!;
  const buttons = [...root.querySelectorAll<HTMLButtonElement>("[data-preset]")];
  /** Both keys and the diff, timed over a few milliseconds because browsers round performance.now(). */
  const run = (p: WhyPreset) => {
    let r: Why;
    let n = 0;
    const t0 = performance.now();
    do {
      r = whyMiss(p);
      n++;
    } while (performance.now() - t0 < 4 && n < 200);
    time.innerHTML = timingLine(millis((performance.now() - t0) / n));
    const wrong = whyDisagrees(p, r);
    if (wrong) console.warn(`rabs-why: ${wrong}`);
    return r;
  };
  root.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-preset]");
    if (!b || b.getAttribute("aria-pressed") === "true") return;
    const p = WHY.find((w) => w.id === b.dataset.preset)!;
    const r = run(p);
    out.innerHTML = render(p, r);
    for (const o of buttons) o.setAttribute("aria-pressed", String(o === b));
    status.textContent = said(p, r);
  });
  for (const b of buttons) b.disabled = false;
  // The first comparison is already on the page from the build; this one only times it here.
  run(WHY.find((w) => w.id === buttons.find((b) => b.getAttribute("aria-pressed") === "true")?.dataset.preset) ?? WHY[0]!);
}
