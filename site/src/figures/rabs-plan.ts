/**
 * Would RABS take this compile: one rustc call put through `rabs_plan` (rabs-key's `plan_dependency_action`, the
 * live class's admission, and `check_dependency_cache_read_closure`, its serving gate). The page shows the parsed
 * invocation, the plan's virtual paths and declared outputs, and the verdict with its typed code.
 */
import { esc, plan, planDisagrees, PLAN, ready, short, type PlanPreset, type Planned } from "./rabs-sample";

const CLASS: Record<string, string> = { DepInfo: "dep-info", ProvisionalMetadata: "metadata", File: "codegen" };
const KIND: Record<string, string> = { "registry-package": "crates.io package", "git-checkout": "git checkout", "directory-source": "vendored directory" };

/** The code's own message, without the code it starts with. */
const detail = (code: string, message: string) => message.replace(new RegExp(`^${code}:?\\s*`), "");

/** What the live dependency class asks of a call (rabs-key/src/live_dependency.rs), and the code each rule refuses with. */
const LOADER = ["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"];
export const RULES: [rule: string, refuses: (code: string, said: string) => boolean][] = [
  ["Source from Cargo’s registry, git cache or a vendored directory", (c) => c === "LIVE_DEP_NOT_DEPENDENCY_SOURCE"],
  ["A dependency, not a workspace member", (c, s) => c === "LIVE_DEP_REFUSED_ENV" && s === "CARGO_PRIMARY_PACKAGE"],
  ["No loader injection, such as LD_PRELOAD", (c, s) => c === "LIVE_DEP_REFUSED_ENV" && LOADER.includes(s)],
  ["No procedural macros among its inputs", (c) => c === "LIVE_DEP_PROC_MACRO"],
  ["A target CPU that means one thing", (c) => c === "LIVE_DEP_NATIVE_CPU"],
  ["JSON diagnostics, so messages replay exactly", (c) => c === "LIVE_DEP_DIAGNOSTIC_FORMAT"],
  ["Served outputs: metadata and dep-info", (c) => c === "LIVE_DEP_CODEGEN_READ_CLOSURE"],
];

export function render(p: PlanPreset, r: Planned) {
  const inv = r.invocation;
  const servedOk = r.admitted && r.serving?.ok === true;
  const refusal = !r.admitted ? r.refusal! : r.serving && !r.serving.ok ? r.serving.refusal : null;
  const said = refusal ? detail(refusal.code, refusal.message) : "";
  // What the refusal points at, lit in the card.
  const hotEnv = refusal?.code === "LIVE_DEP_REFUSED_ENV" ? p.request.env.find(([k]) => k === said) : undefined;
  const hotExtern = refusal?.code === "LIVE_DEP_PROC_MACRO" ? said : "";
  const hotCpu = refusal?.code === "LIVE_DEP_NATIVE_CPU";
  const hotEmit = refusal?.code === "LIVE_DEP_CODEGEN_READ_CLOSURE";

  const chips = (xs: string[], hot?: (x: string) => boolean) => (xs.length ? xs.map((x) => `<code${hot?.(x) ? ' class="hot"' : ""}>${esc(x)}</code>`).join("") : `<span class="rq-none">none</span>`);
  const row = (k: string, v: string, hot = false) => `<div${hot ? ' class="hot"' : ""}><dt>${k}</dt><dd>${v}</dd></div>`;
  const card = [
    row("crate", chips([inv.crate_name ?? "?"])),
    row("edition", chips([inv.edition ?? "2015"])),
    row("emit", chips(inv.emit, (x) => hotEmit && x === "link"), hotEmit),
    row("features", chips(inv.features)),
    row("externs", chips(inv.externs.map(([n, path]) => `${n} = ${short(path ?? "")}`), (x) => !!hotExtern && x.endsWith(short(hotExtern))), !!hotExtern),
    row("codegen", chips(inv.codegen.filter(([n]) => n !== "extra-filename").map(([n, v]) => (v === null ? n : `${n}=${v}`)), (x) => hotCpu && x === "target-cpu=native"), hotCpu),
    row("lints", chips(inv.cap_lints ? [`capped at ${inv.cap_lints}`] : [])),
    row("diagnostics", chips(inv.passthrough.filter((x) => x.startsWith("--error-format")))),
    ...(hotEnv ? [row("env", chips([`${hotEnv[0]}=${short(hotEnv[1])}`], () => true), true)] : []),
  ].join("");

  let right: string;
  if (r.plan) {
    const pl = r.plan;
    const maps: [string, string][] = [[short(pl.source_root), pl.source_virtual_root], ...pl.placements.map(([real, v]): [string, string] => [short(real), v])];
    const outs = pl.outputs
      .map((o) => {
        const hot = hotEmit && o.class === "File";
        return `<li${hot ? ' class="hot"' : ""}><code>${esc(o.path)}</code><span class="rq-class">${CLASS[o.class] ?? esc(o.class)}</span><span class="rq-to">${servedOk ? "cacheable" : "rustc builds it"}</span></li>`;
      })
      .join("");
    right = `<p class="micro">The plan · <span class="rq-kind">${KIND[pl.source_kind] ?? esc(pl.source_kind)}</span></p><ul class="rq-maps">${maps.map(([real, v]) => `<li><code class="real">${esc(real)}</code><span class="rq-arrow" aria-hidden="true">→</span><code class="virt">${esc(v)}</code></li>`).join("")}</ul><p class="micro">Declared outputs</p><ul class="rq-outs">${outs}</ul>`;
  } else {
    right = `<p class="micro">The plan</p><p class="rq-noplan">None. rustc runs exactly as it would without RABS, and the build carries on.</p>`;
  }
  // The class's rules: all kept when admitted; when refused, the one that refused it. Rules it didn't reach stay unmarked.
  const matched = refusal ? RULES.some(([, refuses]) => refuses(refusal.code, said)) : true;
  const rules = RULES.map(([rule, refuses]) => {
    const state = refusal && refuses(refusal.code, said) ? "no" : r.admitted ? "ok" : "skip";
    return `<li class="rq-${state}"><span class="rq-mk" aria-hidden="true">${state === "no" ? "✕" : state === "ok" ? "✓" : "·"}</span><span>${esc(rule)}${state === "skip" ? "" : `<span class="sr">: ${state === "ok" ? "kept" : "refused"}</span>`}</span>${state === "no" ? `<code>${esc(refusal!.code)}</code>` : ""}</li>`;
  }).join("");
  right += `<p class="micro">What the class asks</p><ul class="rq-rules">${rules}${matched ? "" : `<li class="rq-no"><span class="rq-mk" aria-hidden="true">✕</span><span>${esc(said || refusal!.code)}</span><code>${esc(refusal!.code)}</code></li>`}</ul>`;
  const word = servedOk ? "Cacheable" : "Compiled normally";
  return `<div class="rq-verdict ${servedOk ? "served" : "runs"}"><p class="rq-word">${word}</p>${
    refusal
      ? `<p class="rq-code"><code>${esc(refusal.code)}</code>${said ? `<span>${esc(r.admitted ? `admitted; serving gate: ${said}` : said)}</span>` : ""}</p>`
      : `<p class="rq-code ok"><code>admitted</code><span>in the live dependency class, and through the serving gate</span></p>`
  }<p class="rq-why">${esc(p.why)}</p></div>
<p class="rq-ran"><span class="rq-ps" aria-hidden="true">$</span><code>${esc(p.ran)}</code><span class="rq-arrow" aria-hidden="true">→</span><span>rustc for <b>${esc(inv.crate_name ?? "?")}</b>, ${p.request.argv.length - 1} arguments</span></p>
<div class="rq-grid"><div class="rq-inv"><p class="micro">The rustc call, parsed</p><dl>${card}</dl></div><div class="rq-plan">${right}</div></div>`;
}

export const said = (p: PlanPreset, r: Planned) => {
  if (r.admitted && r.serving?.ok) return `${p.label}: cacheable.`;
  const refusal = !r.admitted ? r.refusal! : r.serving && !r.serving.ok ? r.serving.refusal : null;
  return `${p.label}: compiled normally, ${refusal?.code}.`;
};

export default async function mount(root: HTMLElement) {
  await ready();
  const out = root.querySelector<HTMLElement>("[data-out]")!;
  const status = root.querySelector<HTMLElement>("[data-status]")!;
  const buttons = [...root.querySelectorAll<HTMLButtonElement>("[data-preset]")];
  root.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-preset]");
    if (!b || b.getAttribute("aria-pressed") === "true") return;
    const p = PLAN.find((x) => x.id === b.dataset.preset)!;
    const r = plan(p);
    const wrong = planDisagrees(p, r);
    if (wrong) console.warn(`rabs-plan: ${wrong}`);
    out.innerHTML = render(p, r);
    for (const o of buttons) o.setAttribute("aria-pressed", String(o === b));
    status.textContent = said(p, r);
  });
  for (const b of buttons) b.disabled = false;
}
