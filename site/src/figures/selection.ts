/**
 * The balanced worker score from rchd/src/selection.rs (`compute_balanced_score`), with the weights the build reads
 * from the source. Four made-up workers; the controls change the facts the daemon would have about them.
 */
export interface Weights {
  speed: number;
  slots: number;
  health: number;
  cache: number;
  network: number;
  priority: number;
  disk: number;
  halfOpen: number;
  testBoost: number;
  testFromBuild: number;
  latencyHalfLife: number;
  preV3: number;
}

export interface Worker {
  name: string;
  slots: number;
  used: number;
  /** SpeedScore, 0 to 100. */
  speed: number;
  errorRate: number;
  /** Hours since this worker last built the project; null if never. */
  builtHoursAgo: number | null;
  latencyMs: number;
  freeGb: number;
  totalGb: number;
  halfOpen: boolean;
  /** An x86 CPU without AVX2 (below x86-64-v3). */
  preV3: boolean;
}

export const NEEDED_SLOTS = 4;
/** The disk policy's defaults (`min_free_gb`, `disk_gb_per_slot`); the build checks them against the source. */
export const FLOOR_GB = 10;
export const GB_PER_SLOT = 10;

/** DiskSlotPolicy::effective_slots: a worker's slots shrink as its disk fills. */
export const usable = (w: Worker) => Math.min(w.slots, Math.floor(Math.max(0, w.freeGb - FLOOR_GB) / GB_PER_SLOT));

interface GrowthPolicy {
  marginRatio: number;
  minMarginGib: number;
}

/** The cold path in rchd's build_disk_budget_for_endpoint, with no active reservations. */
export function diskBudget(policy: GrowthPolicy, estimate: number, floor: number, requested: number, cap: number | null) {
  const margin = Math.max(estimate * policy.marginRatio, policy.minMarginGib);
  const guarded = Math.min(0xffffffff, Math.ceil(estimate + margin));
  const uncapped = Math.max(guarded, requested);
  const growth = cap === null ? uncapped : Math.min(uncapped, cap);
  const reserve = Math.ceil(floor);
  return { guarded, uncapped, growth, reserve, required: growth + reserve };
}

function budgetReading(b: ReturnType<typeof diskBudget>) {
  const raised = b.uncapped > b.guarded ? ` → ${b.uncapped} GiB requested` : "";
  const limited = b.growth < b.uncapped ? ` → ${b.growth} GiB capped` : "";
  const decimal = (gib: number) => (gib * 2 ** 30 / 1e9).toFixed(1);
  return `${b.guarded} GiB with margin${raised}${limited}. ${b.growth} GiB growth + ${b.reserve} GiB floor (${decimal(b.reserve)} GB) = ${b.required} GiB free (${decimal(b.required)} GB).`;
}

/** Keep the worked example useful before the figure mounts and without JavaScript. */
export function budgetPanel(policy: GrowthPolicy & { jobGib: number; floorGb: number }) {
  const { jobGib, floorGb, marginRatio, minMarginGib } = policy;
  const example = diskBudget(policy, jobGib, floorGb, 0, null);
  return `<details class="disk-budget" id="fig-disk-budget" data-fig="disk-budget" data-ratio="${marginRatio}" data-margin="${minMarginGib}">
<summary>How much space does one build need?</summary>
<p>For a script with no build history on an idle worker, RCH starts at ${jobGib} GiB. Add ${marginRatio * 100}% or ${minMarginGib} GiB, whichever is larger, then round up. A request can raise the minimum with <code>disk_headroom_gib</code>. The worker cap applies last.</p>
<div class="budget-inputs">
<label>Estimate (GiB)<input name="estimate" type="number" min="0" max="4294967295" step="any" required value="${jobGib}"></label>
<label>Floor (GiB)<input name="floor" type="number" min="0" max="4294967295" step="any" required value="${floorGb}"></label>
<label>Minimum (GiB)<input name="minimum" type="number" min="0" max="4294967295" required value="0"></label>
<label>Worker cap (GiB)<input name="cap" type="number" min="1" max="4294967295" placeholder="No cap"></label>
</div>
<output aria-live="polite">${budgetReading(example)}</output>
<p>The floor comes from <code>min_free_gb</code>. Set <code>max_build_growth_gib</code> in a worker’s <code>[[workers]]</code> entry only after measuring. Exceeding it can stop a build with <code>RCH-E330</code>.</p>
<p>Preview a job with current reservations using <code>rch admit --job -- ./run.sh</code>.</p>
</details>`;
}

export function mountBudget(root: HTMLElement) {
  const policy = { marginRatio: Number(root.dataset.ratio), minMarginGib: Number(root.dataset.margin) };
  const input = (name: string) => root.querySelector<HTMLInputElement>(`input[name="${name}"]`)!;
  const estimate = input("estimate"), floor = input("floor"), minimum = input("minimum"), cap = input("cap");
  const output = root.querySelector("output")!;
  const update = () => {
    const invalid = [estimate, floor, minimum, cap].find((field) => !field.validity.valid);
    if (invalid) {
      output.value = `${invalid.labels?.[0]?.textContent} — ${invalid.validationMessage}`;
      return;
    }
    output.value = budgetReading(diskBudget(policy, estimate.valueAsNumber, floor.valueAsNumber,
      minimum.valueAsNumber, cap.value === "" ? null : cap.valueAsNumber));
  };
  root.oninput = update;
  update();
}

/** CacheTracker::warmth_from_instant. */
export function warmth(hours: number) {
  if (hours < 1) return 1;
  if (hours < 6) return 1 - (hours - 1) * 0.1;
  if (hours < 24) return 0.5 - (hours - 6) * (0.3 / 18);
  return 0.2 * Math.exp(-((hours - 24) / 24));
}

/** DiskSlotPolicy::headroom with the default floor and per-slot budget. */
export function headroom(freeGb: number, totalGb: number) {
  if (freeGb <= FLOOR_GB) return 0;
  const comfort = Math.max(totalGb * 0.25, FLOOR_GB + GB_PER_SLOT);
  return Math.min(1, Math.max(0, (freeGb - FLOOR_GB) / (comfort - FLOOR_GB)));
}

export type Term = "speed" | "slots" | "health" | "cache" | "network" | "priority";
export const TERMS: Term[] = ["speed", "slots", "health", "cache", "network", "priority"];

export interface Scored {
  worker: Worker;
  /** Each weighted term before multipliers. */
  parts: Record<Term, number>;
  base: number;
  /** The product of the multipliers that apply (half-open circuit, pre-v3 CPU). */
  factor: number;
  disk: number;
  total: number;
  /** Why the worker can't take this build, if it can't. */
  excluded?: string;
}

export function score(w: Worker, test: boolean, W: Weights): Scored {
  const slots = usable(w);
  if (slots === 0) {
    const zero = Object.fromEntries(TERMS.map((t) => [t, 0])) as Record<Term, number>;
    return { worker: w, parts: zero, base: 0, factor: 1, disk: 0, total: 0, excluded: "no usable slots" };
  }
  const util = Math.min(1, w.used / slots);
  const load = 1 - util * 0.5;
  const slot = 1 - util;
  let cache = 0;
  if (w.builtHoursAgo !== null) {
    // The figure's workers have built the project but never run its tests there.
    cache = test ? Math.min(1, warmth(w.builtHoursAgo) * W.testFromBuild * W.testBoost) : warmth(w.builtHoursAgo);
  }
  const parts: Record<Term, number> = {
    speed: W.speed * Math.min(1, Math.max(0, w.speed / 100)),
    slots: W.slots * slot * load,
    health: W.health * Math.min(1, Math.max(0, 1 - w.errorRate)),
    cache: W.cache * cache,
    network: W.network * Math.min(1, 1 / (1 + w.latencyMs / W.latencyHalfLife)),
    // Every worker here has the same priority, which normalizes to 1.0 for all of them.
    priority: W.priority * 1,
  };
  const base = TERMS.reduce((a, t) => a + parts[t], 0);
  let factor = 1;
  if (w.halfOpen) factor *= W.halfOpen;
  if (w.preV3) factor *= 1 - W.preV3;
  const disk = W.disk * headroom(w.freeGb, w.totalGb);
  const free = slots - w.used;
  return {
    worker: w,
    parts,
    base,
    factor,
    disk,
    total: base * factor + disk,
    excluded: free < NEEDED_SLOTS ? `available slots ${free} < ${NEEDED_SLOTS}` : undefined,
  };
}

/** The four workers before anyone touches a control. */
export const fleet = (): Worker[] => [
  { name: "atlas", slots: 64, used: 8, speed: 86, errorRate: 0, builtHoursAgo: null, latencyMs: 45, freeGb: 1200, totalGb: 1800, halfOpen: false, preV3: false },
  { name: "bolt", slots: 32, used: 4, speed: 74, errorRate: 0, builtHoursAgo: 0.3, latencyMs: 14, freeGb: 400, totalGb: 500, halfOpen: false, preV3: false },
  { name: "cinder", slots: 48, used: 36, speed: 81, errorRate: 0.02, builtHoursAgo: 3, latencyMs: 22, freeGb: 600, totalGb: 1000, halfOpen: false, preV3: false },
  { name: "drift", slots: 16, used: 0, speed: 58, errorRate: 0.08, builtHoursAgo: null, latencyMs: 160, freeGb: 60, totalGb: 250, halfOpen: false, preV3: true },
];

export const pick = (scored: Scored[]) =>
  scored.filter((s) => !s.excluded).reduce<Scored | undefined>((best, s) => (!best || s.total > best.total ? s : best), undefined);

export const MAX = (W: Weights) => W.speed + W.slots + W.health + W.cache + W.network + W.priority + W.disk;

export const ago = (h: number | null) =>
  h === null ? "never" : h < 1 ? `${Math.max(1, Math.round(h * 60))} min ago` : h < 48 ? `${+h.toFixed(h < 10 ? 1 : 0)} h ago` : `${Math.round(h / 24)} days ago`;

/** One worker's row, as HTML. Used by the build for the first paint and by the figure on every change. */
export function row(s: Scored, picked: boolean, W: Weights) {
  const w = s.worker;
  const max = MAX(W);
  const scale = (x: number) => `${((x / max) * 100).toFixed(3)}%`;
  const segs = TERMS.map((t) => `<i class="t-${t}" style="width:${scale(s.parts[t] * s.factor)}"></i>`).join("");
  const lost = s.base * (1 - s.factor);
  const u = usable(w);
  const flags = [
    u < w.slots ? `disk allows ${u} of ${w.slots} slots` : "",
    w.errorRate ? `${Math.round(w.errorRate * 100)}% errors` : "",
    w.halfOpen ? `half-open ×${W.halfOpen}` : "",
    w.preV3 ? `no AVX2 ×${1 - W.preV3}` : "",
  ].filter(Boolean);
  return `<li class="worker${picked ? " picked" : ""}${s.excluded ? " out" : ""}" data-worker="${w.name}"><div class="who"><b>${w.name}${flags.map((f) => `<i class="flag">${f}</i>`).join("")}</b><span>${w.used} of ${u} slots busy · ${w.latencyMs} ms</span><span>built here ${ago(w.builtHoursAgo)} · ${w.freeGb} GiB free</span></div><div class="meter" role="img" aria-label="${w.name}: score ${s.total.toFixed(2)}${s.excluded ? `, excluded: ${s.excluded}` : ""}${picked ? ", picked" : ""}"><span class="segs">${segs}${lost > 0.0005 ? `<i class="lost" style="width:${scale(lost)}"></i>` : ""}<i class="t-disk" style="width:${scale(s.disk)}"></i></span></div><div class="total"><b class="num">${s.total.toFixed(2)}</b>${picked ? '<span class="badge">picked</span>' : s.excluded ? `<span class="badge out">${s.excluded}</span>` : ""}</div></li>`;
}

/* ---------- The figure ---------- */
export default function mount(root: HTMLElement) {
  const W = JSON.parse(document.getElementById("facts")!.textContent!).weights as Weights;
  const workers = fleet();
  const byName = (n: string) => workers.find((w) => w.name === n)!;
  let test = false;
  const list = root.querySelector<HTMLElement>("[data-workers]")!;
  const said = root.querySelector<HTMLElement>("[data-said]")!;

  const draw = () => {
    const scored = workers.map((w) => score(w, test, W));
    const best = pick(scored);
    list.innerHTML = scored.map((s) => row(s, s === best, W)).join("");
    said.textContent = best
      ? `${best.worker.name} gets the build with ${best.total.toFixed(2)}.`
      : "No worker has 4 free slots; the build waits in the queue.";
  };

  for (const b of root.querySelectorAll<HTMLButtonElement>("[data-seg=kind] button"))
    b.addEventListener("click", () => {
      test = b.dataset.v === "test";
      for (const o of root.querySelectorAll("[data-seg=kind] button")) o.setAttribute("aria-pressed", String(o === b));
      draw();
    });

  // The age slider is logarithmic: five minutes to two days.
  const age = root.querySelector<HTMLInputElement>("[data-range=age] input")!;
  const ageOut = root.querySelector<HTMLOutputElement>("[data-range=age] output")!;
  const hours = (v: number) => (5 / 60) * Math.pow((48 * 60) / 5, v / 100);
  age.addEventListener("input", () => {
    const h = hours(Number(age.value));
    byName("bolt").builtHoursAgo = h;
    ageOut.textContent = ago(h);
    age.setAttribute("aria-valuetext", ago(h));
    age.style.setProperty("--p", `${age.value}%`);
    draw();
  });

  const busy = root.querySelector<HTMLInputElement>("[data-range=busy] input")!;
  const busyOut = root.querySelector<HTMLOutputElement>("[data-range=busy] output")!;
  busy.addEventListener("input", () => {
    byName("bolt").used = Number(busy.value);
    busyOut.textContent = `${busy.value} of 32`;
    busy.setAttribute("aria-valuetext", `${busy.value} of 32 busy`);
    busy.style.setProperty("--p", `${(Number(busy.value) / 32) * 100}%`);
    draw();
  });

  for (const t of root.querySelectorAll<HTMLButtonElement>("[data-toggle]"))
    t.addEventListener("click", () => {
      const on = t.getAttribute("aria-pressed") !== "true";
      t.setAttribute("aria-pressed", String(on));
      if (t.dataset.toggle === "halfopen") byName("atlas").halfOpen = on;
      if (t.dataset.toggle === "prev3") byName("drift").preV3 = on;
      draw();
    });
  draw();
}
