import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { captured } from "./data/captured";
import { scenarios } from "./data/failopen";
import { resolveImage, resolveLink, slugify } from "./docs";
import { highlight } from "./parts";
import * as F from "./facts";
import type { Answer } from "./figures/classifier";
import * as T from "./figures/trace";
import { budgetPanel, diskBudget, fleet, pick, score, usable, warmth, type Weights } from "./figures/selection";
import { layout, TALL } from "./figures/scene";
import mountStorm, { MODEL, World } from "./figures/storm";
import { fate, patternList, tally, tree } from "./figures/transfer";

// Everything that loads engine/pkg comes after facts.ts, which stops with "run `bun run wasm`" when it isn't built.
const { classify, initSync } = await import("../engine/pkg/classifier.js");
const { rewrite } = await import("./figures/classifier");
const { hero, HOOK_COMMANDS } = await import("./home");

const W = F.weights as Weights;

describe("selection: rchd's balanced score", () => {
  test("cache warmth follows warmth_from_instant", () => {
    expect(warmth(0.2)).toBe(1);
    expect(warmth(1)).toBe(1);
    expect(warmth(6)).toBeCloseTo(0.5, 10);
    expect(warmth(24)).toBeCloseTo(0.2, 10);
    expect(warmth(48)).toBeCloseTo(0.2 * Math.exp(-1), 10);
    for (let h = 0.1; h < 100; h *= 1.3) expect(warmth(h * 1.3)).toBeLessThanOrEqual(warmth(h));
  });

  // Worked by hand from compute_balanced_score (rchd/src/selection.rs), estimate_warmth and DiskSlotPolicy::headroom,
  // with the default weights in rch-common/src/types.rs: every input is a literal, so a slip in any term, curve or
  // penalty in selection.ts gives a different number.
  test("the score is rchd's formula, worked by hand for three workers", () => {
    expect(W).toMatchObject({ speed: 0.5, slots: 0.4, health: 0.3, cache: 0.2, network: 0.1, priority: 0.5, disk: 0.2, preV3: 0.5, testBoost: 1.5, testFromBuild: 0.4, latencyHalfLife: 200 });
    const total = (name: string, test: boolean) => score(fleet().find((w) => w.name === name)!, test, W).total;
    // bolt, a build: speed 74; 4 of 32 slots used; no failures; built 0.3 h ago (warmth 1); 14 ms; 400 of 500 GiB free
    // (past the comfort line of a quarter of the disk, so headroom 1).
    expect(total("bolt", false)).toBeCloseTo(0.5 * 0.74 + 0.4 * (28 / 32) * (1 - 0.5 * (4 / 32)) + 0.3 * 1 + 0.2 * 1 + 0.1 / (1 + 14 / 200) + 0.5 + 0.2 * 1, 12);
    // cinder, a test: speed 81; 36 of 48 used; 2% failures; built 3 h ago and never tested, so warmth 0.8, × 0.4 for
    // a build's warmth on a test, × 1.5 for a test, capped at 1; 22 ms; 600 of 1,000 GiB free.
    expect(total("cinder", true)).toBeCloseTo(0.5 * 0.81 + 0.4 * (12 / 48) * (1 - 0.5 * (36 / 48)) + 0.3 * 0.98 + 0.2 * Math.min(1, 0.8 * 0.4 * 1.5) + 0.1 / (1 + 22 / 200) + 0.5 + 0.2 * 1, 12);
    // drift, a build on an x86 CPU without AVX2: 60 of 250 GiB free leaves ⌊(60 − 10) ÷ 10⌋ = 5 usable slots, none used;
    // speed 58; 8% failures; never built here; 160 ms. The penalty halves the score before the disk credit is added,
    // with headroom (60 − 10) ÷ (62.5 − 10), 62.5 GiB being a quarter of the disk.
    expect(total("drift", false)).toBeCloseTo((0.5 * 0.58 + 0.4 * 1 * 1 + 0.3 * 0.92 + 0.2 * 0 + 0.1 / (1 + 160 / 200) + 0.5) * 0.5 + 0.2 * (50 / 52.5), 12);
  });

  test("the warm worker wins until its cache goes cold", () => {
    const workers = fleet();
    expect(pick(workers.map((w) => score(w, false, W)))!.worker.name).toBe("bolt");
    workers.find((w) => w.name === "bolt")!.builtHoursAgo = 48;
    expect(pick(workers.map((w) => score(w, false, W)))!.worker.name).toBe("atlas");
  });

  test("a full worker is excluded, and disk shrinks a worker's slots", () => {
    const workers = fleet();
    const bolt = workers.find((w) => w.name === "bolt")!;
    bolt.used = 30;
    expect(score(bolt, false, W).excluded).toBe("available slots 2 < 4");
    const drift = workers.find((w) => w.name === "drift")!;
    expect(usable(drift)).toBe(Math.floor((drift.freeGb - F.disk.floorGb) / F.disk.perSlotGb));
  });

  test("the job growth margin, requested minimum and worker cap leave the floor intact", () => {
    // #154: a 16 GiB estimate accounts for a 20 GiB allowance, regardless of slot count.
    expect(diskBudget(F.disk, 16, 10, 0, null)).toEqual({
      guarded: 20, uncapped: 20, growth: 20, reserve: 10, required: 30,
    });
    expect(diskBudget(F.disk, 16, 10, 24, 12)).toEqual({
      guarded: 20, uncapped: 24, growth: 12, reserve: 10, required: 22,
    });
    expect(diskBudget(F.disk, 2.25, 10.1, 0, 20)).toEqual({
      guarded: 5, uncapped: 5, growth: 5, reserve: 11, required: 16,
    });
    expect(diskBudget(F.disk, 0, 0, 0, null).required).toBe(2);
    expect(diskBudget(F.disk, 8, 0, 0, null).growth).toBe(10);
    expect(diskBudget(F.disk, 8.01, 0, 0, null).growth).toBe(11);
    expect(diskBudget(F.disk, 0xffffffff, 0, 0, null).growth).toBe(0xffffffff);
  });

  test("the static disk example gives both binary and decimal amounts before hydration", () => {
    const panel = budgetPanel({ ...F.disk, jobGib: 16, floorGb: 10 });
    expect(panel).toContain("20 GiB growth + 10 GiB floor (10.7 GB) = 30 GiB free (32.2 GB)");
    expect(panel).toContain("max_build_growth_gib");
    expect(panel).toContain("RCH-E330");
  });

  test("a half-open circuit halves the base score", () => {
    const atlas = fleet()[0]!;
    const closed = score(atlas, false, W);
    const open = score({ ...atlas, halfOpen: true }, false, W);
    expect(open.total - open.disk).toBeCloseTo((closed.total - closed.disk) * W.halfOpen, 12);
  });
});

describe("transfer: default_excludes with rsync's rules", () => {
  const fates: Record<string, string> = Object.fromEntries(tree.map((e) => [e.path, fate(e, F.buildExcludes, F.secretExcludes).fate]));
  test.each([
    [".env", "secret"],
    [".env.local", "secret"],
    [".npmrc", "secret"],
    ["deploy.pem", "secret"],
    ["fixtures/id_ed25519", "secret"],
    [".cargo/credentials.toml", "secret"],
    ["fixtures/id_ed25519.pub", "sent"],
    [".cargo/config.toml", "sent"],
    ["scratch/schema.sql", "sent"],
    ["Cargo.toml", "sent"],
    ["src/main.rs", "sent"],
    ["target", "skipped"],
    [".git", "skipped"],
    ["node_modules", "skipped"],
  ])("%s is %s", (path, expected) => expect(fates[path]).toBe(expected));

  test("the pattern list lights exactly the rule that decides the picked file, and lists every default", () => {
    const lit = (path: string) => [...patternList(F.buildExcludes, F.secretExcludes, path).matchAll(/<code data-pat="([^"]+)" class="on">/g)].map((m) => m[1]);
    expect(lit(".env")).toEqual([".env"]);
    expect(lit("deploy.pem")).toEqual([fate(tree.find((e) => e.path === "deploy.pem")!, F.buildExcludes, F.secretExcludes).by]);
    expect(lit("target")).toEqual(["target/"]);
    expect(lit("Cargo.toml")).toEqual([]);
    const all = [...patternList(F.buildExcludes, F.secretExcludes, ".env").matchAll(/data-pat="/g)].length;
    expect(all).toBe(F.buildExcludes.length + F.secretExcludes.length);
  });

  test("the tally counts every row of the demo tree once", () => {
    const n = [...tally(F.buildExcludes, F.secretExcludes).matchAll(/<b class="num">(\d+)<\/b>/g)].reduce((t, m) => t + Number(m[1]), 0);
    expect(n).toBe(tree.length);
  });
});

describe("facts: the shim's recorded storm and its cap", () => {
  test("the cap the shim puts on the local builds it runs is read from shim.rs, and is far below the storm", () => {
    expect(F.recordedStorm.capJobs).toBeGreaterThan(0);
    expect(F.recordedStorm.capJobs).toBeLessThan(F.recordedStorm.rustc);
    expect(readFileSync(join(F.repoRoot, "rch/src/commands/shim.rs"), "utf8")).toContain(`RCH_LOCAL_MAX_JOBS:-${F.recordedStorm.capJobs}`);
  });
});

describe("storm: the hero's queueing sketch", () => {
  test("without RCH ten agents ask for several times the local cores; with RCH almost none", () => {
    const off = new World(false, 10);
    const on = new World(true, 10);
    let offSum = 0;
    let onSum = 0;
    off.run(120);
    on.run(120);
    for (let i = 0; i < 600; i++) {
      off.step(0.1);
      on.step(0.1);
      offSum += off.demand() / MODEL.cores;
      onSum += on.demand() / MODEL.cores;
    }
    // The noscript note says "several times the cores the machine has" and "near zero".
    expect(offSum / 600).toBeGreaterThan(2);
    expect(onSum / 600).toBeLessThan(0.15);
  });

  test("no worker runs more builds than it has slots, and no build waits while a slot is free", () => {
    // Counted from the builds themselves, each in flight naming its worker, after every change to a run that fills the
    // fleet, switches off the agents after the first one waiting (their slots must go to it at once), then all back on.
    const w = new World(true, MODEL.agents);
    const wrong: string[] = [];
    let atCapacity = 0;
    let queued = 0;
    const check = (when: string) => {
      const flying = w.agents.filter((a) => a.phase === "up" || a.phase === "remote" || a.phase === "down");
      const perWorker = Array.from({ length: MODEL.workers }, (_, k) => flying.filter((a) => a.slot?.[0] === k).length);
      if (flying.some((a) => !a.slot)) wrong.push(`${when}: a build in flight holds no slot`);
      if (new Set(flying.map((a) => String(a.slot))).size !== flying.length) wrong.push(`${when}: two builds share a slot`);
      if (flying.some((a) => a.slot && w.slots[a.slot[0]]?.[a.slot[1]] !== a.id)) wrong.push(`${when}: the slot table disagrees with a build`);
      if (w.agents.some((a) => a.slot && !flying.includes(a))) wrong.push(`${when}: a build not in flight still holds a slot`);
      if (perWorker.some((n) => n > MODEL.slots)) wrong.push(`${when}: a worker runs ${Math.max(...perWorker)} builds on ${MODEL.slots} slots`);
      const free = MODEL.workers * MODEL.slots - flying.length;
      if (w.queue.length && free > 0) wrong.push(`${when}: ${w.queue.length} waiting with ${free} slots free`);
      if (perWorker.some((n) => n === MODEL.slots)) atCapacity++;
      if (w.queue.length) queued++;
    };
    let switched = -1;
    for (let i = 0; i < 6000; i++) {
      const first = w.queue[0];
      if (switched < 0 && i >= 2000 && first !== undefined && w.agents.some((a) => a.slot && a.id > first)) {
        w.setActive(first + 1);
        switched = i;
        check(`switching to ${first + 1} agents at step ${i}`);
      }
      if (switched >= 0 && i === switched + 1000) w.setActive(MODEL.agents);
      w.step(0.1);
      check(`step ${i}`);
    }
    expect(wrong.slice(0, 5)).toEqual([]);
    // Every rule had something to hold: workers ran full, builds queued, and agents left with a build waiting.
    expect(atCapacity).toBeGreaterThan(1000);
    expect(queued).toBeGreaterThan(100);
    expect(switched).toBeGreaterThanOrEqual(2000);
  });

  test("the console's waiting count is reachable: none at the default ten agents, some at the most", () => {
    // With as many slots as agents the queue could never fill, and "waiting" would always read 0.
    expect(MODEL.workers * MODEL.slots).toBeLessThan(MODEL.agents);
    const waited = (agents: number) => {
      const w = new World(true, agents);
      w.run(90);
      let most = 0;
      for (let i = 0; i < 12000; i++) {
        w.step(0.1);
        most = Math.max(most, w.counts().waiting);
      }
      return most;
    };
    expect(waited(10)).toBe(0);
    expect(waited(MODEL.agents)).toBeGreaterThan(0);
  });
});

describe("hero: the scene and its pins", () => {
  initSync({ module: readFileSync(join(F.engine.dir, "classifier_bg.wasm")) });
  const ask = (cmd: string) => JSON.parse(classify(cmd)) as Answer;

  test("the hook pin shows the real classifier's answers: builds go to a worker, cargo fmt stays local", () => {
    const sent = HOOK_COMMANDS.map((c) => rewrite(c, ask(c).hook, F.confidenceThreshold));
    expect(sent[0]).toBe("rch exec -- cargo test --workspace");
    expect(sent.at(-1)).toBeNull();
    expect(sent.slice(0, -1).every((s, i) => s === `rch exec -- ${HOOK_COMMANDS[i]}`)).toBe(true);
  });

  test("the page opens on the state the script starts from: the client's first render rewrites nothing", () => {
    // The hero as the build renders it.
    const html = hero(ask);
    const read = (re: RegExp) => {
      const m = html.match(re);
      if (!m) throw new Error(`the hero has no match for ${re}`);
      return m[1]!.replaceAll("&quot;", '"').replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
    };
    const built = {
      cpu: read(/<b data-n="cpu">([^<]*)</),
      other: read(/data-n="other">([^<]*)</),
      here: read(/<b data-n="here">([^<]*)</),
      fleet: read(/<b data-n="fleet">([^<]*)</),
      waiting: read(/<b data-n="waiting">([^<]*)</),
      bar: read(/data-bar="cpu" style="transform:([^"]*)"/),
      pinCpu: read(/<b data-v="cpu">([^<]*)</),
      pinWorker: read(/<b data-v="worker">([^<]*)</),
      label: read(/<canvas class="live" role="img" aria-label="([^"]*)"/),
      shown: read(/data-range="agents"><span><b[^>]*>[^<]*<\/b><output[^>]*>([^<]*)</),
      spoken: read(/data-range="agents">.*?aria-valuetext="([^"]*)"/),
      fill: read(/data-range="agents">.*?style="--p:([^"]*)"/),
    };
    const value = read(/data-range="agents">.*?<input[^>]* value="(\d+)"/);
    // Until the script mounts, the console's controls do nothing, so they are drawn off.
    const controls = html.slice(html.indexOf('<div class="console"'), html.indexOf('<p class="console-note"'));
    const tags = [...controls.matchAll(/<(?:button|input)\b[^>]*>/g)].map((m) => m[0]);
    expect(tags.length).toBe(4);
    for (const t of tags) expect(t).toContain(" disabled ");

    // The client, mounted on stand-ins for the elements it reads and writes, in a still page: no layout, no motion.
    interface El {
      textContent: string;
      value: string;
      min: string;
      max: string;
      disabled: boolean;
      attrs: Record<string, string>;
      dataset: Record<string, string>;
      style: { props: Record<string, string>; transform: string; cssText: string; setProperty: (k: string, v: string) => void };
      parentElement: El | null;
      kids: Map<string, El>;
      all: Map<string, El[]>;
    }
    function el(attrs: Record<string, string> = {}): El {
      const kids = new Map<string, El>();
      const all = new Map<string, El[]>();
      const e = {
        textContent: "",
        value: attrs.value ?? "",
        min: attrs.min ?? "",
        max: attrs.max ?? "",
        disabled: true,
        attrs: { ...attrs } as Record<string, string>,
        dataset: {} as Record<string, string>,
        style: { props: {} as Record<string, string>, transform: "", cssText: "", setProperty: (k: string, v: string) => void (e.style.props[k] = v) },
        parentElement: null as El | null,
        setAttribute: (k: string, v: string) => void (e.attrs[k] = v),
        addEventListener: () => {},
        getContext: () => ({}),
        getBoundingClientRect: () => ({ width: 0, height: 0, left: 0, top: 0, right: 0, bottom: 0 }),
        querySelector: (s: string) => kids.get(s) ?? null,
        querySelectorAll: (s: string) => all.get(s) ?? [],
        kids,
        all,
      };
      return e;
    }
    const withParent = () => {
      const x = el();
      x.parentElement = el();
      return x;
    };
    const root = el();
    root.dataset.mode = "on";
    const scene = el();
    const live = el();
    scene.kids.set("canvas.base", el()).set("canvas.live", live);
    const slider = el({ value, min: "1", max: String(MODEL.agents) });
    const shown = el();
    const pause = el();
    const out = { cpu: el(), other: el(), here: el(), fleet: el(), waiting: el(), bar: withParent(), pinCpu: withParent(), pinWorker: el() };
    root.kids
      .set(".hero-scene", scene)
      .set("[data-range=agents] input", slider)
      .set("[data-range=agents] output", shown)
      .set("[data-pause]", pause)
      .set("[data-status]", el())
      .set("[data-n=cpu]", out.cpu)
      .set("[data-n=other]", out.other)
      .set("[data-n=here]", out.here)
      .set("[data-n=fleet]", out.fleet)
      .set("[data-n=waiting]", out.waiting)
      .set("[data-bar=cpu]", out.bar)
      .set("[data-v=cpu]", out.pinCpu)
      .set("[data-v=worker]", out.pinWorker);
    root.all.set(".console button, .console input", [slider, pause]);
    const page = {
      document: { hidden: true, documentElement: {}, fonts: { check: () => true }, addEventListener: () => {}, querySelector: () => null },
      getComputedStyle: () => ({ getPropertyValue: () => "" }),
      matchMedia: () => ({ matches: true, addEventListener: () => {} }),
      IntersectionObserver: class { observe() {} },
      ResizeObserver: class { observe() {} },
      devicePixelRatio: 1,
      innerWidth: 1440,
    };
    const before = Object.fromEntries(Object.keys(page).map((k) => [k, Object.getOwnPropertyDescriptor(globalThis, k)]));
    Object.assign(globalThis, page);
    try {
      mountStorm(root as unknown as HTMLElement);
    } finally {
      for (const [k, d] of Object.entries(before)) {
        if (d) Object.defineProperty(globalThis, k, d);
        else delete (globalThis as Record<string, unknown>)[k];
      }
    }
    expect({
      cpu: out.cpu.textContent,
      other: out.other.textContent,
      here: out.here.textContent,
      fleet: out.fleet.textContent,
      waiting: out.waiting.textContent,
      bar: out.bar.style.transform,
      pinCpu: out.pinCpu.textContent,
      pinWorker: out.pinWorker.textContent,
      label: live.attrs["aria-label"],
      shown: shown.textContent,
      spoken: slider.attrs["aria-valuetext"],
      fill: slider.style.props["--p"],
    }).toEqual(built);
    // The page draws neither readout hot; the client agrees. And once mounted, the console works.
    expect([out.bar.parentElement!.dataset.hot, out.pinCpu.parentElement!.dataset.hot]).toEqual(["false", "false"]);
    expect([slider.disabled, pause.disabled]).toEqual([false, false]);
  });

  test("the composition stays inside the room the copy and console leave it", () => {
    const inside = (r: { x: number; y: number; w: number; h: number }, box: { x: number; y: number; w: number; h: number }) =>
      r.x >= box.x - 0.5 && r.y >= box.y - 0.5 && r.x + r.w <= box.x + box.w + 0.5 && r.y + r.h <= box.y + box.h + 0.5;
    // A desktop hero, a small desktop and the share card's art.
    for (const [W, H, free] of [
      [1440, 900, { x: 666, y: 78, w: 726, h: 600 }],
      [1024, 768, { x: 524, y: 78, w: 469, h: 456 }],
      [606, 630, { x: 20, y: 0, w: 566, h: 630 }],
    ] as const) {
      const G = layout(W, H, free);
      expect(G.tall).toBe(false);
      for (const r of [G.machine, G.rack, ...G.tiles, ...G.bars]) expect(inside(r, free)).toBe(true);
      expect(G.hub[0] - G.hubR).toBeGreaterThan(G.machine.x + G.machine.w);
      expect(G.hub[0] + G.hubR).toBeLessThan(G.rack.x);
    }
    // A phone: the machine above, the hub, then the rack, all inside the box.
    const T = layout(TALL.w, TALL.h, { x: 0, y: 0, w: TALL.w, h: TALL.h });
    expect(T.tall).toBe(true);
    for (const r of [T.machine, T.rack, ...T.blades.map((b) => b.r)]) expect(inside(r, { x: 0, y: 0, w: TALL.w, h: TALL.h })).toBe(true);
    expect(T.machine.y + T.machine.h).toBeLessThan(T.hub[1] - T.hubR);
    expect(T.hub[1] + T.hubR).toBeLessThan(T.rack.y);
  });
});

describe("classifier: the real engine and the hook's rewrite", () => {
  initSync({ module: readFileSync(join(F.engine.dir, "classifier_bg.wasm")) });
  const ask = (cmd: string) => JSON.parse(classify(cmd)) as Answer;
  test.each([
    ["cargo test --workspace", "rch exec -- cargo test --workspace"],
    ["cd crates/api && cargo clippy -- -D warnings", "cd crates/api && rch exec -- cargo clippy -- -D warnings"],
    ['bash -c "cargo check"', "rch exec -- cargo check"],
    ["git status", null],
    ["cargo install ripgrep", null],
    ["cargo build --release && ./target/release/app", "rch exec -- cargo build --release && ./target/release/app"],
    ["for i in 1 2 3; do cargo test; done", null],
    // The engine answers as the hook on a Unix dispatcher does (engine/build.rs), not as a wasm32 target.
    ["go build -o bin/app ./cmd/app", "rch exec -- go build -o bin/app ./cmd/app"],
  ])("%s", (cmd, expected) => expect(rewrite(cmd, ask(cmd).hook, F.confidenceThreshold)).toBe(expected));
});

describe("agents: the captured output, drawn", () => {
  const capture = (id: string) => captured.find((c) => c.id === id)!.text;
  const diag = T.parse<T.Diagnose>(capture("diagnose"));
  const caps = T.parse<T.Capabilities>(capture("capabilities"));
  const read = (path: string) => readFileSync(join(F.repoRoot, path), "utf8");
  const text = (html: string) => html.replace(/<[^>]+>/g, " ").replaceAll("&gt;", ">").replaceAll("&lt;", "<").replaceAll("&amp;", "&").replace(/\s+/g, " ");

  test("the diagnose capture parses to the decision the trace draws", () => {
    expect(diag).toMatchObject({ api_version: "1.0", command: "diagnose", success: true });
    expect(diag.data.classification).toEqual({ is_compilation: true, confidence: 0.95, kind: "cargo_test", reason: "cargo test" });
    expect(diag.data.decision.would_intercept).toBe(true);
    // The threshold in rch's own words is the one facts.ts reads from the source.
    expect(T.threshold(diag)).toEqual({ confidence: 0.95, threshold: F.confidenceThreshold });
    expect(diag.data.worker_selection).toMatchObject({ estimated_cores: 4, worker: null, reason: "all_workers_busy" });
    expect(diag.data.placement).toEqual({ strict_remote_policy: "off", queue_policy: "queue_when_busy", target_dir_policy: "pooled" });
    const inv = diag.data.worker_selection.inventory;
    expect(inv.at(-1)).toBe(T.CUT);
    expect(inv.filter((e) => e !== T.CUT).map((e) => [e.worker_id, e.outcome, e.reason_codes])).toEqual([
      ["atlas", "excluded", ["disk_headroom_insufficient"]],
      ["bolt", "excluded", ["slots.insufficient"]],
      ["cinder", "excluded", ["worker.status_not_assignable"]],
      ["win1", "excluded", ["os.declared_mismatch"]],
    ]);
  });
  test("each worker's gauge comes from the numbers in its own reason", () => {
    const gauges = diag.data.worker_selection.inventory.filter((e) => e !== T.CUT).map(T.gauge);
    expect(gauges).toEqual([
      { kind: "disk", need: 50, free: 25 },
      { kind: "slots", free: 2, need: 4 },
      { kind: "status", value: "Unreachable" },
      { kind: "os", value: "os=windows" },
    ]);
  });
  test("the trace shows the four steps and every worker's answer", () => {
    const t = text(T.diagnose(diag));
    for (const s of ["1 Classify", "cargo_test", "confidence 0.95 · threshold 0.85", "2 Decide", "Intercept", "would_intercept: true", "Compilation command with confidence 0.95 >= threshold 0.85", "3 Pick a worker", "None fit", "worker: null", "all_workers_busy", "needs 4 cores · 0 of 4 shown fit", "4 Place", "Wait for a slot", "queue_when_busy waits for a worker to free up", "strict_remote_policy: off", "target_dir_policy: pooled"])
      expect(t).toContain(s);
    for (const s of ["atlas excluded disk_headroom_insufficient 25 of 50 GiB free", "bolt excluded slots.insufficient 2 of 4 slots free available slots 2 < 4", "cinder excluded worker.status_not_assignable Unreachable worker status is Unreachable", "win1 excluded os.declared_mismatch os=windows worker declares os=windows"])
      expect(t).toContain(s);
    expect(t).toContain("The list goes on in the full output");
  });
  test("the capabilities capture: rch's own exit codes and what each tells an agent", () => {
    const rows = caps.data.exit_codes.filter((x) => x !== T.CUT);
    expect(rows.map((x) => x.code)).toEqual([0, 1, 2, 101, 102, 103, 120]);
    expect(rows[1]!.meaning).toBe("general error or degraded health");
    expect(rows[4]!.meaning).toContain("did not come back (RCH-E309)");
    for (const row of rows.slice(4)) {
      expect(row.meaning).toContain(`program returned ${row.code}`);
      expect(row.agent_action).toContain("Check outcome. Keep a completed result.");
      expect(row.agent_action).not.toContain("Re-run");
    }
    expect(rows[4]!.agent_action).toContain("only for pending delivery");
    expect(rows[5]!.agent_action).toContain("confirmed transient prelaunch refusal");
    expect(rows[6]!.agent_action).toContain("zero disk growth");
    expect(caps.data.exit_codes).not.toContain(T.CUT);
    // text() leaves a space where a tag was, so a full stop after a closing </code> is joined back up.
    const t = text(T.capabilities(caps)).replaceAll(" .", ".");
    // Backticked commands are set as code, so the text reads without the backticks.
    for (const x of rows) expect(t).toContain(`${x.code} ${x.meaning} ${x.agent_action.replaceAll("`", "")}`);
    expect(t).toContain("commands env_vars output_formats recommended_commands");
  });
  test("every reason code, policy and exit code shown is still what RCH's source writes", () => {
    expect(T.check(diag, caps, read)).toEqual([]);
    // And the check would notice a change.
    const renamed = structuredClone(diag);
    (renamed.data.worker_selection.inventory[1] as T.Entry).reason_codes = ["slots.too_few"];
    renamed.data.placement.queue_policy = "queue_forever";
    const moved = structuredClone(caps);
    (moved.data.exit_codes[2] as { meaning: string }).meaning = "network trouble";
    // Drop both the strict and resource refusal entries.
    moved.data.exit_codes.splice(-2);
    expect(T.check(renamed, moved, read)).toEqual([
      "rchd no longer writes the reason code slots.too_few",
      "placement.rs has no policy token queue_forever",
      'rch capabilities no longer means "network trouble" by exit 2',
      "rch capabilities now also lists exit 103",
      "rch capabilities now also lists exit 120",
    ]);
  });
  test("the capture rejects duplicate codes and disagreements between platforms", () => {
    const duplicate = structuredClone(caps);
    duplicate.data.exit_codes.push(duplicate.data.exit_codes[4]!);
    expect(T.check(diag, duplicate, read)).toEqual(["the capture lists exit 102 twice"]);
    const drift = (path: string) => path.endsWith("hook_windows.rs")
      ? read(path).replace("EXIT_RESOURCE_REFUSED: i32 = 120;", "EXIT_RESOURCE_REFUSED: i32 = 121;")
      : read(path);
    expect(T.check(diag, caps, drift)).toEqual(["rch/src/hook_windows.rs disagrees with hook::EXIT_RESOURCE_REFUSED for exit 120"]);
    const repeated = (path: string) => path.endsWith("main.rs")
      ? read(path).replace("code: hook::EXIT_RESOURCE_REFUSED,", "code: hook::EXIT_TEST_FAILURES,")
      : read(path);
    expect(T.check(diag, caps, repeated)).toContain("rch capabilities lists exit 101 twice");
  });
  test("strict refusal examples use the hook's full retry condition", () => {
    const source = read("rch/src/hook.rs").replace(/\\\r?\n\s*/g, "");
    const refusals = scenarios.filter((s) => s.strict.exit === "103");
    expect(refusals).toHaveLength(3);
    for (const { strict } of refusals) {
      expect(strict.line).toContain("policy allows it and retry budget remains");
      // {code} is empty for these three causes.
      expect(source).toContain(strict.line!.replace(/fallback \(.*?\) —/, "fallback{code} ({reason}) —"));
    }
  });
});

describe("code: the highlighter", () => {
  const numbers = (src: string, lang = "") => [...highlight(src, lang).matchAll(/<span class="tk-n">([^<]*)<\/span>/g)].map((m) => m[1]);
  test("digits inside a name, a path or a version aren't numbers; one standing alone is", () => {
    expect(numbers("Host rch-worker-1\n  HostName 203.0.113.10")).toEqual([]);
    expect(numbers("rch daemon status >/dev/null 2>&1")).toEqual(["2", "1"]);
    expect(numbers("cat /data/2024/x && ver 2.1.37 id_ed25519 x86_64")).toEqual([]);
    expect(numbers("retries = -1\nslots = 16\nok = true", "toml")).toEqual(["1", "16", "true"]);
    expect(numbers('{ "worker": null, "n": 4 }', "json")).toEqual(["null", "4"]);
  });
});

describe("docs", () => {
  test("GitHub-style heading slugs", () => {
    expect(slugify("TL;DR")).toBe("tldr");
    expect(slugify("Reliability Model (Operational)")).toBe("reliability-model-operational");
    expect(slugify("Hook + Agent Integration")).toBe("hook--agent-integration");
  });
  test("links to rendered docs stay on the site; others go to GitHub", () => {
    expect(resolveLink("./guides/ssh-setup.md", "docs/QUICKSTART.md")).toBe("/docs/ssh/");
    expect(resolveLink("docs/guides/configuration.md#timeouts", "README.md")).toBe("/docs/config/#timeouts");
    expect(resolveLink("LICENSE", "README.md")).toMatch(/github\.com\/.+\/blob\/main\/LICENSE$/);
    expect(resolveLink("#tldr", "README.md")).toBe("#tldr");
  });
  test("a link or image starting with / is from the repository root, as on GitHub", () => {
    expect(resolveLink("/docs/guides/ssh-setup.md#keys", "docs/rabs-trust-model-v1.md")).toBe("/docs/ssh/#keys");
    expect(resolveLink("/rch/src/hook.rs", "docs/guides/workers.md")).toMatch(/\/blob\/main\/rch\/src\/hook\.rs$/);
    expect(resolveImage("images/fleet.png", "docs/guides/workers.md")).toMatch(/github\.com\/.+\/raw\/main\/docs\/guides\/images\/fleet\.png$/);
    expect(resolveImage("/media/fleet.png", "docs/guides/workers.md")).toMatch(/github\.com\/.+\/raw\/main\/media\/fleet\.png$/);
    expect(resolveImage("https://img.shields.io/badge/x.svg", "README.md")).toBe("https://img.shields.io/badge/x.svg");
  });
});
