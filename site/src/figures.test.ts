import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { classify, initSync } from "../engine/pkg/classifier.js";
import { captured } from "./data/captured";
import { resolveLink, slugify } from "./docs";
import * as F from "./facts";
import { rewrite, type Answer } from "./figures/classifier";
import * as T from "./figures/trace";
import { fleet, headroom, pick, score, usable, warmth, type Weights } from "./figures/selection";
import { layout, TALL } from "./figures/scene";
import { describe as sceneWords, MODEL, opening, World } from "./figures/storm";
import { HOOK_COMMANDS } from "./home";
import { fate, patternList, tally, tree } from "./figures/transfer";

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

  test("the sum matches the formula term by term", () => {
    const bolt = fleet().find((w) => w.name === "bolt")!;
    const s = score(bolt, false, W);
    const util = bolt.used / usable(bolt);
    const expected =
      W.speed * (bolt.speed / 100) +
      W.slots * (1 - util) * (1 - util * 0.5) +
      W.health * 1 +
      W.cache * warmth(bolt.builtHoursAgo!) +
      W.network * (1 / (1 + bolt.latencyMs / W.latencyHalfLife)) +
      W.priority +
      W.disk * headroom(bolt.freeGb, bolt.totalGb);
    expect(s.total).toBeCloseTo(expected, 12);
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
  test("the cap every local fallback runs under is read from shim.rs, and is far below the storm", () => {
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

  test("no worker ever holds more builds than it has slots", () => {
    const on = new World(true, 24);
    for (let i = 0; i < 3000; i++) {
      on.step(0.1);
      const held = on.slots.flat().filter((s) => s !== null);
      expect(new Set(held).size).toBe(held.length);
      for (const w of on.slots) expect(w.length).toBe(MODEL.slots);
    }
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

  test("the page opens on the state the script starts from", () => {
    const a = opening(10);
    const b = opening(10);
    expect(a.on.cpu).toBe(b.on.cpu);
    expect(a.on.counts()).toEqual(b.on.counts());
    expect(sceneWords(a.on, true)).toContain(`local CPU demand ${Math.round(a.on.cpu * 100)} percent`);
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
    ["cargo build --release && ./target/release/app", null],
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
  test("the capabilities capture: four exit codes and what each tells an agent", () => {
    const rows = caps.data.exit_codes.filter((x) => x !== T.CUT);
    expect(rows.map((x) => [x.code, x.meaning])).toEqual([
      [0, "success"],
      [1, "general error or degraded health"],
      [100, "network or SSH failure"],
      [101, "worker error"],
    ]);
    const t = text(T.capabilities(caps));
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
    expect(T.check(renamed, moved, read)).toEqual([
      "rchd no longer writes the reason code slots.too_few",
      "placement.rs has no policy token queue_forever",
      'rch capabilities no longer means "network trouble" by exit 100',
    ]);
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
});
