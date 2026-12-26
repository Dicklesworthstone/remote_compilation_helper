/**
 * The engine's packages answer as RCH does. Each runs RCH's own code compiled to WebAssembly (site/engine), so these
 * check the boundary and pin a few behaviors the page will state, cross-checked against what facts.ts reads.
 */
import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import browserCommands from "../../rch-hook/tests/browser-commands.json";
import { DOCS } from "./docs";
import * as F from "./facts";
import type { Answer } from "./figures/classifier";
import type { Setup } from "./figures/storm-run";

// Everything that loads engine/pkg comes after facts.ts, which stops with "run `bun run wasm`" when it isn't built.
const catalog = await import("../engine/pkg/catalog.js");
const classifier = await import("../engine/pkg/classifier.js");
const hook = await import("../engine/pkg/hook.js");
const rabs = await import("../engine/pkg/rabs.js");
const storm = await import("../engine/pkg/storm.js");
const EC = await import("./figures/catalog");
const { rewrite, render: renderClassification } = await import("./figures/classifier");
const XH = await import("./figures/exchange");
const { RULES, render: renderPlan } = await import("./figures/rabs-plan");
const SR = await import("./figures/storm-run");
const { CHECK, PLAN, plan, WHY, whyMiss } = await import("./figures/rabs-sample");
const { COMPONENT, render: renderWhy } = await import("./figures/rabs-why");

classifier.initSync({ module: readFileSync(`${F.engine.dir}/classifier_bg.wasm`) });
hook.initSync({ module: readFileSync(F.enginePackages.hook.wasm) });
catalog.initSync({ module: readFileSync(F.enginePackages.catalog.wasm) });
rabs.initSync({ module: readFileSync(F.enginePackages.rabs.wasm) });
storm.initSync({ module: readFileSync(F.enginePackages.storm.wasm) });

describe("hook source and browser provenance", () => {
  test("rejects an engine that predates its provenance", () => {
    const [, paths, code] = readFileSync(join(F.engine.dir, "hook.source.txt"), "utf8").split("\n");
    const sources = paths!.split(" ");
    expect(() => F.verifyEngineSource("hook", sources.filter((s) => !s.endsWith("/hook_decision.rs")), code!)).toThrow("hook.source.txt omits");
    expect(() => F.verifyEngineSource("hook", sources, "0".repeat(64))).toThrow("hook engine is stale");
  });
  test("a real classifier binary cannot stand in for the hook package", () => {
    const classifierOnly = new WebAssembly.Module(readFileSync(join(F.engine.dir, "classifier_bg.wasm")));
    expect(() => F.verifyHookModule(classifierOnly)).toThrow("hook_bg.wasm does not export hook");
  });
  test("the build record binds the JavaScript and WASM even when exports match", () => {
    const [, , , jsSha, wasmSha] = readFileSync(join(F.engine.dir, "hook.source.txt"), "utf8").split("\n");
    const js = readFileSync(join(F.engine.dir, "hook.js"));
    const wasm = readFileSync(F.enginePackages.hook.wasm);
    F.verifyEngineOutputs("hook", js, wasm, jsSha, wasmSha);
    expect(() => F.verifyEngineOutputs("hook", js, wasm)).toThrow("hook.js does not match");
    expect(() => F.verifyEngineOutputs("hook", js, wasm, jsSha)).toThrow("hook_bg.wasm does not match");
    expect(() => F.verifyEngineOutputs("hook", js.subarray(1), wasm, jsSha, wasmSha)).toThrow("hook.js does not match");
    // A valid empty custom section changes the bytes without changing the module's interface.
    const other = new Uint8Array(wasm.length + 3);
    other.set(wasm);
    other.set([0, 1, 0], wasm.length);
    F.verifyHookModule(new WebAssembly.Module(other));
    expect(() => F.verifyEngineOutputs("hook", js, other, jsSha, wasmSha)).toThrow("hook_bg.wasm does not match");
  });
});

describe("hook: what Claude Code receives", () => {
  const event = (command: string, extra: object = {}) => JSON.stringify({ tool_name: "Bash", tool_input: { command, ...extra } });
  const reply = (input: string) => JSON.parse(hook.hook(input, F.confidenceThreshold));

  test("a build is rewritten and approved, keeping the agent's other tool fields", () => {
    const r = reply(event("cargo test -p api", { timeout: 600000, run_in_background: false }));
    expect(r.outcome).toBe("rewrite");
    expect(JSON.parse(r.stdout)).toEqual({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "allow",
        updatedInput: { command: "rch exec -- cargo test -p api", timeout: 600000, run_in_background: false },
      },
    });
  });
  test("a compound command keeps its prefix and leaves the decision to the user's rules", () => {
    const r = reply(event("cd crates/api && cargo build"));
    expect(r.outcome).toBe("rewrite-ask");
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision).toBeUndefined();
  });
  test("anything else gets no output at all", () => {
    for (const input of [event("git status"), event("cargo install ripgrep"), "", "{oops", JSON.stringify({ tool_name: "Read", tool_input: { file_path: "x" } })])
      expect(reply(input)).toMatchObject({ outcome: "allow", stdout: "" });
  });
  test("a build the shell structure keeps local says so on stderr", () => {
    expect(reply(event("cargo build | xargs echo")).stderr).toEqual(["[RCH] local (piped command)"]);
  });
  test("an inline RCH_REQUIRE_REMOTE is answered as outside the page, never as a local run", () => {
    // The installed hook checks each local segment. A supported rewrite may still proceed.
    for (const command of ["RCH_REQUIRE_REMOTE=1 cargo build | tail", "RCH_REQUIRE_REMOTE=1 cargo test", "cargo fmt && RCH_REQUIRE_REMOTE=1 cargo build"]) {
      const r = reply(event(command));
      expect(r).toMatchObject({ outcome: "unmodelled", stdout: "" });
      expect(XH.verdict(command, r, "")).toContain("Not modelled here");
      expect(XH.verdict(command, r, "")).not.toContain("Runs locally");
      const answer = JSON.parse(classifier.classify(command)) as Answer;
      expect(rewrite(command, answer.hook, F.confidenceThreshold)).toBeUndefined();
      expect(renderClassification(command, answer, F.confidenceThreshold)).toContain("Strict policy needs the installed hook");
    }
  });
  test("the page's rewrite model agrees with the real reply", () => {
    // Spaces around a command survive the rewrite, as in the real reply: `rch exec --   cargo build  `.
    for (const cmd of ["cargo test --workspace", "cd crates/api && cargo clippy -- -D warnings", 'bash -c "cargo check"', "git status", "go build ./cmd/app", "  cargo build  "]) {
      const r = reply(event(cmd));
      const real = r.stdout ? JSON.parse(r.stdout).hookSpecificOutput.updatedInput.command : null;
      expect(real).toBe(rewrite(cmd, (JSON.parse(classifier.classify(cmd)) as Answer).hook, F.confidenceThreshold));
    }
  });
  test("the hook package classifies exactly as the classifier package", () => {
    for (const cmd of ["cargo test -p api", "cd x && cargo build", "bun test", "make -j8", "ls -la", "go test ./..."]) expect(hook.classify(cmd)).toBe(classifier.classify(cmd));
  });

  test.each(["rch", "rch-hook"])("%s agrees with the browser under defaults and shows where policy matters", (name) => {
    const binary = Bun.which(name);
    if (!binary) throw new Error(`The hook parity test needs ${name} on PATH`);
    const root = mkdtempSync(join(tmpdir(), "rch-site-hook-"));
    const installed = (input: string, expectedNotes?: string[]) => {
      const result = Bun.spawnSync([binary], {
        cwd: root,
        env: {
          HOME: root, RCH_CONFIG_DIR: root, XDG_CACHE_HOME: root, XDG_STATE_HOME: root, XDG_RUNTIME_DIR: root,
          PATH: join(root, "no-executables"), RCH_VISIBILITY: "summary", RCH_HOOK_MODE: "1",
        },
        stdin: new TextEncoder().encode(input), stdout: "pipe", stderr: "pipe",
      });
      expect(result.exitCode, result.stderr.toString()).toBe(0);
      if (expectedNotes) {
        // The CLI also emits timing traces. Compare the user-facing summary lines the page renders.
        const notes = result.stderr.toString().split(/\r?\n/).filter((line) => line.startsWith("[RCH]"));
        expect(notes, result.stderr.toString()).toEqual(expectedNotes);
      }
      const stdout = result.stdout.toString();
      return stdout ? JSON.parse(stdout) : null;
    };
    // Send the same requests as rch-hook/tests/protocol.rs to the real binaries and the built WASM.
    const shared = browserCommands.map((command) =>
      JSON.stringify({ tool_name: "Bash", tool_input: { command }, session_id: "hook-subprocess-contract", hook_event_name: "PreToolUse" }),
    );
    const job = "cargo mutants --workspace";
    const withOptions = [
      "git status", job, "cargo test", "cargo test 2>&1 | tail -40", 'bash -c "cargo check"', "cargo build | xargs echo", "  cargo fmt && cargo test  ",
      // These distinguish the whole shell line from the first build in it.
      "cargo test; echo done", "cargo test || true", "\n\n  cargo build\n", "\ncd app\n\ncargo build\n",
      "cd app\ncargo build > log 2>&1\ntail -3 log", "cargo build | sh; cargo test",
    ].map((command) => event(command, { timeout: 12345, run_in_background: false }));
    for (const request of [
      ...shared,
      event("cargo test", { timeout: 600000, run_in_background: true, description: "tests", future_field: [1, null] }),
      JSON.stringify({ tool_name: "Read", tool_input: { command: "cargo build" } }),
      "",
      "{not JSON",
      ...withOptions,
    ]) {
      const demo = reply(request);
      if (request.includes("RCH_REQUIRE_REMOTE")) {
        expect(demo.outcome, request).toBe("unmodelled");
        const answer = installed(request).hookSpecificOutput;
        if (request.includes("cargo build | sh; cargo test")) {
          expect(answer).toMatchObject({ permissionDecision: "deny", permissionDecisionReason: expect.stringContaining("RCH-E301") });
        } else {
          expect(answer).toMatchObject({ permissionDecision: "allow", updatedInput: { command: "rch exec -- RCH_REQUIRE_REMOTE=1 cargo test" } });
        }
        continue;
      }
      expect(demo.outcome, request).not.toBe("unmodelled");
      expect(installed(request, demo.stderr), request).toEqual(demo.stdout ? JSON.parse(demo.stdout) : null);
    }
    const supported = event("RCH_REQUIRE_REMOTE=1 cargo test");
    expect(installed(supported).hookSpecificOutput).toMatchObject({
      permissionDecision: "allow", updatedInput: { command: "rch exec -- RCH_REQUIRE_REMOTE=1 cargo test" },
    });
    expect(reply(supported).outcome).toBe("unmodelled");
    const strict = event("RCH_REQUIRE_REMOTE=1 cargo build | custom-consumer");
    expect(installed(strict).hookSpecificOutput).toMatchObject({ permissionDecision: "deny", permissionDecisionReason: expect.stringContaining("RCH-E301") });
    expect(reply(strict).outcome).toBe("unmodelled");
    // A configured rule requires the user's permission. The browser has no local rule file.
    writeFileSync(join(root, "config.toml"), '[jobs]\nintercept_enabled = true\n[[jobs.rules]]\nname = "mutants"\nargv_prefix = ["cargo", "mutants"]\nrequired_flags = ["--workspace"]\n', { flag: "wx" });
    const delegated = installed(event(job)).hookSpecificOutput;
    expect(delegated.permissionDecision).toBeUndefined();
    expect(delegated.updatedInput.command).toBe(`rch exec --job -- ${job}`);
    expect(reply(event(job)).outcome).toBe("allow");
  });
});

describe("catalog: rch error explain", () => {
  test("looks up any namespace, case- and space-insensitively", () => {
    expect(JSON.parse(catalog.explain(" rch-e104 ")).explanation).toMatchObject({ code: "RCH-E104", namespace: "error", category: "network" });
    expect(JSON.parse(catalog.explain("RCH-R104")).explanation.namespace).toBe("reliability");
    expect(JSON.parse(catalog.explain("RCH-I007")).explanation.namespace).toBe("incident");
    expect(JSON.parse(catalog.explain("RCH-E999"))).toEqual({ explanation: null, human: null });
  });
  test("holds as many RCH-E codes as facts.ts counts in catalog.rs", () => {
    const all = JSON.parse(catalog.codes("")) as { namespace: string }[];
    expect(all.filter((e) => e.namespace === "error").length).toBe(F.errorCodes);
  });
});

describe("rabs: the live dependency planner and action key", () => {
  const PACKAGE = "/home/agent/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/itoa-1.0.15";
  const argv = (out: string, emit: string, extra: string[] = []) => [
    "/toolchain/bin/rustc", "--crate-name", "itoa", "--edition=2018", `${PACKAGE}/src/lib.rs`, "--error-format=json",
    "--json=diagnostic-rendered-ansi,artifacts,future-incompat", "--crate-type", "lib", `--emit=${emit}`,
    "-C", "metadata=c2b2f4e1a6d0b3c9", "-C", "extra-filename=-c2b2f4e1a6d0b3c9", "--out-dir", out, "-L", `dependency=${out}`, "--cap-lints", "allow", ...extra,
  ];
  const env = [["HOME", "/home/agent"], ["PATH", "/usr/bin:/bin"], ["CARGO_MANIFEST_DIR", PACKAGE], ["CARGO_PKG_NAME", "itoa"], ["CARGO_CRATE_NAME", "itoa"], ["SSH_AUTH_SOCK", "/tmp/a.sock"]];
  const files = [{ path: "Cargo.toml", text: '[package]\nname = "itoa"\n' }, { path: "src/lib.rs", text: "pub struct Buffer;\n" }];
  const check = (out = "/work/a/target/debug/deps", extra: string[] = []) => ({ argv: argv(out, "dep-info,metadata", extra), cwd: PACKAGE, env, files });

  test("a registry crate's check is admitted and servable; its codegen is not", () => {
    const planned = JSON.parse(rabs.rabs_plan(JSON.stringify(check())));
    expect(planned).toMatchObject({ admitted: true, serving: { ok: true }, plan: { source_kind: "registry-package" } });
    const built = JSON.parse(rabs.rabs_plan(JSON.stringify({ ...check(), argv: argv("/work/a/target/debug/deps", "dep-info,metadata,link") })));
    expect(built.serving.refusal.code).toBe("LIVE_DEP_CODEGEN_READ_CLOSURE");
  });
  test("the agent's own crate is refused with a typed reason", () => {
    const own = JSON.parse(rabs.rabs_plan(JSON.stringify({ ...check(), env: [...env, ["CARGO_PRIMARY_PACKAGE", "1"]] })));
    expect(own).toMatchObject({ admitted: false, refusal: { code: "LIVE_DEP_REFUSED_ENV" } });
  });
  test("the key is in the domain facts.ts reads, with twelve components", () => {
    const k = JSON.parse(rabs.rabs_key(JSON.stringify(check()))).key;
    expect(k.action_key.domain).toBe(F.rabs.keyDomain);
    expect(k.components).toHaveLength(12);
  });
  test("two checkouts share a key; a feature flag does not", () => {
    const same = JSON.parse(rabs.rabs_why_miss(JSON.stringify({ cached: check(), requested: check("/work/b/target/debug/deps") })));
    expect(same.diff).toEqual({ hit: true, why_miss: [], causes: [] });
    const feature = JSON.parse(rabs.rabs_why_miss(JSON.stringify({ cached: check(), requested: check(undefined, ["--cfg", 'feature="std"']) })));
    expect(feature.diff.causes.map((c: { code: string }) => c.code)).toEqual(["invocation-changed"]);
  });
});

describe("rabs: what the RABS chapter's figures claim", () => {
  // The page labels each preset "Still a hit" or "A miss" and names the causes; RABS must answer exactly that.
  test.each(WHY.map((p) => [p.id, p] as const))("change one thing: %s", (_, p) => {
    const r = whyMiss(p);
    expect(r.diff).not.toBeNull();
    expect(r.diff!.hit).toBe(p.expect.length === 0);
    expect(r.diff!.causes.map((c) => c.code)).toEqual(p.expect);
    expect(renderWhy(p, r)).toContain(p.expect.length ? ">Miss<" : ">Hit<");
  });
  test("every hit keeps all twelve components; every miss changes only what its causes name", () => {
    const base = whyMiss(WHY[0]!).cached.key!;
    expect(base.components.map((c) => c.name)).toEqual(Object.keys(COMPONENT));
    expect(base.action_key.domain).toBe(F.rabs.keyDomain);
    for (const p of WHY) {
      const r = whyMiss(p);
      const changed = r.cached.key!.components.filter((c, i) => c.hex !== r.requested.key!.components[i]!.hex).map((c) => c.name);
      expect(changed).toEqual(r.diff!.why_miss.map((w) => w.component));
      expect(r.diff!.why_miss.every((w) => w.reason_code === "WHY_KEY_COMPONENT_CHANGED")).toBe(true);
    }
  });
  test("the cached side is the same compile for every preset", () => {
    const keys = new Set(WHY.map((p) => whyMiss(p).cached.key!.action_key.hex));
    expect(keys.size).toBe(1);
    expect(JSON.parse(rabs.rabs_key(JSON.stringify(CHECK))).key.action_key.hex).toBe([...keys][0]);
  });
  // "Cacheable" or the typed code the page shows for each rustc call.
  test.each(PLAN.map((p) => [p.id, p] as const))("would RABS take it: %s", (_, p) => {
    const r = plan(p);
    const got = !r.admitted ? r.refusal!.code : r.serving?.ok ? "served" : (r.serving as { refusal: { code: string } }).refusal.code;
    expect(got).toBe(p.expect);
    const html = renderPlan(p, r);
    expect(html).toContain(p.expect === "served" ? "Cacheable" : "Compiled normally");
    // A refusal always lights one of the class's rules.
    if (p.expect !== "served") expect(RULES.some(([, refuses]) => refuses(p.expect, (r.refusal ?? (r.serving as { refusal: { message: string } }).refusal).message.replace(/^[A-Z_]+:?\s*/, "")))).toBe(true);
  });
  test("loader injection and the agent's own crate are refused by name", () => {
    for (const name of ["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "CARGO_PRIMARY_PACKAGE"]) {
      const r = JSON.parse(rabs.rabs_plan(JSON.stringify({ ...CHECK, env: [...CHECK.env, [name, "1"]] })));
      expect(r.refusal).toEqual({ code: "LIVE_DEP_REFUSED_ENV", message: `LIVE_DEP_REFUSED_ENV: ${name}` });
    }
  });
});

describe("storm: storm_control's simulation and invariants", () => {
  const fleet = ["w1", "w2", "w3"].map((id) => ({ id, total_slots: 4, speed: 100 }));
  const jobs = (n: number) => Array.from({ length: n }, (_, i) => ({ runtime_ms: 1000, project_root: `/data/projects/p${i % 4}` }));
  test("24 agents on 12 slots all build remotely and every invariant holds", () => {
    const run = JSON.parse(storm.storm(JSON.stringify({ workers: fleet, jobs: jobs(24) })));
    expect(run.summary).toMatchObject({ total_jobs: 24, remote_successes: 24, local_fallbacks: 0 });
    expect(run.all_passed).toBe(true);
  });
  test("a queue too short for the storm trips the local-fallback cap", () => {
    const run = JSON.parse(storm.storm(JSON.stringify({ workers: fleet, jobs: jobs(60), config: { max_queue_depth: 4 } })));
    const failed = run.invariants.filter((i: { passed: boolean }) => !i.passed).map((i: { name: string }) => i.name);
    expect(failed).toEqual(["no_unbounded_local_fallback_storm"]);
  });
});

describe("storm: what the storm chapter's figure claims", () => {
  const slots = (s: Setup) => Object.fromEntries(SR.NAMES.slice(0, s.workers).map((w) => [w, s.slots]));
  // Each preset's verdict, failing checks and job counts are printed on the page; storm_control must agree.
  test.each(SR.PRESETS.map((p) => [p.id, p] as const))("preset: %s", (_, p) => {
    const r = SR.run(p.setup);
    expect(SR.disagrees(p, r)).toBe("");
    expect(r.invariants.map((i) => i.name)).toEqual(Object.keys(SR.CHECKS));
    expect(r.all_passed).toBe(p.expect.failed.length === 0);
    const html = SR.render(r, p.setup, p);
    expect(html).toContain(p.expect.failed.length ? ">Fail<" : ">Pass<");
    for (const i of r.invariants) expect(html).toContain(i.detail.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;"));
  });
  test("the numbers the preset texts quote", () => {
    const preset = (id: string) => SR.PRESETS.find((p) => p.id === id) ?? fail(`no preset ${id}`);
    const fail = (what: string): never => {
      throw new Error(what);
    };
    const at = (id: string) => SR.run(preset(id).setup);
    const healthy = at("healthy");
    expect(healthy.summary).toMatchObject({ total_jobs: 24, p95_queue_wait_ms: 1000, p95_end_to_end_ms: 2000 });
    expect(Object.values(healthy.summary.per_worker_slot_utilization)).toEqual([1, 1, 1]);
    expect(healthy.events.filter((e) => e.event === "queued")).toHaveLength(12);
    const burst = at("burst");
    expect(SR.trace(burst, slots(preset("burst").setup)).peakQueue).toBe(64);
    expect(burst.config.max_queue_depth).toBe(64);
    const sick = at("sick");
    expect(sick.summary.per_worker_slot_utilization.bolt).toBe(0);
    expect(sick.invariants.find((i) => i.name === "no_ineligible_worker_selected")!.detail).toBe("1 ineligible worker(s) received no work");
    const strict = at("strict");
    expect(strict.events.filter((e) => e.event === "refused").every((e) => e.reason_code === "RCH-E301")).toBe(true);
    expect(at("queue").invariants.find((i) => !i.passed)!.violations).toEqual(["44/60 fell back (73.3% > 25.0% cap)"]);
  });
  // The timeline places every event on the clock from the stream alone. Across a grid of storms the replay must
  // agree with storm_control's own summary, never overfill a worker, and track the queue depth the events report.
  test("the replayed clock agrees with storm_control's summary", () => {
    const percentile = (xs: number[]) => {
      const v = [...xs].sort((a, b) => a - b);
      return v[Math.min(v.length - 1, Math.max(1, Math.ceil((95 * v.length) / 100)) - 1)] ?? 0;
    };
    let storms = 0;
    for (const agents of [12, 37, 100, 160])
      for (const workers of [2, 6])
        for (const sl of [1, 5, 12])
          for (const queue of [0, 4, 64])
            for (const bolt of ["healthy", "temporary_bypass"] as const)
              for (const strict of [false, true]) {
                const s: Setup = { agents, workers, slots: sl, queue, bolt, strict };
                const r = SR.run(s);
                const t = SR.trace(r, slots(s));
                storms++;
                expect(t.jobs).toHaveLength(agents);
                const waits: number[] = [];
                const ends: number[] = [];
                for (const j of t.jobs) {
                  // One terminal event per job, and time never runs backwards.
                  expect(j.events.filter((e) => e.event !== "queued" && e.event !== "started")).toHaveLength(1);
                  for (let k = 1; k < j.times.length; k++) expect(j.times[k]!).toBeGreaterThanOrEqual(j.times[k - 1]!);
                  const wait = j.queued !== undefined && j.start !== undefined ? j.start - j.queued : 0;
                  waits.push(wait);
                  ends.push(wait + (j.fate === "refused" || j.fate === "cancelled" ? 0 : SR.JOB_MS));
                }
                expect(percentile(waits)).toBe(r.summary.p95_queue_wait_ms);
                expect(percentile(ends)).toBe(r.summary.p95_end_to_end_ms);
                // Slots: a worker never holds more builds than it has, and its busy share matches the summary.
                const makespan = Math.max(1, ...t.jobs.filter((j) => j.fate === "remote").map((j) => j.end!));
                for (const w of SR.NAMES.slice(0, workers)) {
                  const bars = t.jobs.filter((j) => j.worker === w);
                  for (const b of bars) expect(bars.filter((o) => o.start! < b.end! && b.start! < o.end!).length).toBeLessThanOrEqual(sl);
                  expect(new Set(bars.map((b) => `${b.slot}@${b.start}`)).size).toBe(bars.length);
                  const busy = bars.reduce((n, b) => n + (b.end! - b.start!), 0);
                  expect(busy / (sl * makespan)).toBeCloseTo(r.summary.per_worker_slot_utilization[w]!, 9);
                }
                // The queue depth the replay tracks is the depth each queued and started event carries.
                let depth = 0;
                const seen = new Set<string>();
                for (const e of r.events) {
                  if (e.event === "queued") {
                    depth++;
                    seen.add(e.local_job_id);
                    expect(e.queue_depth).toBe(depth);
                  } else if (seen.has(e.local_job_id) && ["started", "fell_back", "cancelled"].includes(e.event)) {
                    depth--;
                    seen.delete(e.local_job_id);
                    if (e.event === "started") expect(e.queue_depth).toBe(depth);
                  }
                }
                expect(t.peakQueue).toBeLessThanOrEqual(Math.max(queue, 0));
                expect(t.peakLocal).toBeLessThanOrEqual(r.summary.local_fallbacks);
              }
    expect(storms).toBe(288);
  });
});

describe("hook: what the hook chapter's exchange claims", () => {
  const T = F.confidenceThreshold;
  // Each preset's verdict, the command Claude Code ends up running, and any stderr line are on the page.
  test.each(XH.PRESETS.map((p) => [p.id, p] as const))("preset: %s", (_, p) => {
    const r = XH.reply(p.command, p.extra, T);
    expect(XH.disagrees(p, r)).toBe("");
    const verdict = p.expect.outcome === "allow" ? "Runs locally" : "Rewritten for rch exec";
    expect(XH.verdict(p.command, r, p.why)).toContain(verdict);
    expect(XH.said(r, p.command)).toContain(verdict);
    if (p.expect.outcome === "allow") {
      expect(r.stdout).toBe("");
      return;
    }
    const out = JSON.parse(r.stdout).hookSpecificOutput;
    expect(out.hookEventName).toBe("PreToolUse");
    // Approved only when the line is the build alone; with a prefix or a pipe, the user's rules decide.
    expect(out.permissionDecision).toBe(p.expect.outcome === "rewrite" ? "allow" : undefined);
    // The agent's other tool fields survive the rewrite.
    for (const [k, v] of Object.entries(p.extra)) expect(out.updatedInput[k]).toEqual(v);
    // The highlighted insertions are exactly `rch exec -- `, and removing them gives back what the agent typed.
    const parts = XH.insertions(p.command, out.updatedInput.command);
    expect(parts.map(([s]) => s).join("")).toBe(out.updatedInput.command);
    expect(parts.filter(([, ins]) => !ins).map(([s]) => s).join("")).toBe(p.command);
    expect(parts.filter(([, ins]) => ins).every(([s]) => s === "rch exec -- ")).toBe(true);
    expect(parts.some(([, ins]) => ins)).toBe(true);
  });
  test("the ten-minute timeout and the description ride along in updatedInput", () => {
    const p = XH.PRESETS.find((x) => x.id === "test")!;
    expect(p.extra).toEqual({ timeout: 600000, description: "Run the API tests" });
    expect(JSON.parse(XH.reply(p.command, p.extra, T).stdout).hookSpecificOutput.updatedInput).toEqual({ command: "rch exec -- cargo test -p api", ...p.extra });
  });
  test("insertions are found even where the agent already typed rch exec", () => {
    expect(XH.insertions("rch exec -- ls && cargo build", "rch exec -- ls && rch exec -- cargo build")).toEqual([["rch exec -- ls && ", false], ["rch exec -- ", true], ["cargo build", false]]);
  });
  test("the command box reads back any command exactly as JSON wrote it", () => {
    // Control characters, quotes, backslashes, `\n` and `\u` look-alikes, and a lone surrogate, in every mix.
    const alphabet = ['"', "\\", "/", "n", "u", "0", "a", "\n", "\t", "\r", "\b", "\f", "\u0001", "\u001f", " ", "\ud800", "é", "`"];
    let seed = 7;
    const next = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
    for (let i = 0; i < 20_000; i++) {
      let s = "";
      for (let k = next(10); k >= 0; k--) s += alphabet[next(alphabet.length)];
      if (XH.fromBox(XH.toBox(s)) !== s) throw new Error(`round trip lost ${JSON.stringify(s)}`);
    }
  });
  test("a paste means what it meant where it was copied from", () => {
    // A line continuation pasted at the end of the box: the hook gets exactly what was pasted, and rewrites it so.
    const typed = "cargo build ";
    const pasted = "\\\n  --release";
    const box = typed + XH.fromPaste(pasted);
    expect(box).toBe("cargo build \\\\\\n  --release");
    expect(XH.fromBox(box)).toBe(typed + pasted);
    const r = XH.reply(XH.fromBox(box), {}, T);
    expect(r).toEqual(XH.reply(typed + pasted, {}, T));
    expect(XH.runs(XH.fromBox(box), r)).toBe("rch exec -- cargo build \\\n  --release");
    // Pasted between JSON escapes the box already holds: a printf's \n stays a backslash and an n.
    const at = 'echo \\"hi\\" && '.length;
    const held = 'echo \\"hi\\" && cargo build';
    const spliced = held.slice(0, at) + XH.fromPaste('printf "a\\nb" && ') + held.slice(at);
    expect(XH.fromBox(spliced)).toBe('echo "hi" && printf "a\\nb" && cargo build');
    // Text copied out of the box is box text already, and goes back as it was.
    expect(XH.fromPaste("cargo build\\ncargo test", "cargo build\\ncargo test")).toBe("cargo build\\ncargo test");
  });
  test("a real newline and a typed backslash-n read differently outside the JSON", () => {
    const text = (html: string) => html.replace(/<[^>]+>/g, "");
    const real = XH.verdict("cargo build\ncargo test", XH.reply("cargo build\ncargo test", {}, T), "");
    const typed = XH.verdict("cargo build\\ncargo test", XH.reply("cargo build\\ncargo test", {}, T), "");
    expect(real).toContain('<span class="xh-ctl" role="img" aria-label="newline">⏎</span>');
    expect(text(real)).toContain("cargo build⏎cargo test");
    expect(typed).not.toContain("xh-ctl");
    expect(text(typed)).toContain("cargo build\\ncargo test");
  });
  test("the classifier figure's rewrite agrees with the exchange for every preset", () => {
    for (const p of XH.PRESETS) {
      const real = XH.runs(p.command, XH.reply(p.command, p.extra, T));
      expect(rewrite(p.command, (JSON.parse(classifier.classify(p.command)) as Answer).hook, T) ?? p.command).toBe(real);
    }
  });
});

describe("catalog: what the fail-open chapter's explorer claims", () => {
  const all = EC.catalog();
  /** The text a reader sees in a piece of the figure's HTML. */
  const text = (html: string) => html.replace(/<[^>]+>/g, "").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"').replaceAll("&amp;", "&");
  const count = (xs: string[]) => Object.fromEntries([...new Set(xs)].sort().map((x) => [x, xs.filter((y) => y === x).length]));

  test("every code is listed once, under its namespace's letter", () => {
    for (const c of all) expect(c.code.startsWith(`RCH-${EC.NS[c.namespace].letter}`)).toBe(true);
    expect(new Set(all.map((c) => c.code)).size).toBe(all.length);
  });
  test("a root login and a partial scan have distinct explanations alongside the five existing mirror findings", () => {
    expect(EC.catalog("mirror_ownership").map((c) => [c.code, c.name])).toEqual([
      ["RCH-R700", "WorkerMirrorOwnershipHealthy"],
      ["RCH-R701", "WorkerMirrorOwnershipDrift"],
      ["RCH-R702", "WorkerMirrorOwnershipCheckUnavailable"],
      ["RCH-R703", "WorkerMirrorOwnershipUnprobeable"],
      ["RCH-R704", "MirrorOwnershipNoWorkers"],
      ["RCH-R705", "WorkerMirrorOwnershipSkippedRootUser"],
      ["RCH-R706", "WorkerMirrorOwnershipPartial"],
    ]);
    expect(EC.lookup("RCH-R705").human).toContain("root-owned mirror entries are expected");
    expect(EC.lookup("RCH-R706").human).toContain("scan hit its entry/time ceiling");
  });
  test("the categories split the catalog", () => {
    expect(EC.categoryNames()).toEqual([...new Set(all.map((c) => c.category))].sort());
    for (const g of EC.categoryNames()) expect(EC.catalog(g)).toEqual(all.filter((c) => c.category === g));
  });
  test("every code says what to do next; only reliability findings can need no action", () => {
    for (const c of all) expect(c.remediation.length).toBeGreaterThan(0);
    const calm = all.filter(EC.calm);
    expect(calm.length).toBeGreaterThan(0);
    expect(calm.every((c) => c.namespace === "reliability")).toBe(true);
    // requires_restart is a reliability field; the card shows it only there.
    for (const c of all) expect(c.requires_restart !== undefined).toBe(c.namespace === "reliability");
  });
  test.each(EC.PRESETS.map((p) => [p.code, p] as const))("preset %s", (code, p) => {
    expect(EC.disagrees(p, EC.lookup(code))).toBe("");
  });
  test("the presets, by label", () => {
    expect(EC.PRESETS.map((p) => `${p.label}: ${p.code} ${p.expect.name}`)).toEqual([
      "rchd isn’t running: RCH-I010 DaemonSocketRefused",
      "No free slots: RCH-I003 InsufficientSlots",
      "It ran here instead: RCH-I011 LocalFallback",
      "Strict mode refused: RCH-I012 ProofRefusal",
      "SSH timed out: RCH-E104 SshTimeout",
      "rsync failed: RCH-E400 TransferRsyncFailed",
      "Wrong OS or arch: RCH-I007 OsArchMismatch",
      "Disk pressure critical: RCH-R101 WorkerDiskPressureCritical",
    ]);
    expect(EC.PRESETS.some((p) => p.code === EC.FIRST)).toBe(true);
  });
  test("the overview draws every code once, in namespace bands, after its category's chip", () => {
    const html = EC.overview(all, EC.FIRST);
    const cells = [...html.matchAll(/data-code="([^"]+)"/g)].map((m) => m[1]);
    expect(cells.length).toBe(all.length);
    expect(new Set(cells)).toEqual(new Set(all.map((c) => c.code)));
    const groups = EC.groups(all);
    expect(groups.map((g) => g.name)).toEqual([
      "config", "network", "worker", "build", "transfer", "internal",
      "topology", "disk_pressure", "process_triage", "repo_convergence", "helper_compatibility", "rollout_posture", "schema_compatibility", "mirror_ownership",
      "admission", "capacity", "path_deps", "capability", "worker_binary", "telemetry", "daemon", "fallback", "proof", "self_test",
    ]);
    for (const g of groups) expect(html).toContain(`<b>${g.name}</b><span class="num">${g.codes.length}</span>`);
    expect([...html.matchAll(/aria-current="true"/g)].length).toBe(1);
    const n = count(all.map((c) => c.namespace));
    const calm = all.filter(EC.calm).length;
    expect(text(EC.legend(all))).toBe(`RCH-Eerror${n.error}RCH-Rreliability${n.reliability}RCH-Iincident${n.incident}no action needed${calm}`);
  });
  test("the card shows the code's own words, its steps in order, and a guide only where this site has one", () => {
    const e104 = EC.lookup("RCH-E104").explanation!;
    const card = EC.card(e104, Object.fromEntries(DOCS.map((d) => [d.slug, d.title])));
    expect(text(card)).toContain("RCH-E104SshTimeout");
    expect(text(card)).toContain("SSH command execution timed out");
    expect(text(card)).toContain("1Check network connectivity to the worker2Increase timeout in configuration3Verify worker is not overloaded");
    expect(card).toContain('href="/docs/ssh/"');
    expect(card).not.toContain("rch.dev");
    // The catalog's own links point at rch.dev; the page links only to guides it has.
    const docs = Object.fromEntries(DOCS.map((d) => [d.slug, d.title]));
    for (const c of all) {
      const html = EC.card(c, docs);
      expect(html).not.toContain("rch.dev");
      const slug = html.match(/href="\/docs\/([\w-]+)\/"/)?.[1];
      if (slug) expect(DOCS.some((d) => d.slug === slug)).toBe(true);
    }
    // A reliability code's description is its one step: the card says it once.
    const r101 = EC.card(EC.lookup("RCH-R101").explanation!, docs);
    expect(text(r101).split("rch gc --workers").length).toBe(2);
    expect(text(r101)).toContain("requires_restartfalse");
  });
  test("the terminal prints exactly what rch error explain prints, and the JSON is its --json envelope", () => {
    for (const code of [...EC.PRESETS.map((p) => p.code), "RCH-E001", "RCH-R601"]) {
      const e = EC.lookup(code);
      expect(text(EC.terminal(e, "text", F.apiVersion, 0))).toBe(`$ rch error explain ${code}${e.human!.replace(/\n$/, "")}`);
      const env = EC.envelope(e.explanation!, F.apiVersion, 1_796_000_000);
      expect(Object.keys(env)).toEqual(["api_version", "timestamp", "command", "success", "data"]);
      expect(env).toMatchObject({ api_version: "1.0", command: "error.explain", success: true });
      expect(text(EC.terminal(e, "json", F.apiVersion, 1_796_000_000))).toBe(`$ rch error explain ${code} --json${JSON.stringify(env, null, 2)}`);
    }
    expect(EC.lookup("RCH-I010").human).toContain("RCH-I010  DaemonSocketRefused\nCategory:     daemon ");
  });
  test("search finds by code, name and words", () => {
    expect(EC.matches(all, "E104")[0]!.code).toBe("RCH-E104");
    expect(EC.matches(all, "rch-i007")[0]!.code).toBe("RCH-I007");
    expect(EC.matches(all, "headroom").map((c) => c.code)).toEqual(["RCH-E216", "RCH-I014"]);
    expect(EC.matches(all, "rsync").map((c) => c.code)).toContain("RCH-E400");
    expect(EC.matches(all, "", "transfer").length).toBe(17);
    expect(EC.matches(all, "disk", "worker").every((c) => c.category === "worker")).toBe(true);
    expect(EC.matches(all, "zzzz")).toEqual([]);
  });
});
