/**
 * Every number and list the site states about RCH, read from the repository at build time.
 *
 * Each reader fails the build when its source changes shape, so the site can't silently drift from the code.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

export const repoRoot = resolve(import.meta.dir, "../..");
const read = (path: string) => readFileSync(join(repoRoot, path), "utf8");

function fail(what: string): never {
  throw new Error(`facts: ${what}. The source changed shape; update site/src/facts.ts to match.`);
}
/** The first line git wrote to stderr when the last query failed. */
let gitError = "";
/** A git query in the repository, with dates a format asks for in local time given in UTC; "" when git fails. */
function git(...args: string[]) {
  let p: ReturnType<typeof Bun.spawnSync>;
  try {
    p = Bun.spawnSync(["git", "-C", repoRoot, ...args], { stdout: "pipe", stderr: "pipe", env: { ...process.env, TZ: "UTC" } });
  } catch {
    throw new Error("facts: git is not installed (or not on PATH); the build reads RCH's release tags and the engine's provenance from the repository's history");
  }
  if (p.exitCode === 0) return p.stdout!.toString().trim();
  gitError = p.stderr!.toString().trim().split("\n")[0] ?? "";
  return "";
}

const NUMBER_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"];
/** A count as the copy spells it: a word from zero to twenty, digits above. */
export const numberWord = (n: number) => NUMBER_WORDS[n] ?? String(n);

/** The body of the first `{ ... }` or `[ ... ]` block after `start`, by bracket depth. */
function block(text: string, start: string, open = "{", close = "}") {
  const at = text.indexOf(start);
  if (at < 0) fail(`missing "${start}"`);
  const from = text.indexOf(open, at + start.length - 1);
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    if (text[i] === open) depth++;
    else if (text[i] === close && --depth === 0) return text.slice(from + 1, i);
  }
  fail(`unbalanced block after "${start}"`);
}
const strings = (body: string) =>
  body
    .split("\n")
    .map((l) => l.replace(/\/\/.*$/, ""))
    .flatMap((l) => [...l.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]!));

/* ---------- Classifier: rch-common/src/patterns.rs ---------- */
const patterns = read("rch-common/src/patterns.rs");

export const keywords = strings(block(patterns, "pub static COMPILATION_KEYWORDS: &[&str] = &[", "[", "]"));
if (!keywords.includes("cargo") || keywords.length < 15) fail("COMPILATION_KEYWORDS looks wrong");

export const neverIntercept = strings(block(patterns, "pub static NEVER_INTERCEPT: &[&str] = &[", "[", "]"));
if (!neverIntercept.includes("cargo install") || !neverIntercept.includes("bun install")) fail("NEVER_INTERCEPT looks wrong");

/** CompilationKind variants, without `Job` (which only `rch exec --job` can produce). */
export const kinds = block(patterns, "pub enum CompilationKind {")
  .split("\n")
  .map((l) => l.trim())
  .filter((l) => /^[A-Z][A-Za-z]*,$/.test(l))
  .map((l) => l.slice(0, -1))
  .filter((k) => k !== "Job");
if (!kinds.includes("CargoTest") || kinds.length < 20) fail("CompilationKind looks wrong");

/* ---------- Transfer: rch-common/src/types.rs default_excludes() ---------- */
const types = read("rch-common/src/types.rs");
export const excludes = strings(block(types, "fn default_excludes() -> Vec<String> {"));
const firstSecret = excludes.indexOf(".cargo/credentials");
if (firstSecret < 0 || !excludes.includes("target/") || !excludes.includes("*.pem")) fail("default_excludes looks wrong");
/** The credential and key patterns: the tail of the list, from `.cargo/credentials` on. */
export const secretExcludes = excludes.slice(firstSecret);
export const buildExcludes = excludes.slice(0, firstSecret);

/* ---------- Selection: weights in types.rs, constants in rchd/src/selection.rs ---------- */
function weight(name: string) {
  const m = types.match(new RegExp(`fn default_weight_${name}\\(\\) -> f64 \\{[^}]*?([0-9.]+)\\s*\\}`));
  if (!m) fail(`default_weight_${name}`);
  return Number(m[1]);
}
const selection = read("rchd/src/selection.rs");
function constant(name: string) {
  const m = selection.match(new RegExp(`const ${name}: f64 = ([0-9.]+);`));
  if (!m) fail(`const ${name}`);
  return Number(m[1]);
}
/** The signals the balanced score weighs: every `default_weight_*` in types.rs, by its Rust name. */
export const signals = [...types.matchAll(/fn default_weight_(\w+)\(\) -> f64/g)].map((m) => m[1]!);
{
  // The selection figure draws each of these, and the page names them; a new one needs both.
  const drawn = ["speedscore", "slots", "health", "cache", "network", "priority", "disk"];
  const unknown = signals.filter((s) => !drawn.includes(s));
  if (unknown.length || signals.length !== new Set(signals).size) fail(`new selection weights (${unknown.join(", ")}); add them to weights, the selection figure and the page's list of signals`);
}
export const weights = {
  speed: weight("speedscore"),
  slots: weight("slots"),
  health: weight("health"),
  cache: weight("cache"),
  network: weight("network"),
  priority: weight("priority"),
  disk: weight("disk"),
  halfOpen: (() => {
    const m = types.match(/fn default_half_open_penalty\(\) -> f64 \{\s*([0-9.]+)\s*\}/);
    if (!m) fail("default_half_open_penalty");
    return Number(m[1]);
  })(),
  testBoost: constant("TEST_CACHE_BOOST"),
  testFromBuild: constant("TEST_BUILD_FALLBACK_FACTOR"),
  latencyHalfLife: constant("NETWORK_LATENCY_HALF_LIFE_MS"),
  preV3: constant("PRE_V3_MICROARCH_PENALTY"),
};
// The figure draws this exact formula; if the code's shape moves, the figure must move with it.
for (const term of [
  "weights.speedscore * speed_score",
  "weights.slots * slot_score * load_factor",
  "weights.health * health_score",
  "weights.cache * cache_score",
  "weights.network * network_score",
  "weights.priority * priority_score",
  "let load_factor = 1.0 - (utilization * 0.5);",
  "final_score += weights.disk * disk_headroom;",
])
  if (!selection.includes(term)) fail(`balanced score no longer contains "${term}"`);
for (const curve of ["1.0 - (hours - 1.0) * 0.1", "0.5 - (hours - 6.0) * (0.3 / 18.0)", "0.2 * (-((hours - 24.0) / 24.0)).exp()"])
  if (!selection.includes(curve)) fail(`cache warmth curve no longer contains "${curve}"`);

/* ---------- Circuit breaker defaults: types.rs ---------- */
function u(name: string) {
  const m = types.match(new RegExp(`fn default_circuit_${name}\\(\\) -> (?:u32|u64|f64) \\{[^}]*?([0-9.]+)\\s*\\}`));
  if (!m) fail(`default_circuit_${name}`);
  return Number(m[1]);
}
export const circuit = {
  failures: u("failure_threshold"),
  successes: u("success_threshold"),
  cooldown: u("open_cooldown_secs"),
  cooldownMax: u("open_cooldown_max_secs"),
  probes: u("half_open_max_probes"),
  /** Probes in a row that connect but whose command hangs: a host too loaded to run anything. */
  hungCommands: u("command_failure_threshold"),
  /** The share of recent results that opens the circuit, once there are at least `minSamples` of them. */
  errorRate: u("error_rate_threshold"),
  minSamples: Number(
    types.match(/self\.recent_results\.len\(\) >= (\d+) && self\.error_rate\(\) >= config\.error_rate_threshold/)?.[1] ?? fail("the error-rate sample floor"),
  ),
  window: Number(types.match(/const CIRCUIT_HISTORY_SIZE: usize = (\d+);/)?.[1] ?? fail("CIRCUIT_HISTORY_SIZE")),
};

/* ---------- Disk slots: types.rs ---------- */
export const disk = {
  floorGb: Number(types.match(/fn default_min_free_gb\(\) -> Option<f64> \{\s*Some\(([0-9.]+)\)/)?.[1] ?? fail("default_min_free_gb")),
  perSlotGb: Number(types.match(/fn default_disk_gb_per_slot\(\) -> f64 \{\s*([0-9.]+)/)?.[1] ?? fail("default_disk_gb_per_slot")),
};

/* ---------- `rch init`: rch/src/commands/init.rs ---------- */
export const initSteps = [...read("rch/src/commands/init.rs").matchAll(/"Step (\d+)\/(\d+): ([^"]+)"/g)].map((m) => m[3]!);
if (initSteps.length < 5 || !initSteps.some((s) => /hook/i.test(s))) fail("rch init steps");

/* ---------- Queue: rchd/src/config.rs ---------- */
const queueTimeout = Number(read("rchd/src/config.rs").match(/fn default_queue_timeout\(\) -> u64 \{\s*(\d+)/)?.[1] ?? fail("default_queue_timeout"));
export const queue = { timeout: queueTimeout };

/* ---------- Thresholds and exit codes ---------- */
/** CompilationConfig's default, the line just above the speed gate's `min_local_time_ms: 2000`. */
export const confidenceThreshold = Number(
  types.match(/confidence_threshold: ([0-9.]+),\s*min_local_time_ms: 2000,/)?.[1] ?? fail("default confidence_threshold"),
);
const hook = read("rch/src/hook.rs");
export const maxRemoteAttempts = Number(hook.match(/const DEFAULT_MAX_REMOTE_ATTEMPTS: u32 = (\d+);/)?.[1] ?? fail("DEFAULT_MAX_REMOTE_ATTEMPTS"));
if (!hook.includes('format!("{reason}; remote retries exhausted")')) fail("the exhausted-retries reason suffix");
if (!hook.includes("[rch] hook panicked; falling open.")) fail("the hook's panic line");
function exit(name: string) {
  const m = hook.match(new RegExp(`const ${name}: i32 = (\\d+);`));
  if (!m) fail(name);
  return Number(m[1]);
}
export const exits = {
  testFailures: exit("EXIT_TEST_FAILURES"),
  artifacts: exit("EXIT_ARTIFACT_TRANSFER_FAILED"),
  refused: exit("EXIT_REMOTE_REQUIRED_REFUSED"),
  signalBase: exit("EXIT_SIGNAL_BASE"),
};

/* ---------- The engine's `hook` export models the shared Unix hook policy with the default config ---------- */
// The classifier and wire types are compiled unchanged. The browser has no filesystem or operator
// configuration. Review the policy, fast path and both frontends when updating its default response.
const HOOK_PATH_DIGEST = "b72b70762bc35195";
const hookPolicy = "rch-common/src/hook_decision.rs";
export function verifyHookPath(source: (path: string) => string) {
  /** A top-level fn, from its signature to the closing brace at the start of a line. */
  const fn = (text: string, file: string, signature: string) => {
    const at = text.indexOf(`\n${signature}`);
    const end = at < 0 ? -1 : text.indexOf("\n}\n", at);
    if (end < 0) fail(`${file} no longer has a top-level "${signature}"`);
    return text.slice(at + 1, end + 2);
  };
  const cli = source("rch/src/hook.rs");
  const frontend = source("rch-hook/src/main.rs");
  const shared = source(hookPolicy).split("\n#[cfg(test)]\nmod tests {")[0]!;
  const process = fn(cli, "rch/src/hook.rs", "async fn process_hook(input: HookInput) -> HookOutput {");
  const write = fn(frontend, "rch-hook/src/main.rs", "fn write_decision(input: &str) {");
  // The CLI has already decoded HookInput. The lightweight frontend borrows
  // the JSON strings. Both adapters must delegate to the same decision.
  const command = "process_hook_command_with_jobs_hint(";
  for (const [caller, adapter] of [
    [process, "process_hook_with_jobs_hint("],
    [write, "process_hook_json_with_jobs_hint("],
  ] as const) {
    if (!caller.includes(`rch_common::hook_decision::${adapter}`) ||
        !fn(shared, hookPolicy, `pub fn ${adapter}`).includes(command))
      fail("both Unix hook frontends must reach the shared process_hook_command_with_jobs_hint decision");
  }
  fn(shared, hookPolicy, `pub fn ${command}`);
  const followed = [
    shared,
    fn(cli, "rch/src/hook.rs", "pub fn try_fast_passthrough() -> bool {"),
    fn(cli, "rch/src/hook.rs", "fn fast_passthrough_allows(input: &str) -> bool {"),
    fn(cli, "rch/src/hook.rs", "pub async fn run_hook() -> anyhow::Result<()> {"),
    process,
    fn(frontend, "rch-hook/src/main.rs", "fn run_hook() {"),
    write,
  ].join("\n");
  const digest = new Bun.CryptoHasher("sha256").update(followed).digest("hex").slice(0, 16);
  if (digest !== HOOK_PATH_DIGEST)
    throw new Error(
      `facts: the shared hook decision or one of its frontends changed. Review site/engine/src/hook.rs against ${hookPolicy}, rch/src/hook.rs and rch-hook/src/main.rs before recording HOOK_PATH_DIGEST "${digest}" and rebuilding the engine.`,
    );
}
verifyHookPath(read);
// The default config the export assumes: enabled, neither force flag, and an allowlist that admits every command base.
if (!/impl Default for GeneralConfig \{\s*fn default\(\) -> Self \{\s*Self \{\s*enabled: true,[^}]*force_local: false,\s*force_remote: false,/.test(types))
  fail("GeneralConfig's defaults (enabled, force_local, force_remote)");
if (!/#\[derive\([^)]*\bDefault\b[^)]*\)\]\s*pub struct JobsConfig \{/.test(types) || !block(types, "pub struct JobsConfig {").includes("pub intercept_enabled: bool,"))
  fail("job interception must be disabled by default");
{
  const bases = strings(block(types, "pub const BUILTIN_EXECUTION_BASES: &[&str] = &[", "[", "]"));
  const used = [...block(patterns, "pub fn command_base(&self) -> &'static str {").matchAll(/=> "([^"]+)"/g)].map((m) => m[1]!);
  const missing = used.filter((b) => b !== "job" && !bases.includes(b));
  if (used.length < 10 || missing.length) fail(`the default execution allowlist no longer admits ${missing.join(", ") || "every command base"}`);
}

/* ---------- Error catalog: rch-common/src/errors/catalog.rs ---------- */
const catalog = read("rch-common/src/errors/catalog.rs");
const codeNumbers = [...block(catalog, "pub const fn code_number(&self) -> u16 {").matchAll(/Self::[A-Za-z]+ => (\d+),/g)].map((m) => Number(m[1]));
export const errorCodes = codeNumbers.length;
if (errorCodes < 80) fail("error catalog count");
/** The catalog's ranges, from its module doc, with how many codes each holds. */
export const errorRanges = [...catalog.matchAll(/^\/\/! \| E(\d)0\d-E\d99 +\| (\w+) +\| ([^|]+?) +\|$/gm)]
  .slice(0, 6)
  .map((m) => {
    const hundred = Number(m[1]);
    return { range: `E${hundred}xx`, name: m[2]!, about: m[3]!, codes: codeNumbers.filter((n) => Math.floor(n / 100) === hundred).length };
  });
if (errorRanges.length !== 6 || errorRanges.reduce((s, r) => s + r.codes, 0) !== errorCodes) fail("error catalog ranges");

/* ---------- `rch error explain CODE --json`: the catalog's answer inside rch's JSON envelope ---------- */
// The catalog figure prints that envelope around the engine's answer, so it follows these lines.
const responseRs = read("rch-common/src/api/response.rs");
export const apiVersion = responseRs.match(/pub const API_VERSION: &str = "([^"]+)";/)?.[1] ?? fail("API_VERSION");
{
  const fields = [...block(responseRs, "pub struct ApiResponse<T: Serialize> {").matchAll(/pub (\w+):/g)].map((m) => m[1]);
  if (fields.join() !== "api_version,timestamp,request_id,command,success,data,error") fail(`ApiResponse's fields are now ${fields.join(", ")}`);
  const main = read("rch/src/main.rs");
  if (!main.includes('let response = ApiResponse::ok("error.explain", &explanation);')) fail("rch error explain --json no longer answers with ApiResponse::ok(\"error.explain\", …)");
  if (!/pub fn json_force<T: Serialize>\(&self, value: &T\)[^{]*\{\s*let json = serde_json::to_string_pretty\(value\)\?;/.test(read("rch/src/ui/context.rs")))
    fail("rch error explain --json is no longer pretty-printed by json_force");
}

/* ---------- Speed gate: rch/src/hook/speed_gate.rs ---------- */
const gate = read("rch/src/hook/speed_gate.rs");
if (!gate.includes("Opt-in: `compilation.local_slots > 0`")) fail("speed gate is no longer opt-in as described");
// The page says the gate exists for a dispatcher quicker than its workers, as the source's own notes do.
if (!/on a dispatcher faster\s*(?:\/\/!\s*)?than its workers/.test(gate)) fail("speed gate's reason (a dispatcher faster than its workers)");
const speedup = types.match(/fn default_speedup_threshold\(\) -> f64 \{\s*([0-9.]+)/);
if (!speedup) fail("default_speedup_threshold");
export const speedGate = {
  speedup: Number(speedup[1]),
  minLocalMs: 2000,
  minFreeMemoryPct: Number(gate.match(/LOCAL_MIN_FREE_MEMORY_PCT: u8 = (\d+);/)?.[1] ?? fail("LOCAL_MIN_FREE_MEMORY_PCT")),
  resampleDays: Number(gate.match(/RESAMPLE_AFTER_SECS: u64 = (\d+) \* 24 \* 3600;/)?.[1] ?? fail("RESAMPLE_AFTER_SECS")),
};
if (!types.includes("min_local_time_ms: 2000,")) fail("min_local_time_ms default");

/* ---------- The shim's recorded storm: rch/src/commands/shim.rs ---------- */
const shim = read("rch/src/commands/shim.rs");
const storm = shim.match(/(\d+) concurrent rustc on a (\d+)-thread host,\s*\/\/\/ each forking a ~(\d+)GB `rust-lld` — (\d+)GB of linkers, RAM and swap exhausted,\s*\/\/\/ and the box wedged at (\d+)% disk utilization for hours/);
if (!storm) fail("the shim's recorded storm");
/** The cap the cargo shim puts on every local build it runs: `CARGO_BUILD_JOBS`, defaulting to `RCH_LOCAL_MAX_JOBS` or this. */
const caps = [...shim.matchAll(/CARGO_BUILD_JOBS="\$\{\{?RCH_LOCAL_MAX_JOBS:-(\d+)\}\}?"/g)].map((m) => m[1]);
const capJobs = caps.length && caps.every((c) => c === caps[0]) ? caps : fail("the shim's local job cap (every shim should share one default)");
export const recordedStorm = {
  rustc: Number(storm[1]),
  threads: Number(storm[2]),
  linkerGb: Number(storm[3]),
  linkersGb: Number(storm[4]),
  diskPct: Number(storm[5]),
  capJobs: Number(capJobs[0]),
};

/* ---------- Measurements: benchmarks/baselines/hetzner2-nightly-09ee43b2d.ndjson ---------- */
export const benchFile = "benchmarks/baselines/hetzner2-nightly-09ee43b2d.ndjson";
interface Row {
  repo: string;
  host: string;
  toolchain: string;
  variant: string;
  scenario: string;
  iteration: number;
  duration_ms: number;
  exit: number;
}
const rows: Row[] = read(benchFile)
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l) as Row);
const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
function pick(repo: string, variant: string, scenario: string) {
  const hits = rows.filter((r) => r.repo === repo && r.variant === variant && r.scenario === scenario);
  if (!hits.length || hits.some((h) => h.exit !== 0)) fail(`bench row ${repo}/${variant}/${scenario}`);
  return { ms: mean(hits.map((h) => h.duration_ms)), runs: hits.length };
}
export const bench = {
  host: rows[0]!.host,
  toolchain: rows[0]!.toolchain,
  date: rows[0]!.toolchain.match(/(\d{4}-\d{2}-\d{2})/)?.[1] ?? "",
  rows: (["rch-workspace", "asupersync"] as const).flatMap((repo) =>
    (["cold-check", "cold-build", "incremental-check"] as const).map((scenario) => ({
      repo,
      scenario,
      stock: pick(repo, "stock", scenario),
      rch: pick(repo, "current-rch", scenario),
    })),
  ),
};

/* ---------- Classifier speed: benchmarks/baselines/profile_split.criterion.txt ---------- */
/** The range of per-call medians across every run in the file; batch_100 lines time 100 commands and are left out. */
export const classifierBench = (() => {
  const file = "benchmarks/baselines/profile_split.criterion.txt";
  const unit = (v: string, u: string) => Number(v) * (u === "ns" ? 1e-3 : u === "ms" ? 1e3 : 1);
  const per = read(file)
    .split("\n")
    .filter((l) => l.includes("time:") && !l.includes("batch_"))
    .map((l) => l.match(/\[[\d.]+ \S+ ([\d.]+) (ns|µs|ms) /))
    .filter((m): m is RegExpMatchArray => !!m)
    .map((m) => unit(m[1]!, m[2]!));
  if (per.length < 20) fail("classifier benchmark lines");
  return { file, runs: per.length, minUs: Math.min(...per), maxUs: Math.max(...per) };
})();

/* ---------- RABS, the opt-in build cache: rabs-*, rabsd and its qualification notes ---------- */
function counted(word: string) {
  const n = NUMBER_WORDS.indexOf(word.toLowerCase());
  return n >= 0 ? n : Number(word.replaceAll(",", "")) || fail(`a count spelled "${word}"`);
}
export const rabs = (() => {
  // The opt-in class-level ladder: comparisons per step, and the floor and replay ceiling at each step.
  const ladder = read("rabs-cas/src/serving_sample_gate/sprt_ladder.rs");
  const steps = (fn: string) => {
    const m = ladder.match(new RegExp(`fn ${fn}\\(self\\) -> u\\d+ \\{\\s*\\[([\\d_, ]+)\\]\\[self\\.step\\(\\)\\]`));
    if (!m) fail(`sprt_ladder.rs ${fn}`);
    return m[1]!.split(",").map((s) => Number(s.trim().replaceAll("_", "")));
  };
  const perStep = Number(ladder.match(/const PASSES_PER_STEP: u64 = ([\d_]+);/)?.[1]?.replaceAll("_", "") ?? fail("PASSES_PER_STEP"));
  const floors = steps("verification_bps").map((bps) => bps / 100);
  const ceilings = steps("replay_limit");
  if (floors.length !== 4 || ceilings.length !== 4 || floors[0] !== 100) fail("the SPRT ladder's steps");
  const sprt = ladder.match(/bernoulli-sprt-v1;p0=([\d.]+);p1=([\d.]+);alpha=([\d.]+);beta=([\d.]+);/) ?? fail("the SPRT parameters");
  // The step is the smallest run of clean comparisons that crosses the model's accept boundary; check the two agree.
  {
    const [p0, p1, alpha, beta] = [sprt[1], sprt[2], sprt[3], sprt[4]].map(Number) as [number, number, number, number];
    const crossing = Math.ceil(Math.log(beta / (1 - alpha)) / Math.log((1 - p1) / (1 - p0)));
    if (crossing !== perStep) fail(`PASSES_PER_STEP (${perStep}) no longer matches the SPRT parameters (${crossing})`);
  }

  // The per-action floor every served result passes, and the default replay ceiling.
  const live = read("rabsd/src/coord/live.rs");
  const policy = live.match(/const LIVE_SAMPLING_POLICY: SamplingPolicy = SamplingPolicy::sample_all\((\d+), ([\d_]+)\);/) ?? fail("LIVE_SAMPLING_POLICY");
  // The chapter says every verification must match; a lower pass rate would make that false.
  if (Number(policy[2]!.replaceAll("_", "")) !== 10_000) fail("LIVE_SAMPLING_POLICY no longer requires every comparison to match");
  const fixedLimit = Number(live.match(/pub const LIVE_REPLAY_INSTALL_LIMIT: u64 = (\d+);/)?.[1] ?? fail("LIVE_REPLAY_INSTALL_LIMIT"));

  const keyDomain = read("rabs-protocol/src/schema_registry.rs").match(/digest domain \\"(rabs\.action-key\.sha256\.v\d+)\\"/)?.[1] ?? fail("the action-key digest domain");
  const machines = [...read("rabs-action/src/state_machines.rs").matchAll(/^pub enum (\w+State) \{/gm)].map((m) => m[1]!);
  if (machines.length !== 4) fail("rabs-action's four state machines");
  // Every frame a worker can send the coordinator. The page says none of them commits a result.
  const workerFrames = [...block(read("rabs-protocol/src/worker_session.rs"), "pub enum WorkerFrame {").matchAll(/^ {4}([A-Z]\w*)\b/gm)].map((m) => m[1]!);
  if (workerFrames.length < 3 || !workerFrames.includes("PreparedOffer")) fail("rabs-protocol's WorkerFrame variants");
  if (workerFrames.some((f) => /commit|publish/i.test(f))) fail(`a worker frame can now commit or publish (${workerFrames.join(", ")}); rewrite the chapter's roles`);

  // The one whole-project measurement, from the qualification notes.
  const notesFile = "docs/rabs-rch-worker-cache.md";
  const notes = read(notesFile).replace(/\s+/g, " ");
  const when = notes.match(/Real Linux qualification on (\w+ \d+, \d{4})/)?.[1] ?? fail("the qualification date");
  const project = notes.match(/A full `(cargo check [^`]+)` run repeated this for all (\w+) eligible registry dependencies/) ?? fail("the qualified command");
  // The chapter restates these results in its own words.
  for (const said of [
    `all ${project[2]} registry metadata outputs matched stock bytes`,
    "Every invocation used a fresh Cargo target",
    "reported `fresh=false`",
    "passed all four original native Linux scenarios",
    "four-round public cache ladder through RCH/SSH",
  ])
    if (!notes.includes(said)) fail(`the qualification notes no longer say "${said}"`);
  const units = notes.match(/all (\w+) Cargo compiler units reported `fresh=false`/) ?? fail("the compiler units that ran");
  const scenarios = notes.match(/passed all (\w+) original native Linux scenarios/) ?? fail("the native scenarios");
  const tests = notes.match(/qualification includes ([\d,]+) Rust tests and ([\d,]+) launcher\/adapter tests, zero ignored\/skipped/) ?? fail("the qualification's test counts");

  return {
    sprt: { perStep, floors, ceilings, p0: Number(sprt[1]), p1: Number(sprt[2]), alpha: Number(sprt[3]), beta: Number(sprt[4]) },
    perAction: { comparisons: Number(policy[1]) },
    fixedLimit,
    keyDomain,
    machines,
    workerFrames,
    measured: {
      when,
      command: project[1]!,
      /** The counts as numbers: eligible registry dependencies, compiler units, native scenarios, tests. */
      depCount: counted(project[2]!),
      units: counted(units[1]!),
      scenarios: counted(scenarios[1]!),
      tests: { rust: counted(tests[1]!), launcher: counted(tests[2]!) },
    },
  };
})();

/* ---------- Version ---------- */
function cargoVersion() {
  const m = read("Cargo.toml").match(/\[workspace\.package\][^[]*?version = "([^"]+)"/);
  if (!m) fail("workspace version");
  return m[1]!;
}
/**
 * The latest published release: from GitHub when reachable, else the newest local release tag (vX.Y.Z) with the
 * day it was made, else the workspace version with no date.
 */
function release(): { version: string; date?: string } {
  let why: string;
  try {
    const p = Bun.spawnSync(["gh", "release", "view", "--json", "tagName,publishedAt", "-R", "Dicklesworthstone/remote_compilation_helper"], {
      stdout: "pipe",
      stderr: "pipe",
      timeout: 15_000,
    });
    if (p.exitCode === 0) {
      const j = JSON.parse(p.stdout.toString()) as { tagName: string; publishedAt: string };
      return { version: j.tagName.replace(/^v/, ""), date: j.publishedAt.slice(0, 10) };
    }
    why = p.stderr.toString().trim().split("\n")[0]?.split(/\.\s/)[0]?.slice(0, 100) || `gh exited ${p.exitCode ?? `on ${p.signalCode}`}`;
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    why = (e as { code?: string }).code === "ENOENT" ? "gh is not installed" : `gh's answer was unusable: ${message.slice(0, 100)}`;
  }
  // A release tag, not a pre-release or diagnostic one (v2.0.0-diag.…). Its creation date in UTC (the tagger's date for
  // an annotated tag, the commit's otherwise) is the day GitHub shows for the release.
  const tag = git("tag", "--list", "v*", "--sort=-v:refname")
    .split("\n")
    .find((t) => /^v\d+\.\d+\.\d+$/.test(t));
  if (tag) {
    const date = git("for-each-ref", "--format=%(creatordate:format-local:%Y-%m-%d)", `refs/tags/${tag}`);
    console.warn(`facts: GitHub's latest release is out of reach (${why}); using the newest local tag, ${tag}${date ? ` of ${date}` : ""}.`);
    return date ? { version: tag.replace(/^v/, ""), date } : { version: tag.replace(/^v/, "") };
  }
  console.warn(`facts: GitHub's latest release is out of reach (${why}) and there is no local release tag (vX.Y.Z); using Cargo.toml's workspace version.`);
  return { version: cargoVersion() };
}
export const latest = release();

/* ---------- The engine the page runs ---------- */
const engineDir = join(repoRoot, "site/engine/pkg");
/** The engine's state, which no change to facts.ts can fix: it is not built, or was built from older source. */
function stale(what: string): never {
  throw new Error(`facts: ${what}; run \`bun run wasm\``);
}
/**
 * engine/build.sh's digest of the engine's own code: the SHA-256 of `sha256sum`'s listing ("<hex>  <path>" lines) of
 * site/engine's src/**.rs, Cargo.toml, Cargo.lock and build.rs, in byte order.
 */
const engineCode = (() => {
  const dir = join(repoRoot, "site/engine");
  const sha = (data: string | Uint8Array) => new Bun.CryptoHasher("sha256").update(data).digest("hex");
  const files = [
    ...readdirSync(join(dir, "src"), { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".rs") && statSync(join(dir, "src", f)).isFile())
      .map((f) => `src/${f}`),
    ...["Cargo.toml", "Cargo.lock", "build.rs"].filter((f) => existsSync(join(dir, f))),
  ].sort();
  return sha(files.map((f) => `${sha(readFileSync(join(dir, f)))}  ${f}\n`).join(""));
})();
/** A valid Git commit alone cannot identify the engine wrapper or the policy it models. */
export function verifyEngineSource(name: string, sources: string[], code: string) {
  if (name === "hook") {
    for (const required of ["rch-common/src/patterns.rs", "rch-common/src/protocol.rs", hookPolicy])
      if (!sources.includes(required)) stale(`hook.source.txt omits ${required}`);
  }
  if (code !== engineCode) stale(`the ${name} engine is stale: site/engine's own code (src/, Cargo.toml, Cargo.lock, build.rs) changed after it was built`);
}

/** Both features produce rch_site_engine.wasm. The classifier alone cannot answer a hook event. */
export function verifyHookModule(module: WebAssembly.Module) {
  const functions = WebAssembly.Module.exports(module).filter((entry) => entry.kind === "function").map((entry) => entry.name);
  for (const required of ["classify", "hook"])
    if (!functions.includes(required)) stale(`hook_bg.wasm does not export ${required}`);
}

/**
 * A package's provenance (engine/build.sh writes it): the newest commit that touched the RCH sources it
 * compiles or models, the commit date, those sources' paths and the digest of the engine's own code.
 */
function provenance(name: string, file: string, outputs: string[]) {
  if (![file, ...outputs].every((f) => existsSync(join(engineDir, f)))) stale(`the ${name} engine package is not built`);
  const [line = "", list = "", code = ""] = readFileSync(join(engineDir, file), "utf8").trim().split("\n");
  const [built = "", date = ""] = line.split(" ");
  const sources = list.split(" ").filter(Boolean);
  if (!/^[0-9a-f]{40}(\+dirty)?$/.test(built) || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !sources.length || !/^[0-9a-f]{64}$/.test(code))
    stale(`engine/pkg/${file} is not "<commit> <date>", a line of source paths and the engine code's digest`);
  verifyEngineSource(name, sources, code);
  if (name === "hook") verifyHookModule(new WebAssembly.Module(readFileSync(join(engineDir, "hook_bg.wasm"))));
  const commit = built.replace(/\+dirty$/, "");
  const now = git("log", "-1", "--format=%H %cs", "--", ...sources);
  if (!now) {
    if (!git("rev-parse", "--git-dir"))
      throw new Error(`facts: ${repoRoot} is not a git checkout (${gitError}); the engine's provenance is checked against the repository's history, so build from a clone`);
    throw new Error(`facts: git has no commit for the ${name} package's sources (${sources.join(" ")}); engine/build.sh's sources() should name the files the package compiles`);
  }
  if (now !== `${commit} ${date}`)
    stale(`the ${name} engine is stale: it was built from ${commit.slice(0, 8)} (${date}), but ${sources.join(" ")} are now at ${now.slice(0, 8)} (${now.split(" ")[1]})`);
  if (built.endsWith("+dirty")) console.warn(`facts: the ${name} engine was built with uncommitted changes to ${sources.join(" ")} (ALLOW_DIRTY=1); the page names ${commit.slice(0, 8)}.`);
  return { commit, date };
}
export const engine = { dir: engineDir, ...provenance("classifier", "source.txt", ["classifier.js", "classifier_bg.wasm"]) };

/**
 * The other packages engine/build.sh makes from the same crate, one per Cargo feature, each fetched only by the
 * figure that needs it: `hook` (the classifier plus the hook's reply), `catalog` (`rch error explain`), `rabs` (the
 * live dependency planner and action key), `storm` (storm_control's simulation and invariants).
 */
export const ENGINE_PACKAGES = ["hook", "catalog", "rabs", "storm"] as const;
export type EnginePackage = (typeof ENGINE_PACKAGES)[number];
export const enginePackages = Object.fromEntries(
  ENGINE_PACKAGES.map((name) => [name, { wasm: join(engineDir, `${name}_bg.wasm`), ...provenance(name, `${name}.source.txt`, [`${name}.js`, `${name}_bg.wasm`]) }]),
) as Record<EnginePackage, { wasm: string; commit: string; date: string }>;

/* ---------- The rabs package follows one step of rabsd's live edge ---------- */
// engine/src/rabs.rs narrows the keyed environment on the local lane the way the edge does before keying.
{
  const request = read("rabsd/src/edge/server/rustc_request.rs");
  if (!/if !remote_requested \{\s*plan\.narrow_to_source_env_reads\(&package\.source_env_reads\);\s*\}/.test(request))
    fail("rabsd no longer narrows the local lane's environment with narrow_to_source_env_reads (engine/src/rabs.rs follows it)");
  if (!read("rabsd/src/edge/live_facts.rs").includes("names.extend(rabs_key::live_dependency::source_env_reads(bytes));"))
    fail("rabsd no longer collects source_env_reads from every captured file (engine/src/rabs.rs follows it)");
}

/** What the client figures need, embedded in the home page as JSON. */
export const clientFacts = {
  weights,
  confidenceThreshold,
  excludes: { build: buildExcludes, secret: secretExcludes },
  engine: {
    commit: engine.commit.slice(0, 8),
    date: engine.date,
    /** build.ts adds each package's content-hashed `wasm` address. */
    packages: Object.fromEntries(ENGINE_PACKAGES.map((name) => [name, { commit: enginePackages[name].commit.slice(0, 8), date: enginePackages[name].date }])) as Record<
      EnginePackage,
      { commit: string; date: string }
    >,
  },
};
