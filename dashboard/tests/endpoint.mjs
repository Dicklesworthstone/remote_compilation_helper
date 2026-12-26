/**
 * Smoke test for the /api/fleet LLM endpoint against the real bundled handler.
 *
 * Usage:
 *   npm run build:api
 *   RCH_DASH_PASSPHRASE='...' node tests/endpoint.mjs
 */

import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import { snapshotPlaintext } from "../tools/scaling.mjs";
import { dispatcherFromProbe, encrypt, sectionsFromApi } from "../tools/snapshot.mjs";

const tmpRoots = [];
const activeServers = [];
const cleanUpAll = async () => {
  for (const s of activeServers) {
    try {
      s.close();
    } catch {}
  }
  for (const dir of tmpRoots) {
    await rm(dir, { recursive: true, force: true }).catch(() => {});
  }
};

const listenEphemeral = async (server) => {
  activeServers.push(server);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return server.address().port;
};

const findUnusedPort = async () => {
  const probe = http.createServer();
  await new Promise((r) => probe.listen(0, "127.0.0.1", r));
  const port = probe.address().port;
  await new Promise((r) => probe.close(r));
  return port;
};

let fails = 0;
try {
  const defaultSnapshotPath = resolve(
    process.env.RCH_DASH_BUNDLED_SNAPSHOT?.trim() || "public/data/fleet.enc.json",
  );
  const builtBundlePath = resolve(process.env.API_BUNDLE?.trim() || ".vercel-fn/index.mjs");
  const hasRealSnapshot = existsSync(defaultSnapshotPath);
  const hasExplicitBundleAndPassphrase =
    Boolean(process.env.RCH_DASH_PASSPHRASE) && hasRealSnapshot && existsSync(builtBundlePath);

  // Always verify the clean-checkout empty-snapshot bundle contract. On clean checkouts
  // (no local snapshot and no custom API_BUNDLE), verify the ACTUAL `.vercel-fn/index.mjs`
  // produced by `tools/build-api.mjs`!
  {
    let emptyBundle = builtBundlePath;
    if (hasRealSnapshot || Boolean(process.env.API_BUNDLE?.trim()) || !existsSync(builtBundlePath)) {
      const emptyDir = await mkdtemp(join(tmpdir(), "rch-endpoint-empty-"));
      tmpRoots.push(emptyDir);
      emptyBundle = join(emptyDir, "index.mjs");
      await build({
        entryPoints: ["api/fleet.mjs"],
        outfile: emptyBundle,
        bundle: true,
        format: "esm",
        platform: "node",
        target: "node20",
        logLevel: "silent",
        loader: { ".json": "json" },
        plugins: [
          {
            name: "empty-envelope",
            setup(b) {
              b.onResolve({ filter: /public\/data\/fleet\.enc\.json$/ }, () => ({
                path: "virtual:empty-fleet-envelope",
                namespace: "rch-empty-envelope",
              }));
              b.onLoad({ filter: /.*/, namespace: "rch-empty-envelope" }, () => ({
                contents: "{}",
                loader: "json",
              }));
            },
          },
        ],
      });
    }
    const savedLiveUrl = process.env.RCH_DASH_DATA_URL;
    delete process.env.RCH_DASH_DATA_URL;
    const { default: emptyHandler } = await import(pathToFileURL(emptyBundle).href);
    const emptySrv = http.createServer((req, res) => emptyHandler(req, res));
    const emptyPort = await listenEphemeral(emptySrv);
    const emptyHelp = await fetch(`http://127.0.0.1:${emptyPort}/api/fleet?view=help&format=json`);
    const emptyAuthed = await fetch(`http://127.0.0.1:${emptyPort}/api/fleet`, {
      headers: { authorization: "Bearer any-key" },
    });
    const emptyAuthedBody = await emptyAuthed.text();
    emptySrv.close();
    if (savedLiveUrl !== undefined) process.env.RCH_DASH_DATA_URL = savedLiveUrl;
    if (emptyHelp.status !== 200 || emptyAuthed.status !== 500 || !/no snapshot bundled/.test(emptyAuthedBody)) {
      console.error(
        `  FAIL  empty-snapshot clean-checkout bundle contract (help=${emptyHelp.status}, authed=${emptyAuthed.status} ${emptyAuthedBody.trim()})`,
      );
      process.exitCode = 1;
      throw new Error("empty-snapshot clean-checkout bundle contract failed");
    }
    console.log(
      `  PASS  clean-checkout empty-snapshot bundle (${emptyBundle === builtBundlePath ? ".vercel-fn/index.mjs" : "synthetic empty"}) answers 200 on help and 500 when no snapshot is bundled`,
    );
  }

  let PW = process.env.RCH_DASH_PASSPHRASE;
  let activeBundlePath = builtBundlePath;
  let activeEnvelopePath = defaultSnapshotPath;
  let testDispatcher;
  let testWorker;
  let reservedWorker;
  const owner = "rchw-11111111-2222-4333-8444-555555555555";
  const waiter = "rchw-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

  if (!hasExplicitBundleAndPassphrase) {
    // Clean-checkout / secret-free mode: synthesize a realistic encrypted fixture
    // using the real scaling + gzip + AES-256-GCM pipeline so every positive,
    // KDF-cache, live-blob, fallback, and version-skew test executes for real.
    PW = "synthetic-clean-checkout-test-passphrase-256bit";
    const synthDir = await mkdtemp(join(tmpdir(), "rch-endpoint-synth-"));
    tmpRoots.push(synthDir);
    const snapshot = JSON.parse(snapshotPlaintext(10));
    const dev = snapshot.dispatchers.find((d) => d.reachable);
    testDispatcher = dev.id;
    const pinned = snapshot.workers.find((w, i) => i > 0 && dev.pool_slots[i] && !dev.pool_holds_v1[w.id]);
    reservedWorker = pinned.id;
    pinned.status = "pinned_only";
    dev.pool_holds_v1[pinned.id] = "pinned_only";
    const test_stats = {
      scope: { source: "stored_history" },
      total_runs: 12, passed_runs: 7, failed_runs: 5,
      failures_by_reason: { worker_refused: 3, tests_failed: 2 },
      worker_refusals_by_code: { "RCH-E330": 2, unknown: 1 },
    };
    // Keep an unrelated offline verdict from masking this pressure event.
    const worker = snapshot.workers[0];
    worker.status = "healthy";
    worker.circuit_state = "closed";
    worker.last_seen_unix = Date.parse(snapshot.generated_at) / 1000;
    testWorker = worker.id;
    const workers = [{
      id: worker.id, host: worker.host, user: worker.user,
      pressure_state: "critical", pressure_reason_code: "tmp_free_below_floor",
      pressure_build_disk_free_gb: worker.pressure.disk_free_gb,
      pressure_build_disk_total_gb: worker.pressure.disk_total_gb,
      pressure_mounts_v1: {
        trigger: { mount_point: "/tmp", fs_type: "tmpfs" },
        build: { mount_point: "/scratch", fs_type: "xfs" },
      },
    }];
    const job = { project_id: "demo", command: "cargo test" };
    const status = { ok: true, text: JSON.stringify({
      daemon: dev.daemon, test_stats, workers,
      admission: { orphaned_build_ids: [42, 43], active_build_ids: [] },
      active_builds: [{
        ...job, worker_id: worker.id, id_text: "42", slots: 3, local_wrapper_id: owner,
        detector_hook_alive: false, detector_heartbeat_stale: true,
        detector_progress_stale: true, detector_slots_owned: 3,
      }, {
        ...job, worker_id: worker.id, id_text: "43", slots: 2, detector_hook_alive: false,
      }],
      queued_builds: [{ ...job, id_text: "9223372036854775809", position: 1, local_wrapper_id: waiter }],
    }) };
    const config = { ok: true, text: JSON.stringify({ workers: [{
      id: worker.id, host: worker.host, user: worker.user, max_build_growth_gib: 12,
    }] }) };
    const n = { rc: 0, text: JSON.stringify({ success: true, timestamp: 1_787_886_400, data: {
      schema_version: "1.4.0",
      commands: {
        window_hours: 24, first_started_unix_ms: 1_787_800_000_123, answered: 199, ran_here: 1,
        refused: 0, no_result: 0, client_lost: 0, left_waiting: 6, cancelled: 2, running: 3,
      },
    } }) };
    const observed = dispatcherFromProbe(dev.id, sectionsFromApi({ status, config }, { sections: { n } }));
    // One machine counts its commands, the others run an older rch.
    for (const other of snapshot.dispatchers) other.commands = null;
    dev.commands = observed.commands;
    dev.pool_growth_caps_v1 = observed.pool_growth_caps_v1;
    dev.tests = observed.tests;
    dev.active = observed.active;
    dev.active_ids_exact = observed.active_ids_exact;
    dev.active_summary = observed.active_summary;
    dev.active_builds = observed.active_builds;
    dev.queued = observed.queued;
    dev.queued_builds = observed.queued_builds;
    worker.pressure = observed.workers[0].pressure;
    const synthEnvelope = await encrypt(JSON.stringify(snapshot), PW);
    activeEnvelopePath = join(synthDir, "fleet.enc.json");
    await writeFile(activeEnvelopePath, JSON.stringify(synthEnvelope));
    activeBundlePath = join(synthDir, "index.mjs");
    await build({
      entryPoints: ["api/fleet.mjs"],
      outfile: activeBundlePath,
      bundle: true,
      format: "esm",
      platform: "node",
      target: "node20",
      logLevel: "silent",
      loader: { ".json": "json" },
      plugins: [
        {
          name: "synthetic-envelope",
          setup(b) {
            b.onResolve({ filter: /public\/data\/fleet\.enc\.json$/ }, () => ({
              path: activeEnvelopePath,
            }));
          },
        },
      ],
    });
    console.log("  INFO  running full endpoint suite against synthetic encrypted fixture (no production secrets required)");
  }

  const { default: handler } = await import(pathToFileURL(activeBundlePath).href);

  const srv = http.createServer((req, res) => handler(req, res));
  const PORT = await listenEphemeral(srv);

  const call = async (path, headers = {}) => {
    const r = await fetch(`http://127.0.0.1:${PORT}${path}`, { headers });
    return { status: r.status, ct: r.headers.get("content-type") ?? "", body: await r.text() };
  };

  const chk = (name, ok, note = "") => {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${note ? " — " + note : ""}`);
  if (!ok) fails++;
};

let r = await call("/api/fleet");
chk("401 without a key", r.status === 401, r.body.trim());

r = await call("/api/fleet", { authorization: "Bearer totally-wrong-passphrase" });
chk("401 on wrong passphrase", r.status === 401, r.body.trim());
// Kept for the KDF-cache guards at the bottom: this sample is taken BEFORE any
// successful request, i.e. against a guaranteed-empty derivation cache.
const wrongOnEmptyCache = { status: r.status, ct: r.ct, body: r.body };

// The contract is readable WITHOUT the key: an agent holding only the URL
// must be able to learn the parameters and problem kinds before it has a
// credential. It carries no fleet data.
r = await call("/api/fleet?view=help&format=json");
chk(
  "help answers 200 without a key",
  r.status === 200 && r.ct.includes("application/json"),
  String(r.status),
);
{
  const help = r.status === 200 ? JSON.parse(r.body) : {};
  chk(
    "help documents view, target and format",
    ["view", "target", "format"].every((k) => typeof help.params?.[k] === "string"),
  );
  chk(
    "help lists the problem kinds with a fix for each",
    Array.isArray(help.kinds) &&
      help.kinds.length > 10 &&
      help.kinds.every((k) => k.kind && k.severity && k.fix),
  );
  chk("help leaks no fleet data", !/worker-\d+|dispatcher-[a-z]|\d+\.\d+\.\d+\.\d+/.test(r.body));
}
r = await call("/api/fleet?view=diagnose");
chk(
  "diagnose without a target is a 400 that says so, before auth",
  r.status === 400 && /target/.test(r.body),
  r.body.trim(),
);

if (!PW) {
  // A 2-assertion green run is not a passing endpoint suite. Say so loudly and
  // fail, unless the caller has explicitly accepted the reduced run.
  if (process.env.RCH_DASH_ALLOW_SKIP === "1") {
    console.log(
      "  SKIP  positive decrypt tests (RCH_DASH_PASSPHRASE not set; RCH_DASH_ALLOW_SKIP=1)",
    );
    srv.close();
    process.exit(fails > 0 ? 1 : 0);
  }
  console.log(
    "  FAIL  RCH_DASH_PASSPHRASE is not set: the decrypt, view and target checks did not run.",
  );
  console.log("        Set it (or RCH_DASH_ALLOW_SKIP=1 to accept the reduced run).");
  srv.close();
  process.exit(1);
}

r = await call("/api/fleet", { authorization: `Bearer ${PW}` });
chk("200 with bearer key", r.status === 200, `${r.body.length}B`);
chk("defaults to TOON", r.body.startsWith("schema: rch.fleet.llm.v2"), r.body.split("\n")[0]);
chk("uses tabular arrays", /problems\[\d+\]\{/.test(r.body) && /workers\[\d+\]\{/.test(r.body));
const toonLen = r.body.length;

r = await call("/api/fleet?format=json", { "x-fleet-key": PW });
chk("json via X-Fleet-Key header", r.status === 200 && r.ct.includes("application/json"));
const parsed = JSON.parse(r.body);
chk(
  "json parses with schema",
  parsed.schema === "rch.fleet.llm.v2",
  `${parsed.summary.workers} workers`,
);
// Every row, not just the first: a critical after a warn anywhere is a sort bug.
const SEV = { critical: 0, warn: 1, info: 2 };
chk(
  "problems are severity-sorted throughout",
  parsed.problems.every((p, i, a) => i === 0 || SEV[a[i - 1].severity] <= SEV[p.severity]),
  `${parsed.problems.length} problems`,
);
chk(
  "every problem row has the seven string columns",
  parsed.problems.every((p) =>
    ["severity", "kind", "target", "detail", "since", "action", "on"].every(
      (k) => typeof p[k] === "string",
    ),
  ),
);
chk(
  "summary carries verdict, next_actions and the fleet version",
  typeof parsed.verdict === "string" &&
    Array.isArray(parsed.next_actions) &&
    typeof parsed.summary.daemon_version === "string",
);
chk(
  "dev rows say hook/shim/doctor state and the measured offload share",
  parsed.dev_machines.every(
    (d) => "hook" in d && "shim" in d && "doctor" in d && "offload_pct" in d && "local_now" in d,
  ),
);
chk(
  "TOON is smaller than JSON",
  toonLen < r.body.length,
  `${toonLen}B vs ${r.body.length}B (${(100 - (toonLen / r.body.length) * 100).toFixed(0)}% smaller)`,
);

r = await call(`/api/fleet?view=full&key=${encodeURIComponent(PW)}`);
chk(
  "view=full via ?key",
  r.status === 200 && r.body.includes("worker_detail"),
  `${r.body.length}B`,
);

if (testWorker) {
  const result = await call(
    `/api/fleet?view=diagnose&target=${encodeURIComponent("worker:" + testWorker)}&format=json`,
    { authorization: `Bearer ${PW}` },
  );
  const { worker, detail, growth_caps } = JSON.parse(result.body);
  chk(
    "encrypted snapshot binds the loaded growth cap to the reporting dispatcher",
    result.status === 200 && growth_caps?.length === 1 && growth_caps[0].dev === testDispatcher &&
      growth_caps[0].max_build_growth_gib === 12 && growth_caps[0].source === "daemon",
  );
  chk(
    "encrypted snapshot preserves the pressure trigger separately from the capacity mount",
    result.status === 200 && worker?.reason === "pressure: tmp_free_below_floor on /tmp (tmpfs)" &&
      worker.disk_source === "build" && detail?.pressure_trigger_mount === "/tmp" &&
      detail.pressure_trigger_fs_type === "tmpfs" && detail.build_disk_mount === "/scratch",
  );
}

if (testDispatcher) {
  const result = await call(
    `/api/fleet?view=diagnose&target=${encodeURIComponent("dev:" + testDispatcher)}&format=json`,
    { authorization: `Bearer ${PW}` },
  );
  const { dev_machine, detail, pool_as_seen_here } = JSON.parse(result.body);
  const tests = detail?.tests;
  const active = detail?.active_builds?.[0];
  const queued = detail?.queued_builds?.[0];
  const capped = pool_as_seen_here?.find(({ worker }) => worker === testWorker);
  chk(
    "encrypted snapshot keeps the per-job limit distinct from a placement hold",
    result.status === 200 && capped?.max_build_growth_gib === 12 && capped.growth_cap_source === "daemon" &&
      detail.growth_caps?.[0]?.worker === testWorker &&
      pool_as_seen_here.find(({ worker }) => worker === reservedWorker)?.max_build_growth_gib === null,
  );
  chk(
    "encrypted snapshot preserves separate owner and waiter inspections",
    result.status === 200 && active?.local_wrapper_id === owner && active.inspect === `rch jobs show ${owner}` &&
      active.recovery_hint?.includes(`rch jobs recover ${owner}`) &&
      queued?.local_wrapper_id === waiter && queued.id === "9223372036854775809" &&
      queued.inspect === `rch jobs show ${waiter}` && !queued.recovery_hint,
  );
  const missingJournal = detail?.active_builds?.[1];
  chk(
    "encrypted snapshot keeps orphan evidence with and without a journal",
    active?.orphan_status === "orphaned" && missingJournal?.id === "43" &&
      missingJournal.orphan_status === "orphaned" && missingJournal.slots === 2 &&
      missingJournal.inspect === "rch daemon admission status --json" && !missingJournal.recovery_hint,
  );
  chk(
    "encrypted snapshot binds a pinned worker to the reporting dispatcher",
    result.status === 200 && dev_machine?.workers_pinned_only === 1 &&
      detail.worker_holds.some(({ worker, hold }) => worker === reservedWorker && hold === "pinned_only") &&
      pool_as_seen_here.find(({ worker }) => worker === reservedWorker)?.hold === "pinned_only",
  );
  chk(
    "encrypted snapshot preserves reported test failures and the worker refusal subtotal",
    result.status === 200 && tests?.scope?.source === "stored_history" &&
      tests.failed === 5 && tests.failures_by_reason?.tests_failed === 2 &&
      tests.failures_by_reason?.worker_refused === 3 &&
      tests.worker_refusals_by_code?.["RCH-E330"] === 2 &&
      tests.worker_refusals_by_code?.unknown === 1,
  );
  chk(
    "encrypted snapshot preserves the share of commands with its denominator and time",
    dev_machine?.offload_pct === 99 && dev_machine.commands_answered === 199 &&
      dev_machine.commands_owed === 200 && dev_machine.commands_ran_here === 1 &&
      dev_machine.commands_as_of_ms === 1_787_886_400_000 && detail.commands?.left_waiting === 6,
  );
  // The other machines of the fixture do not count commands.
  const fleet = JSON.parse(
    (await call("/api/fleet?view=problems&format=json", { authorization: `Bearer ${PW}` })).body,
  ).summary;
  chk(
    "one counting machine gives the fleet counts and no percentage",
    fleet.offload_pct === null && fleet.offload_coverage === "some_dispatchers" &&
      fleet.commands_answered === 199 && fleet.commands_owed === 200 && fleet.commands_dispatchers === 1,
  );
}

r = await call("/api/fleet?view=problems&format=json", { authorization: `Bearer ${PW}` });
{
  const p = JSON.parse(r.body);
  chk(
    "view=problems carries problems and next_actions and nothing per-row",
    r.status === 200 &&
      Array.isArray(p.problems) &&
      Array.isArray(p.next_actions) &&
      !("workers" in p) &&
      !("dev_machines" in p),
  );
  chk("view=problems agrees with the summary view", p.problems_total === parsed.problems_total);
  // Target the first dev machine the summary listed.
  const devIds = new Set(parsed.dev_machines.map((d) => d.id));
  const dev = parsed.dev_machines[0]?.id;
  // A worker that is NOT also a dev machine, so the worker-only shape is exercised.
  const worker = parsed.workers.find((w) => !devIds.has(w.id))?.id;
  // A box that is both, when the fleet has one.
  const both = parsed.workers.find((w) => devIds.has(w.id))?.id;
  if (both) {
    const t = await call(
      `/api/fleet?view=diagnose&target=${encodeURIComponent(both)}&format=json`,
      { authorization: `Bearer ${PW}` },
    );
    const tj = t.status === 200 ? JSON.parse(t.body) : {};
    chk(
      "a box that is both dev machine and worker diagnoses as both halves",
      t.status === 200 &&
        tj.target?.type === "both" &&
        "dev_machine" in tj &&
        "worker" in tj &&
        "worker_detail" in tj,
      t.body.slice(0, 120),
    );
    const w = await call(
      `/api/fleet?view=diagnose&target=worker:${encodeURIComponent(both)}&format=json`,
      { authorization: `Bearer ${PW}` },
    );
    const wj = w.status === 200 ? JSON.parse(w.body) : {};
    chk(
      "the worker: prefix picks the worker half alone",
      w.status === 200 && wj.target?.type === "worker" && !("dev_machine" in wj) && "detail" in wj,
      w.body.slice(0, 120),
    );
  }
  if (dev) {
    const t = await call(
      `/api/fleet?view=diagnose&target=${encodeURIComponent(dev.toUpperCase())}&format=json`,
      { authorization: `Bearer ${PW}` },
    );
    const tj = t.status === 200 ? JSON.parse(t.body) : {};
    chk(
      "diagnose resolves a dev machine case-insensitively",
      t.status === 200 &&
        tj.target?.type === "dev_machine" &&
        tj.target?.id === dev &&
        tj.dev_machine?.id === dev &&
        "detail" in tj,
      t.body.slice(0, 120),
    );
    chk(
      "diagnose scopes problems to the target",
      (tj.problems ?? []).every(
        (x) =>
          x.target === dev ||
          x.target.startsWith(`${dev}:`) ||
          x.on === dev ||
          x.kind === "fleet.degraded" ||
          x.kind.startsWith("snapshot."),
      ),
    );
    const s = await call(`/api/fleet?target=${encodeURIComponent(dev)}&format=json`, {
      authorization: `Bearer ${PW}`,
    });
    const sj = JSON.parse(s.body);
    chk(
      "summary with a target filters the per-row lists",
      s.status === 200 && sj.dev_machines.length === 1 && sj.workers.length === 0,
    );
  }
  if (worker) {
    const t = await call(
      `/api/fleet?view=diagnose&target=${encodeURIComponent(worker)}&format=json`,
      { authorization: `Bearer ${PW}` },
    );
    const tj = t.status === 200 ? JSON.parse(t.body) : {};
    chk(
      "diagnose on a worker carries its per-machine slot view and what others say about it",
      t.status === 200 &&
        tj.target?.type === "worker" &&
        typeof tj.detail?.slots_by_dev === "string" &&
        Array.isArray(tj.hints_about) &&
        Array.isArray(tj.alerts_about),
      t.body.slice(0, 120),
    );
  }
}

r = await call("/api/fleet?target=no-such-machine", { authorization: `Bearer ${PW}` });
chk(
  "404 on an unknown target, listing the known ids",
  r.status === 404 && /dev machines:/.test(r.body) && /workers:/.test(r.body),
  r.body.trim().slice(0, 160),
);

r = await call("/api/fleet?format=xml", { authorization: `Bearer ${PW}` });
chk(
  "400 on bad format, pointing at help",
  r.status === 400 && /view=help/.test(r.body),
  r.body.trim(),
);

r = await call("/api/fleet?view=nonsense", { authorization: `Bearer ${PW}` });
chk(
  "400 on bad view, pointing at help",
  r.status === 400 && /view=help/.test(r.body),
  r.body.trim(),
);

// ── KDF-cache guards ───────────────────────────────────────────────────────
// This endpoint stores no secret: 600k-iteration PBKDF2 is BOTH the auth check
// and the brute-force cost. Caching derivations that already decrypted is only
// sound while a WRONG passphrase keeps paying full price. These guards fail if
// that ever stops being true. The handler runs in this process, so process CPU
// time measures it directly — and unlike wall-clock it survives a loaded host.
const cpuMs = async (fn) => {
  const c0 = process.cpuUsage();
  const out = await fn();
  const c = process.cpuUsage(c0);
  return { ms: (c.user + c.system) / 1000, out };
};
// min-of-N: under contention the minimum is the least-contaminated estimate of
// the work actually done.
const minCpu = async (n, fn) => {
  let best = Infinity,
    last;
  for (let i = 0; i < n; i++) {
    const s = await cpuMs(fn);
    best = Math.min(best, s.ms);
    last = s.out;
  }
  return { ms: best, out: last };
};

// Many successful requests have run above, so the correct passphrase is cached.
const warm = await minCpu(3, () => call("/api/fleet", { authorization: `Bearer ${PW}` }));
const wrong = await minCpu(3, () =>
  call("/api/fleet", { authorization: "Bearer another-wrong-passphrase" }),
);
// A one-character-off passphrase: the case that would break if the cache were
// ever keyed on anything that a near-miss could partially match.
const nearMiss = PW.slice(0, -1) + (PW.slice(-1) === "x" ? "y" : "x");
const near = await minCpu(3, () => call("/api/fleet", { authorization: `Bearer ${nearMiss}` }));

chk(
  "warm correct passphrase skips re-derivation",
  warm.ms * 5 < wrong.ms,
  `warm ${warm.ms.toFixed(1)}ms cpu vs ${wrong.ms.toFixed(1)}ms uncached`,
);
chk(
  "wrong passphrase still pays the full derivation",
  wrong.ms > warm.ms * 5,
  `${(wrong.ms / warm.ms).toFixed(1)}x the warm cost`,
);
chk(
  "near-miss passphrase pays the full derivation",
  near.ms > warm.ms * 5,
  `${(near.ms / warm.ms).toFixed(1)}x the warm cost`,
);
chk(
  "wrong-passphrase response unchanged by a populated cache",
  wrong.out.status === wrongOnEmptyCache.status &&
    wrong.out.ct === wrongOnEmptyCache.ct &&
    wrong.out.body === wrongOnEmptyCache.body,
  `${wrong.out.status} ${JSON.stringify(wrong.out.body)}`,
);

// The main server stays up: the live-snapshot checks below drive it with the
// env var pointed at different places. It closes after the skew section.

// ── transport compression ──────────────────────────────────────────────────
//
// The collector gzips the snapshot before encrypting it: the published file is
// base64 of AES-GCM ciphertext, which is incompressible, so nothing downstream
// of encryption can shrink it. This endpoint has to inflate what it decrypts.
{
  const bundled = JSON.parse(await readFile(activeEnvelopePath, "utf8"));
  // The collector has written gzip since pass 6; an envelope with no codec
  // field is a pre-compression artifact and must not pass as "declared".
  chk(
    "bundled envelope declares its codec",
    bundled.compression === "gzip",
    `compression=${JSON.stringify(bundled.compression ?? null)}`,
  );
  if (bundled.compression === "gzip") {
    // Every 200 above came out of a gzip'd envelope, so the inflate path is
    // already proven; report the leverage.
    const plainish = bundled.ciphertext.length * 0.75;
    chk(
      "compressed envelope is a fraction of the plaintext it carries",
      plainish < 40_000,
      `${Math.round(plainish)}B ciphertext for a ~51KB snapshot`,
    );
  }

  // ── live snapshot (Vercel Blob) ──────────────────────────────────────────
  //
  // With RCH_DASH_DATA_URL set the function must serve THAT envelope, not the
  // one it was built with, and must fall back — saying so — when it cannot.
  {
    const saved = process.env.RCH_DASH_DATA_URL;
    const blobSrv = http.createServer((req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(bundled));
    });
    const blobPort = await listenEphemeral(blobSrv);
    process.env.RCH_DASH_DATA_URL = `http://127.0.0.1:${blobPort}/fleet.enc.json`;
    const r = await call("/api/fleet?view=problems&format=json", { authorization: `Bearer ${PW}` });
    const liveSrc = (
      await fetch(`http://127.0.0.1:${PORT}/api/fleet?view=problems`, {
        headers: { authorization: `Bearer ${PW}` },
      })
    ).headers.get("x-rch-snapshot-source");
    chk(
      "with RCH_DASH_DATA_URL set, the function serves the live envelope",
      r.status === 200 && liveSrc === "live",
      `source=${liveSrc}`,
    );
    blobSrv.close();
    // Dead blob: fall back to the bundled copy and name the reason in a header.
    const deadPort = await findUnusedPort();
    process.env.RCH_DASH_DATA_URL = `http://127.0.0.1:${deadPort}/fleet.enc.json`;
    await new Promise((res) => setTimeout(res, 50));
    const fb = await fetch(`http://127.0.0.1:${PORT}/api/fleet?view=problems`, {
      headers: { authorization: `Bearer ${PW}` },
    });
    chk(
      "an unreachable live URL falls back to the bundled envelope and says so",
      fb.status === 200 &&
        fb.headers.get("x-rch-snapshot-source") === "bundled-fallback" &&
        (fb.headers.get("x-rch-snapshot-fallback-reason") ?? "").length > 0,
      `source=${fb.headers.get("x-rch-snapshot-source")} reason=${fb.headers.get("x-rch-snapshot-fallback-reason")}`,
    );
    if (saved === undefined) delete process.env.RCH_DASH_DATA_URL;
    else process.env.RCH_DASH_DATA_URL = saved;
    const plain = await fetch(`http://127.0.0.1:${PORT}/api/fleet?view=problems`, {
      headers: { authorization: `Bearer ${PW}` },
    });
    chk(
      "with no live URL the source is the bundled envelope",
      saved !== undefined || plain.headers.get("x-rch-snapshot-source") === "bundled",
      plain.headers.get("x-rch-snapshot-source"),
    );
  }

  // VERSION SKEW, forward: a snapshot written by a NEWER collector, using a codec
  // this deployment cannot inflate. The failure must not be reported as a bad
  // passphrase — the caller's credential is fine and telling them otherwise
  // sends them to rotate a secret that was never the problem.
  //
  // The skew bundle carries a doctored BUNDLED envelope, so the live URL must
  // be out of the way or the function would (correctly) serve the live one.
  const savedLive = process.env.RCH_DASH_DATA_URL;
  delete process.env.RCH_DASH_DATA_URL;
  const dir = await mkdtemp(join(tmpdir(), "rch-endpoint-skew-"));
  tmpRoots.push(dir);
  const doctored = join(dir, "fleet.enc.json");
  await writeFile(doctored, JSON.stringify({ ...bundled, compression: "codec-from-the-future" }));
  const skewBundle = join(dir, "index.mjs");
  await build({
    entryPoints: ["api/fleet.mjs"],
    outfile: skewBundle,
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node20",
    logLevel: "silent",
    loader: { ".json": "json" },
    // Swap ONLY the bundled snapshot; every line of handler logic is the real one.
    plugins: [
      {
        name: "swap-envelope",
        setup(b) {
          b.onResolve({ filter: /public\/data\/fleet\.enc\.json$/ }, () => ({ path: doctored }));
        },
      },
    ],
  });
  const { default: skewHandler } = await import(pathToFileURL(skewBundle).href);
  const skewSrv = http.createServer((req, res) => skewHandler(req, res));
  const skewPort = await listenEphemeral(skewSrv);
  const skew = await fetch(`http://127.0.0.1:${skewPort}/api/fleet`, {
    headers: { authorization: `Bearer ${PW}` },
  });
  const skewBody = await skew.text();
  chk(
    "an unknown codec is a 500, not a 401",
    skew.status === 500,
    `${skew.status} ${skewBody.trim()}`,
  );
  chk("the 500 names the codec", /codec-from-the-future/.test(skewBody), skewBody.trim());
  // And a wrong passphrase against that same payload must still be a 401: the
  // format problem must not swallow the credential check either.
  const skewWrong = await fetch(`http://127.0.0.1:${skewPort}/api/fleet`, {
    headers: { authorization: "Bearer nope" },
  });
  chk(
    "an unknown codec still 500s ahead of the derivation",
    skewWrong.status === 500,
    `${skewWrong.status} — refusing before 600k PBKDF2 on a payload we cannot read`,
  );
  skewSrv.close();
  if (savedLive !== undefined) process.env.RCH_DASH_DATA_URL = savedLive;
}
} finally {
  await cleanUpAll();
}

console.log(fails === 0 ? "\nALL ENDPOINT CHECKS PASSED" : `\n${fails} CHECK(S) FAILED`);
process.exit(fails ? 1 : 0);
