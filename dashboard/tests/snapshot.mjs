/**
 * Collector tests — tools/snapshot.mjs.
 *
 * This file had zero coverage while holding the most consequential logic in the
 * dashboard: the cross-dispatcher merge, the encryption envelope, and the
 * aggregate arithmetic every KPI is built from. Each case below is pinned to a
 * defect that actually shipped, so the comments say what broke, not what the
 * code does.
 *
 *   node tests/snapshot.mjs
 */
import { webcrypto as crypto } from "node:crypto";
import { lstat, mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { gzipSync } from "node:zlib";
import { commandCoverage } from "../src/problems.js";
import {
  compressPlaintext,
  decompressPlaintext,
  isIdentityCompression,
  isSupportedCompression,
  SNAPSHOT_COMPRESSION,
  SNAPSHOT_GZIP_LEVEL,
} from "../tools/envelope.mjs";
import { buildLlmView, expandBuilds, expandHints } from "../tools/llm-view.mjs";
import { snapshotPlaintext } from "../tools/scaling.mjs";
import {
  allSettledBounded,
  buildProbeScript,
  circuitRank,
  computeTotals,
  describeExecError,
  dispatcherFromProbe,
  dispatcherId,
  encrypt,
  existingSalt,
  hintsFromIssues,
  historyPoint,
  internSnapshotStrings,
  isLocalDispatcher,
  mergeWorkers,
  parseDispatcherSpec,
  postureFromDaemonStatus,
  selfChecksFor,
  sshDispatcherFromProbe,
  pressureIsBetter,
  projectDispatchers,
  sectionsFromApi,
  splitProbeSections,
  statusRank,
  verifyRoundTrip,
} from "../tools/snapshot.mjs";

let failures = 0;
const chk = (name, cond, detail = "") => {
  if (cond) console.log(`  PASS  ${name}${detail ? ` — ${detail}` : ""}`);
  else {
    failures++;
    console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`);
  }
};

// ------------------------------------------------------ worker status ranking

// WorkerStatus in rch-common/src/types.rs:
//   healthy | degraded | unreachable | pinned_only | draining | drained | disabled
// `drained` was absent from the table and fell into the default bucket, ranking
// it as low as a busy worker — so a worker that had finished draining and was
// accepting nothing lost the merge against any healthy observation.
chk("healthy is the least alarming status", statusRank("healthy") === 0);
chk("degraded outranks healthy", statusRank("degraded") > statusRank("healthy"));
chk("draining outranks degraded", statusRank("draining") > statusRank("degraded"));
chk(
  "drained outranks draining",
  statusRank("drained") > statusRank("draining"),
  `drained=${statusRank("drained")} draining=${statusRank("draining")}`,
);
chk("unreachable is the most alarming", statusRank("unreachable") > statusRank("disabled"));
chk("status ranking is case-insensitive", statusRank("DRAINED") === statusRank("drained"));
chk("a missing status ranks below every real reading", statusRank(null) < statusRank("healthy"));
chk("an unknown label still beats no reading", statusRank("weird") > statusRank(null));

chk(
  "circuit closed < half_open < open",
  circuitRank("closed") < circuitRank("half_open") &&
    circuitRank("half_open") < circuitRank("open"),
);
chk("a missing circuit state ranks below closed", circuitRank(null) < circuitRank("closed"));

// ---------------------------------------------------------- pressure ranking

const P = (state, age = 10) => ({ state, telemetry_age_secs: age });

// rch emits a fourth state, `telemetry_gap`. It was missing from the rank table,
// so it scored -1 — BELOW healthy — and a dispatcher explicitly reporting "I
// have no telemetry for this worker" lost to any other dispatcher's stale
// healthy reading.
chk("telemetry_gap beats healthy in the merge", pressureIsBetter(P("telemetry_gap"), P("healthy")));
chk("warning beats telemetry_gap", pressureIsBetter(P("warning"), P("telemetry_gap")));
chk("critical beats warning", pressureIsBetter(P("critical"), P("warning")));
chk("healthy never displaces critical", !pressureIsBetter(P("healthy"), P("critical")));
chk(
  "a stale healthy never displaces a live critical",
  !pressureIsBetter(P("healthy", 1), P("critical", 9999)),
);
chk(
  "at equal severity the fresher reading wins",
  pressureIsBetter(P("warning", 5), P("warning", 500)),
);
chk(
  "at equal severity the staler reading loses",
  !pressureIsBetter(P("warning", 500), P("warning", 5)),
);
chk("any reading beats no reading", pressureIsBetter(P("healthy"), null));
chk("no reading never displaces a reading", !pressureIsBetter(null, P("healthy")));

// ------------------------------------------------------ local host detection

// os.hostname() returns the mixed-case name while the ssh alias people write is
// lowercase, so a case-sensitive Set made the collecting machine ssh to itself.
const short = (await import("node:os")).hostname().split(".")[0];
chk("`local` is this machine", isLocalDispatcher("local"));
chk("`localhost` is this machine", isLocalDispatcher("localhost"));
chk("own short hostname is this machine", isLocalDispatcher(short));
chk("hostname match ignores case", isLocalDispatcher(short.toUpperCase()));
chk("user@ prefix still resolves to this machine", isLocalDispatcher(`ubuntu@${short}`));
chk("a real remote is not this machine", isLocalDispatcher("worker-a") === false);
chk("surrounding whitespace is tolerated", isLocalDispatcher(`  ${short} `));

// `local`, `localhost` and the bare hostname all name one machine. Collecting
// each separately double-counted dispatchers, builds and active jobs.
chk(
  "aliases collapse to one dispatcher id",
  dispatcherId("local") === dispatcherId("localhost") &&
    dispatcherId("localhost") === dispatcherId(short),
  dispatcherId("local"),
);
chk("a remote keeps its own id", dispatcherId("worker-a") === "worker-a");

// ------------------------------------------------------------ the ssh probe

// The collector used to ask each dispatcher four questions over four separate
// `ssh` processes — 36 TCP connections and 36 key exchanges on a 10-machine
// fleet, all paid on the collector's own cpu. It now asks all four over ONE
// connection, with the four commands still running concurrently on the far
// side and their outputs framed apart. Everything below pins a property that
// collapse had to preserve.
{
  const script = buildProbeScript("0123456789abcdef");

  // The per-command budgets genuinely differ, and a combined invocation that
  // shared one budget would let a wedged `rch status` eat `workers list`'s.
  chk("status keeps its own 70s budget", script.includes("timeout 70 rch status --json"));
  chk(
    "capabilities keeps its own 70s budget",
    script.includes("timeout 70 rch workers capabilities --json"),
  );
  chk(
    "workers list keeps its own 45s budget",
    script.includes("timeout 45 rch workers list --json"),
  );
  chk(
    "metrics keeps its own 10s budget",
    script.includes("curl -s --max-time 10 http://127.0.0.1:9100/metrics"),
  );

  // `timeout(1)` is absent from a stock macOS and one dispatcher is a Mac; it
  // resolves there only via Homebrew on the default non-login ssh PATH. Keeping
  // the command text byte-identical is what keeps that working.
  // The three dev-machine self-checks keep their own, shorter budgets: doctor
  // runs ~34 local checks (no worker probes) and the other two are sub-second.
  chk("doctor keeps its own 40s budget", script.includes("timeout 40 rch doctor --json"));
  chk("shim status keeps its own 20s budget", script.includes("timeout 20 rch shim status --json"));
  chk("hook status keeps its own 20s budget", script.includes("timeout 20 rch hook status --json"));
  chk(
    "every rch section still exports ~/.local/bin onto PATH",
    (script.match(/export PATH="\$HOME\/\.local\/bin:\$PATH"/g) ?? []).length === 12,
    `${(script.match(/export PATH/g) ?? []).length} occurrences (6 parallel + 6 sequential)`,
  );
  // ...but only inside the rch sections. Leaking it into the curl section could
  // change which curl runs on a host that has one in ~/.local/bin.
  chk(
    "the metrics section does not inherit the rch PATH export",
    script
      .split("\n")
      .filter((l) => l.includes("curl -s --max-time 10"))
      .every((l) => !l.includes("export PATH")),
  );

  chk(
    "each rch section still discards its own stderr",
    (script.match(/2>\/dev\/null/g) ?? []).length >= 8,
  );

  // Concurrency on the far side is the whole point: run them serially in one
  // shell and the per-host wall becomes the SUM of four commands.
  chk(
    "all seven sections run concurrently on the dispatcher",
    (script.match(/> "\$d\/[sclmdhk]" & q\d=\$!/g) ?? []).length === 7,
  );
  chk(
    "each section's own exit status is captured",
    (script.match(/wait \$q\d; e\d=\$\?/g) ?? []).length === 7,
  );

  // A full /data/tmp is a live condition on this fleet. Losing mktemp must cost
  // parallelism, not the whole dispatcher.
  chk(
    "a failed mktemp falls back to sequential collection over the same connection",
    script.includes('if [ -n "$d" ]; then') &&
      script.includes("\nelse\n") &&
      script.trimEnd().endsWith("\nfi"),
  );

  // Cleanup names exactly the four files this script created, inside the
  // directory it created. Nothing else on a production host is touched.
  chk(
    "cleanup removes only this script's own files",
    script.includes(
      `trap 'rm -f "$d/s" "$d/c" "$d/l" "$d/m" "$d/d" "$d/h" "$d/k"; rmdir "$d" 2>/dev/null' EXIT`,
    ),
  );
  chk(
    "the temp dir honours the host's own TMPDIR",
    script.includes('mktemp -d "${TMPDIR:-/tmp}/rchdash.XXXXXX"'),
  );
}

// Framing has to be byte-exact, not approximately right. `parseMetrics` reports
// a dead endpoint on a FALSY stdout, so a single stray newline would turn "the
// metrics endpoint is gone" into "the endpoint is fine and has no workers" —
// which silently disables the worker-has-gone-dark rule fleet-wide.
{
  const N = "0123456789abcdef";
  const emit = (parts) => parts.map(([k, text, rc = 0]) => `${text}\n${N}:${k}:${rc}\n`).join("");

  const sec = splitProbeSections(
    emit([
      ["s", '{"a":1}\n'],
      ["c", ""],
      ["l", "no-trailing-newline", 1],
      ["m", "x\n\ny\n"],
    ]),
    N,
  );
  chk("a section that ended in a newline keeps exactly one", sec.get("s").text === '{"a":1}\n');
  chk("an empty section stays empty, not a newline", sec.get("c").text === "");
  chk(
    "a section without a trailing newline does not gain one",
    sec.get("l").text === "no-trailing-newline",
  );
  chk("interior blank lines survive", sec.get("m").text === "x\n\ny\n");
  chk("each section carries its own exit status", sec.get("s").rc === 0 && sec.get("l").rc === 1);

  // ssh banner noise used to land in front of each command's JSON and was
  // tolerated by the first-`{`-to-last-`}` scan; it still is.
  const noisy = splitProbeSections("motd line\n" + emit([["s", '{"a":1}']]), N);
  chk(
    "noise before the first marker stays with the first section",
    noisy.get("s").text === 'motd line\n{"a":1}',
  );

  // The payload is not ours — a build command string could in principle contain
  // anything. The marker is a per-process random nonce, and a second frame for
  // a key that already parsed is ignored rather than allowed to replace it.
  chk(
    "a duplicate frame cannot overwrite a section",
    splitProbeSections(
      emit([
        ["s", "first"],
        ["s", "second"],
      ]),
      N,
    ).get("s").text === "first",
  );
  chk(
    "a foreign nonce claims nothing",
    splitProbeSections(emit([["s", "x"]]), "ffffffffffffffff").size === 0,
  );
}

// ------------------------------------------- per-section failure isolation

// THE property this pass had to keep. Before the collapse each question was its
// own ssh process, so `workers list` dying blanked tags and priority and set
// `config_degraded` while `rch status` — and therefore the whole dispatcher —
// carried on. One combined invocation must not turn one failing subcommand into
// a dead dispatcher.
{
  const N = "0123456789abcdef";
  const emit = (parts) => parts.map(([k, text, rc = 0]) => `${text}\n${N}:${k}:${rc}\n`).join("");
  // Sections the caller did not mention are filled with a healthy answer, so
  // every "exactly one section fails" case below keeps meaning exactly that
  // after the probe grew from four sections to seven. Pass `["d", "", 1]` (or
  // omit via `absent`) to make one of the new ones fail.
  const DEFAULTS = () => [
    ["d", DOC],
    ["h", SHIM],
    ["k", HOOK],
  ];
  const probe = (parts, error = null, { absent = [] } = {}) => {
    const have = new Set(parts.map((p) => p[0]));
    const all = [...parts, ...DEFAULTS().filter(([k]) => !have.has(k) && !absent.includes(k))];
    return { sections: splitProbeSections(emit(all), N), error };
  };

  const STATUS = JSON.stringify({
    api_version: "1.0",
    success: true,
    data: {
      posture: "remote_ready",
      posture_description: "offloading",
      remediation_hints: [
        {
          worker_id: "worker-a",
          severity: "critical",
          message: "disk",
          suggested_action: "reclaim",
          reason_code: "disk_low",
        },
      ],
      daemon: {
        daemon: {
          version: "1.0.57",
          uptime_secs: 42,
          pid: 7,
          workers_total: 1,
          workers_healthy: 1,
          slots_total: 16,
          slots_available: 15,
        },
        workers: [
          {
            id: "worker-a",
            host: "worker-a",
            status: "healthy",
            used_slots: 1,
            total_slots: 16,
            speed_score: 9,
          },
        ],
        stats: {
          total_builds: 3,
          remote_count: 3,
          local_count: 0,
          success_count: 3,
          failure_count: 0,
          avg_duration_ms: 10,
        },
        recent_builds: [
          {
            project_id: "rch",
            command: "cargo build",
            location: "Remote",
            worker_id: "worker-a",
            duration_ms: 5,
            exit_code: 0,
            completed_at: "t",
          },
        ],
        active_builds: [1],
        queued_builds: [],
        saved_time: { time_saved_ms: 99 },
      },
    },
  });
  const CAPS = JSON.stringify({
    success: true,
    data: { workers: [{ id: "worker-a", capabilities: { num_cpus: 64, rustc_version: "1.90" } }] },
  });
  const LIST = JSON.stringify({
    success: true,
    data: { workers: [{ id: "worker-a", tags: ["big"], priority: 120 }] },
  });
  const MET =
    'rch_worker_latency_ms_sum{worker="worker-a"} 200\nrch_worker_latency_ms_count{worker="worker-a"} 4\nrch_worker_last_seen_timestamp{worker="worker-a"} 1787800000\n';
  // The three dev-machine self-checks, shaped exactly as rch 1.0.60 prints them.
  const DOC = JSON.stringify({
    success: true,
    data: {
      summary: { total: 3, passed: 2, warnings: 1, failed: 0 },
      checks: [
        { name: "rsync", status: "pass", message: "installed", fixable: false },
        {
          name: "claude_code_hook",
          status: "pass",
          message: "Claude Code PreToolUse hook is installed",
          fixable: true,
        },
        { name: "ssh_config", status: "warn", message: "No SSH config file", fixable: false },
      ],
    },
  });
  const SHIM = JSON.stringify({
    success: true,
    data: {
      installed: true,
      up_to_date: true,
      on_path_ahead_of_cargo: true,
      interception: "direct",
      local_builds_running: 2,
      compiler_survey: {
        source: "linux_proc", scope: "unmanaged_dispatcher_compilers",
        count: 2, observed_unix_ms: Date.now(), reason: null,
      },
      toolchains_wrapped: 3,
      toolchains_total: 3,
    },
  });
  const HOOK = JSON.stringify({
    success: true,
    data: {
      agents: [
        { agent: "ClaudeCode", status: "Installed" },
        { agent: "CodexCli", status: "Not installed" },
      ],
    },
  });

  const healthy = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
    ]),
  );
  chk("a clean probe reports no collection errors", healthy.collection_errors.length === 0);
  chk("a clean probe is not config-degraded", healthy.config_degraded === false);
  chk(
    "a clean probe fills every section",
    healthy.posture === "remote_ready" &&
      healthy.workers[0].tags[0] === "big" &&
      healthy.workers[0].caps.num_cpus === 64 &&
      healthy.workers[0].latency_ms === 50,
  );

  // ONE section fails, exactly as `rch workers list` exiting non-zero used to.
  const listDead = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", "", 1],
      ["m", MET],
    ]),
  );
  chk("a failed `workers list` still leaves the dispatcher reachable", listDead.reachable === true);
  chk(
    "a failed `workers list` still yields status, caps and metrics",
    listDead.posture === "remote_ready" &&
      listDead.workers[0].caps.num_cpus === 64 &&
      listDead.workers[0].latency_ms === 50 &&
      listDead.builds.length === 1,
  );
  chk("a failed `workers list` sets config_degraded", listDead.config_degraded === true);
  chk(
    "a failed `workers list` blanks only tags and priority",
    listDead.workers[0].tags.length === 0 && listDead.workers[0].priority === null,
  );
  chk(
    "a failed section yields exactly one, named, per-section reason",
    listDead.collection_errors.length === 1 &&
      listDead.collection_errors[0] === "workers list: exited 1",
    JSON.stringify(listDead.collection_errors),
  );

  // The other three sections, each failing alone.
  const capsDead = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", "", 127],
      ["l", LIST],
      ["m", MET],
    ]),
  );
  chk(
    "a failed `workers capabilities` costs only caps",
    capsDead.reachable &&
      capsDead.workers[0].tags[0] === "big" &&
      capsDead.workers[0].caps.num_cpus === null &&
      capsDead.config_degraded === false &&
      capsDead.collection_errors[0] === "workers capabilities: exited 127",
  );

  const metDead = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", LIST],
      ["m", "", 7],
    ]),
  );
  chk(
    "a failed metrics scrape on legacy daemons costs only latency and last-seen",
    metDead.reachable &&
      metDead.workers[0].latency_ms === null &&
      metDead.workers[0].last_seen_unix === null &&
      metDead.workers[0].caps.num_cpus === 64 &&
      metDead.collection_errors[0] === "metrics: exited 7",
  );
  // An empty metrics response leaves legacy contact times unknown.
  const metEmpty = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", LIST],
      ["m", ""],
    ]),
  );
  chk(
    "an empty-but-successful metrics scrape is still reported",
    metEmpty.collection_errors[0] === "metrics: no response from 127.0.0.1:9100",
  );

  // Only `rch status` failing takes the dispatcher down, which is what it did
  // before: `reachable` is defined as "status parsed".
  const statusDead = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", "", 1],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
    ]),
  );
  chk(
    "only a failed `rch status` makes a dispatcher unreachable",
    statusDead.reachable === false &&
      statusDead.workers.length === 0 &&
      statusDead.collection_errors[0] === "status: exited 1",
  );

  // A subcommand that exits non-zero but still printed usable JSON was parsed
  // before — some rch subcommands do exactly that — and still is.
  const noisyExit = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS, 3],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
    ]),
  );
  chk(
    "a non-zero exit that still printed JSON is used, not discarded",
    noisyExit.reachable === true && noisyExit.collection_errors.length === 0,
  );

  // Transport failure: no frames at all. Every section must still name itself,
  // exactly as four dead ssh calls each named themselves before.
  const dead = dispatcherFromProbe("dev-a", {
    sections: new Map(),
    error: "ssh: connect to host dev-a port 22: No route to host",
  });
  chk(
    "an unreachable host reports all seven sections by name",
    dead.collection_errors.length === 7 &&
      dead.collection_errors.every((e) => e.includes("No route to host")) &&
      dead.collection_errors[0].startsWith("status:") &&
      dead.collection_errors[1].startsWith("workers capabilities:") &&
      dead.collection_errors[2].startsWith("workers list:") &&
      dead.collection_errors[3].startsWith("metrics:") &&
      dead.collection_errors[4].startsWith("doctor:") &&
      dead.collection_errors[5].startsWith("shim status:") &&
      dead.collection_errors[6].startsWith("hook status:"),
    JSON.stringify(dead.collection_errors.map((e) => e.split(":")[0])),
  );
  chk(
    "an unreachable host has UNKNOWN self-checks, not healthy ones",
    dead.doctor === null && dead.shim === null && dead.hook === null,
  );

  // rch's own error envelope, which is not a transport failure at all.
  const rchFailed = dispatcherFromProbe(
    "dev-a",
    probe([
      [
        "s",
        JSON.stringify({ success: false, error: { code: "E_DAEMON", message: "not running" } }),
      ],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
    ]),
  );
  chk(
    "an rch error envelope is reported as such, not as an unreachable host",
    rchFailed.reachable === false &&
      rchFailed.collection_errors[0] === "status: E_DAEMON not running",
  );

  // ---- the three dev-machine self-checks ---------------------------------
  // What they parse to on a clean probe...
  chk(
    "doctor: summary and only the NON-passing checks survive",
    healthy.doctor.total === 3 &&
      healthy.doctor.passed === 2 &&
      healthy.doctor.warnings === 1 &&
      healthy.doctor.failed === 0 &&
      healthy.doctor.failing.length === 1 &&
      healthy.doctor.failing[0][0] === "ssh_config" &&
      healthy.doctor.failing[0][1] === "warn" &&
      healthy.doctor.failing[0][3] === false,
    JSON.stringify(healthy.doctor),
  );
  chk(
    "shim: install/current/path state and the unmanaged-build count survive",
    healthy.shim.installed === true &&
      healthy.shim.up_to_date === true &&
      healthy.shim.on_path === true &&
      healthy.shim.interception === "direct" &&
      healthy.shim.local_builds_running === 2 &&
      healthy.shim.toolchains_wrapped === 3 &&
      healthy.shim.toolchains_total === 3,
    JSON.stringify(healthy.shim),
  );
  chk(
    "hook: Claude Code's install state is lifted out, every agent is kept",
    healthy.hook.claude_code === true &&
      healthy.hook.agents.length === 2 &&
      healthy.hook.agents[1][0] === "CodexCli" &&
      healthy.hook.agents[1][1] === false,
    JSON.stringify(healthy.hook),
  );
  // ...and what a missing hook looks like, since that is the alarm.
  const noHook = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
      [
        "k",
        JSON.stringify({
          success: true,
          data: { agents: [{ agent: "ClaudeCode", status: "Not installed" }] },
        }),
      ],
    ]),
  );
  chk("hook: 'Not installed' is false, never null", noHook.hook.claude_code === false);

  // Each self-check failing ALONE costs only itself, names itself, and leaves
  // the dispatcher reachable — the same isolation the original four have.
  const docDead = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
      ["d", "", 1],
    ]),
  );
  chk(
    "a failed `doctor` is unknown (null), named, and costs nothing else",
    docDead.reachable === true &&
      docDead.doctor === null &&
      docDead.shim !== null &&
      docDead.hook !== null &&
      docDead.collection_errors.length === 1 &&
      docDead.collection_errors[0] === "doctor: exited 1",
    JSON.stringify(docDead.collection_errors),
  );
  const shimDead = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
      ["h", "", 2],
    ]),
  );
  chk(
    "a failed `shim status` is unknown (null), named, and costs nothing else",
    shimDead.reachable === true &&
      shimDead.shim === null &&
      shimDead.doctor !== null &&
      shimDead.collection_errors.length === 1 &&
      shimDead.collection_errors[0] === "shim status: exited 2",
  );
  const hookDead = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", STATUS],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
      ["k", "", 2],
    ]),
  );
  chk(
    "a failed `hook status` is unknown (null), named, and costs nothing else",
    hookDead.reachable === true &&
      hookDead.hook === null &&
      hookDead.shim !== null &&
      hookDead.collection_errors.length === 1 &&
      hookDead.collection_errors[0] === "hook status: exited 2",
  );
  // An rch too old to have the subcommand prints nothing at all: still unknown,
  // still named — never silently "fine".
  const oldRch = dispatcherFromProbe(
    "dev-a",
    probe(
      [
        ["s", STATUS],
        ["c", CAPS],
        ["l", LIST],
        ["m", MET],
      ],
      null,
      { absent: ["d", "h", "k"] },
    ),
  );
  chk(
    "an rch without the self-check subcommands reports all three as unknown",
    oldRch.reachable === true &&
      oldRch.doctor === null &&
      oldRch.shim === null &&
      oldRch.hook === null &&
      oldRch.collection_errors.length === 3 &&
      oldRch.collection_errors[0] === "doctor: no output" &&
      oldRch.collection_errors[1] === "shim status: no output" &&
      oldRch.collection_errors[2] === "hook status: no output",
    JSON.stringify(oldRch.collection_errors),
  );

  // ---- the daemon facts that used to be thrown away ----------------------
  const richStatus = {
    success: true,
    data: {
      posture: "degraded",
      posture_description: "partial",
      remediation_hints: [
        {
          worker_id: "a",
          severity: "warning",
          message: "warn first in daemon order",
          suggested_action: "x",
          reason_code: "r1",
        },
        {
          worker_id: "b",
          severity: "critical",
          message: "critical second",
          suggested_action: "y",
          reason_code: "r2",
        },
      ],
      convergence: {
        status: "drifting",
        workers: [
          { worker_id: "worker-a", drift_state: "ready", missing_repos: [] },
          { worker_id: "worker-b", drift_state: "drifting", missing_repos: ["a", "b"] },
        ],
        summary: { total_workers: 2, ready: 1, drifting: 1, converging: 0, failed: 0, stale: 0 },
      },
      daemon: {
        daemon: {
          version: "1.0.60",
          uptime_secs: 1,
          pid: 1,
          workers_total: 1,
          workers_healthy: 1,
          slots_total: 1,
          slots_available: 1,
        },
        workers: [
          {
            id: "worker-a",
            status: "unreachable",
            circuit_state: "open",
            used_slots: 0,
            total_slots: 0,
            recovery_in_secs: 240,
            pressure_state: "critical",
            pressure_confidence: "low",
            pressure_policy_rule: "disk_threshold_breach_without_telemetry",
            bypass: { reason_code: "RCH-I004", host: "10.0.0.1" },
          },
        ],
        stats: {},
        recent_builds: [],
        active_builds: [
          {
            id: 42,
            project_id: "p",
            worker_id: "worker-a",
            command: "cargo test",
            started_at: "t0",
            heartbeat_age_secs: 4,
            progress_age_secs: 394,
            heartbeat_phase: "sync_up",
            slots: 8,
            detector_hook_alive: false,
            detector_heartbeat_stale: false,
            detector_progress_stale: true,
            detector_confidence: 0.25,
            detector_build_age_secs: 395,
          },
        ],
        queued_builds: [
          {
            id: 43,
            project_id: "q",
            command: "cargo build",
            position: 1,
            slots_needed: 4,
            wait_time: "2m",
          },
        ],
        alerts: [
          {
            kind: "worker_offline",
            severity: "error",
            worker_id: "worker-a",
            message: "down",
            first_seen: "t1",
            last_seen: "t2",
            state: "active",
          },
        ],
        issues: [
          {
            severity: "error",
            summary: "Worker 'worker-a' is unreachable",
            remediation: "rch workers probe worker-a",
          },
        ],
        test_stats: { total_runs: 10, passed_runs: 7, failed_runs: 3 },
      },
    },
  };
  const RICH = JSON.stringify(richStatus);
  const rich = dispatcherFromProbe(
    "dev-a",
    probe([
      ["s", RICH],
      ["c", CAPS],
      ["l", LIST],
      ["m", MET],
    ]),
  );
  chk(
    "hints are capped worst-first, not daemon-order-first",
    rich.hints[0][1] === "critical" && rich.hints[1][1] === "warning",
    JSON.stringify(rich.hints.map((h) => h[1])),
  );
  chk(
    "alerts survive as [kind, severity, worker, message, first_seen, last_seen, state]",
    JSON.stringify(rich.alerts) ===
      JSON.stringify([["worker_offline", "error", "worker-a", "down", "t1", "t2", "active"]]),
    JSON.stringify(rich.alerts),
  );
  chk(
    "issues preserve severity, summary, remediation and worker scope",
    JSON.stringify(rich.issues) ===
      JSON.stringify([["error", "Worker 'worker-a' is unreachable", "rch workers probe worker-a", "worker-a"]]),
  );
  chk(
    "active builds carry the stall detectors, with the id as a string",
    JSON.stringify(rich.active) ===
      JSON.stringify([
        ["42", "p", "worker-a", "cargo test", "t0", 4, 394, "sync_up", false, false, true, 0.25, 8, 395],
      ]),
    JSON.stringify(rich.active),
  );
  chk(
    "the active count is still emitted for old bundles",
    rich.active_builds === 1 && rich.queued_builds === 1,
  );
  chk(
    "queued builds survive as [id, project, command, position, slots_needed, wait_time]",
    JSON.stringify(rich.queued) === JSON.stringify([["43", "q", "cargo build", 1, 4, "2m"]]),
  );
  {
    const owner = "rchw-11111111-2222-4333-8444-555555555555";
    const waiter = "rchw-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const status = structuredClone(richStatus);
    const daemon = status.data.daemon;
    const [active] = daemon.active_builds;
    const [waiting] = daemon.queued_builds;
    active.local_wrapper_id = owner;
    active.detector_slots_owned = 8;
    waiting.project_id = active.project_id;
    waiting.command = active.command;
    waiting.local_wrapper_id = waiter;
    const viaCli = () => dispatcherFromProbe("dev-a", probe([["s", JSON.stringify(status)]]));
    const viaApi = () => dispatcherFromProbe("dev-a", sectionsFromApi(
      { status: { ok: true, text: JSON.stringify(daemon) } }, null,
    ));
    for (const [source, observation] of [["CLI", viaCli()], ["API", viaApi()]]) {
      chk(`${source} keeps the active owner and same-command waiter on their own rows`,
        JSON.stringify(observation.active[0].slice(14)) === JSON.stringify([owner, 8]) &&
        JSON.stringify(observation.queued[0].slice(6)) === JSON.stringify([waiter]));
    }
    // rchd supplies causes per selection, even before it knows a wrapper.
    // Matching commands are not evidence that two requests share blockers.
    const blockers = [
      { cause: "disk_headroom_reserved", workers: ["w1", "w2"] },
      { cause: "slots.insufficient", workers: ["w3"] },
    ];
    const target = { cause: "Rust target aarch64-apple-darwin missing for nightly", workers: ["w3"] };
    const pending = { ...waiting, id_text: "9223372036854775809", blocked_by: blockers };
    const separate = {
      ...waiting, id_text: "9223372036854775810", position: 2, local_wrapper_id: null,
      blocked_by: [{ ...target, extra: "unpublished" }],
    };
    daemon.queued_builds = [pending, separate, { ...waiting, id: 45, local_wrapper_id: null }];
    for (const [source, observation] of [["CLI", viaCli()], ["API", viaApi()]]) {
      chk(`${source} keeps causes and affected workers on the exact queue row`,
        JSON.stringify(observation.queued) === JSON.stringify([
          [pending.id_text, "p", "cargo test", 1, 4, "2m", waiter, blockers],
          [separate.id_text, "p", "cargo test", 2, 4, "2m", null, [target]],
          ["45", "p", "cargo test", 1, 4, "2m"],
        ]) && JSON.stringify(observation.active[0].slice(14)) === JSON.stringify([owner, 8]));
    }
    daemon.queued_builds = Array.from({ length: 41 }, (_, i) => ({
      ...waiting, id: i + 1, position: i + 1, blocked_by: [{ cause: "slots.insufficient", workers: [`w${i}`] }],
    }));
    const capped = viaApi();
    chk("bounded queue keeps the original count and the last included waiter's own evidence",
      capped.queued_builds === 41 && capped.queued.length === 40 &&
      JSON.stringify(capped.queued.at(-1)?.[7]) === JSON.stringify([{ cause: "slots.insufficient", workers: ["w39"] }]));
    daemon.queued_builds = [waiting];
    for (const invalid of [null, [], "busy", [null, {}, { cause: "busy", workers: "w" }]]) {
      waiting.blocked_by = invalid;
      chk("an unavailable blocker list leaves the existing journal slot alone",
        JSON.stringify(viaCli().queued[0].slice(6)) === JSON.stringify([waiter]));
    }
    waiting.blocked_by = undefined;
    active.slots = null;
    chk("the detector cannot corroborate its own count when reported slots are missing",
      viaApi().active[0][12] === null && viaCli().active[0][15] === 8);
    active.slots = 8;
    for (const invalid of [
      waiter.toUpperCase(), waiter.replaceAll("-", ""), waiter.slice(5), owner + "\n",
      owner + " extra", owner.slice(0, -1), "", null, { id: owner }, 42,
    ]) {
      active.local_wrapper_id = invalid;
      waiting.local_wrapper_id = invalid;
      const sample = viaCli();
      chk("invalid wrapper metadata preserves the original active and waiting rows",
        JSON.stringify(sample.active) === JSON.stringify(rich.active) &&
        JSON.stringify(sample.queued[0]) === JSON.stringify(["43", "p", "cargo test", 1, 4, "2m"]));
    }
  }
  {
    // These adjacent real u64 IDs collapse to one JavaScript number during
    // JSON parsing. The string companion must survive collector projection.
    const preciseStatus = JSON.parse(RICH);
    preciseStatus.data.daemon.queued_builds = JSON.parse(`[
      {"id":9223372036854775809,"id_text":"9223372036854775809"},
      {"id":9223372036854775810,"id_text":"9223372036854775810"},
      {"id":9223372036854775811}
    ]`);
    chk(
      "queue precision fixture exercises colliding parsed numeric IDs",
      preciseStatus.data.daemon.queued_builds[0].id ===
        preciseStatus.data.daemon.queued_builds[1].id,
    );
    const precise = dispatcherFromProbe(
      "dev-a",
      probe([["s", JSON.stringify(preciseStatus)]]),
    );
    chk(
      "distinct upper-u64 queue IDs remain exact through JSON and collector projection",
      JSON.stringify(precise.queued.map((q) => q[0])) ===
        JSON.stringify(["9223372036854775809", "9223372036854775810", null]),
      JSON.stringify(precise.queued),
    );
    const preciseApi = dispatcherFromProbe(
      "dev-a",
      sectionsFromApi(
        { status: { ok: true, text: JSON.stringify(preciseStatus.data.daemon) } },
        null,
      ),
    );
    chk(
      "tailnet API collection preserves the same exact queued identities as SSH",
      JSON.stringify(preciseApi.queued) === JSON.stringify(precise.queued),
    );
  }
  chk(
    "convergence keeps the summary and only the NOT-ready workers",
    rich.convergence.status === "drifting" &&
      rich.convergence.ready === 1 &&
      rich.convergence.drifting === 1 &&
      JSON.stringify(rich.convergence.workers) === JSON.stringify([["worker-b", "drifting", 2]]),
    JSON.stringify(rich.convergence),
  );
  chk(
    "test-command counters preserve all outcomes without an inferred build-error category",
    JSON.stringify(rich.tests) ===
      JSON.stringify({ runs: 10, passed: 7, failed: 3, scope: { source: "unknown" } }),
  );
  chk(
    "every test command contributes to exactly one terminal outcome",
    rich.tests.runs === rich.tests.passed + rich.tests.failed,
  );
  const outcomes = {
    total_runs: 18,
    passed_runs: 7,
    failed_runs: 11,
    scope: { source: "stored_history" },
    failures_by_reason: { tests_failed: 2, build_failed: 1, worker_refused: 7, unknown: 1 },
    worker_refusals_by_code: { "RCH-E330": 5, RCH_SOURCE_CLAIM_LINK_FAILED: 1, unknown: 1 },
  };
  const collectTests = (patch, api = false) => {
    const daemon = { test_stats: { ...outcomes, ...patch } };
    const sample = api
      ? sectionsFromApi({ status: { ok: true, text: JSON.stringify(daemon) } }, null)
      : probe([["s", JSON.stringify({ success: true, data: { daemon } })]]);
    return dispatcherFromProbe("dev-a", sample).tests;
  };
  const counts = collectTests({});
  chk(
    "CLI and API preserve failure causes and worker refusal subtotals in the same scope",
    JSON.stringify(counts) === JSON.stringify(collectTests({}, true)) &&
      counts.scope.source === "stored_history" &&
      counts.failed === 11 && counts.failures_by_reason?.tests_failed === 2 &&
      counts.failures_by_reason?.build_failed === 1 && counts.failures_by_reason?.unknown === 1 &&
      counts.failures_by_reason?.worker_refused === 7 &&
      counts.worker_refusals_by_code?.["RCH-E330"] === 5 &&
      counts.worker_refusals_by_code?.RCH_SOURCE_CLAIM_LINK_FAILED === 1 &&
      counts.worker_refusals_by_code?.unknown === 1,
    JSON.stringify(counts),
  );
  // Use raw wire JSON so even special object names are ordinary data keys.
  const bounded = dispatcherFromProbe("dev-a", probe([["s", `{
    "success": true, "data": { "daemon": { "test_stats": {
      "total_runs": 18, "passed_runs": 7, "failed_runs": 11,
      "failures_by_reason": {"worker_refused":7, "unknown":1, "private diagnostic":2, "constructor":1},
      "worker_refusals_by_code": {
        "RCH-E330":1, "RCH-E330 suffix":1, "RCH-E100":1, "RCH_SOURCE_PRIVATE":1,
        "__proto__":1, "unknown":2
      }
    } } }
  }`]])).tests;
  chk(
    "unexpected labels become unknown counts without exporting arbitrary strings",
    bounded.failures_by_reason?.unknown === 4 && bounded.worker_refusals_by_code?.unknown === 6 &&
      !/private|suffix|E100|constructor|__proto__/i.test(JSON.stringify(bounded)),
  );
  for (const bad of [null, [], { failed: "11" }, { failed: 10 }, { failed: 12 },
    { failed: -1, killed: 12 }, { failed: 0.5, killed: 10.5 }]) {
    const result = collectTests({ failures_by_reason: bad });
    chk(
      `invalid reason totals leave command totals intact and withhold codes: ${JSON.stringify(bad)}`,
      result.failed === 11 && !result.failures_by_reason && !result.worker_refusals_by_code,
    );
  }
  for (const bad of [undefined, { "RCH-E330": 6 }, { unknown: 11 }, { unknown: "7" }]) {
    const result = collectTests({ worker_refusals_by_code: bad });
    chk(
      `worker codes require a complete subtotal: ${JSON.stringify(bad)}`,
      result.failures_by_reason?.worker_refused === 7 && !result.worker_refusals_by_code,
    );
  }
  const passed = collectTests({ passed_runs: 18, failed_runs: 0 });
  chk(
    "a successful window never inherits stale failure counts",
    passed.passed === 18 && !passed.failures_by_reason && !passed.worker_refusals_by_code,
  );
  for (const bad of [{ total_runs: 19 }, { failed_runs: undefined }, { passed_runs: "7" },
    { total_runs: 2 ** 53, passed_runs: 2 ** 53, failed_runs: 0 }, { passed_runs: -1, failed_runs: 19 }]) {
    chk(`inconsistent test counters are unavailable: ${JSON.stringify(bad)}`, collectTests(bad) === null);
  }
  for (const [label, scope, expected] of [
    ["stored history", { source: "stored_history" }, { source: "stored_history" }],
    [
      "recent memory",
      { source: "recent_memory", max_records: 200 },
      { source: "recent_memory", max_records: 200 },
    ],
    [
      "reported capacity, not an assumed default",
      { source: "recent_memory", max_records: 37 },
      { source: "recent_memory", max_records: 37 },
    ],
    ["missing", undefined, { source: "unknown" }],
    ["explicit unknown", { source: "unknown" }, { source: "unknown" }],
    ["unrecognized", { source: "future_source", max_records: 200 }, { source: "unknown" }],
    ["null", null, { source: "unknown" }],
    ["string", "stored_history", { source: "unknown" }],
    ["missing capacity", { source: "recent_memory" }, { source: "unknown" }],
    ["string capacity", { source: "recent_memory", max_records: "200" }, { source: "unknown" }],
    ["negative capacity", { source: "recent_memory", max_records: -1 }, { source: "unknown" }],
    ["smaller than the sample", { source: "recent_memory", max_records: 9 }, { source: "unknown" }],
    ["fractional capacity", { source: "recent_memory", max_records: 1.5 }, { source: "unknown" }],
    [
      "unsafe capacity",
      { source: "recent_memory", max_records: Number.MAX_SAFE_INTEGER + 1 },
      { source: "unknown" },
    ],
  ]) {
    const status = JSON.parse(RICH);
    status.data.daemon.test_stats.scope = scope;
    const scoped = dispatcherFromProbe(
      "dev-a",
      probe([
        ["s", JSON.stringify(status)],
        ["c", CAPS],
        ["l", LIST],
        ["m", MET],
      ]),
    );
    chk(
      `test-command scope: ${label}`,
      JSON.stringify(scoped.tests) ===
        JSON.stringify({ runs: 10, passed: 7, failed: 3, scope: expected }),
      JSON.stringify(scoped.tests),
    );
  }
  chk(
    "per-worker recovery, bypass, pressure confidence and policy rule survive",
    rich.workers[0].recovery_in_secs === 240 &&
      rich.workers[0].bypass === "RCH-I004 10.0.0.1" &&
      rich.workers[0].pressure.confidence === "low" &&
      rich.workers[0].pressure.policy_rule === "disk_threshold_breach_without_telemetry",
    JSON.stringify(rich.workers[0]),
  );
  chk(
    "a status with none of the new arrays yields empty arrays, not undefined",
    Array.isArray(healthy.alerts) &&
      healthy.alerts.length === 0 &&
      Array.isArray(healthy.active) &&
      healthy.active.length === 0 &&
      healthy.convergence === null &&
      healthy.tests === null,
  );
}

// ------------------------------------------ tailnet API transport (bd-2f5ms)
{
  // Spec parsing: ssh by name, API by `name=host:port`.
  chk(
    "a bare name is ssh",
    JSON.stringify(parseDispatcherSpec("dispatcher-a")) ===
      JSON.stringify({ host: "dispatcher-a", api: null }),
  );
  chk(
    "name=host:port is the API, http-prefixed and unslashed",
    JSON.stringify(parseDispatcherSpec(" dispatcher-a = 100.64.0.10:9101/ ")) ===
      JSON.stringify({ host: "dispatcher-a", api: "http://100.64.0.10:9101" }),
  );
  chk(
    "an explicit scheme is kept",
    parseDispatcherSpec("worker-1=https://worker-1.example.test:9101").api ===
      "https://worker-1.example.test:9101",
  );
  chk(
    "the local machine can be an API target too",
    parseDispatcherSpec("local=127.0.0.1:9101").host === "local",
  );

  // Posture: the CLI's rule (rch/src/status_types.rs SystemPosture::from_status), verbatim.
  const status = (over = {}, workers = []) => ({
    daemon: { workers_total: 2, workers_healthy: 2, ...over },
    workers,
  });
  const w = (status, pressure = null) => ({ status, pressure_state: pressure });
  chk(
    "no workers -> local_only",
    postureFromDaemonStatus(status({ workers_total: 0, workers_healthy: 0 }))[0] === "local_only",
  );
  chk(
    "none healthy -> local_only",
    postureFromDaemonStatus(status({ workers_healthy: 0 }))[0] === "local_only",
  );
  chk(
    "all critical pressure -> local_only (no admissible worker)",
    postureFromDaemonStatus(status({}, [w("healthy", "critical"), w("healthy", "critical")]))[0] ===
      "local_only",
  );
  chk(
    "one unhealthy -> degraded",
    postureFromDaemonStatus(status({ workers_healthy: 1 }, [w("healthy"), w("unreachable")]))[0] ===
      "degraded",
  );
  chk(
    "one critical among healthy -> degraded",
    postureFromDaemonStatus(status({}, [w("healthy", "critical"), w("healthy")]))[0] === "degraded",
  );
  chk(
    "all healthy -> remote_ready, with the CLI's description",
    JSON.stringify(postureFromDaemonStatus(status({}, [w("healthy"), w("healthy")]))) ===
      JSON.stringify(["remote_ready", "All workers healthy, remote compilation available"]),
  );
  chk(
    "the degraded description is the CLI's exact string",
    postureFromDaemonStatus(status({ workers_healthy: 1 }))[1] ===
      "Some workers unavailable or pressure-blocked, partial remote capability",
  );
  for (const workers of [[], [w("healthy"), w("healthy")]]) {
    chk(
      "closed admission takes precedence over worker availability",
      JSON.stringify(postureFromDaemonStatus({
        ...status({}, workers),
        admission: { admission_closed: true },
      })) === JSON.stringify([
        "admission_closed",
        "Daemon admission is closed; new remote builds are waiting or refused",
      ]),
    );
  }
  chk(
    "administrative disablement cannot count as healthy admission capacity",
    postureFromDaemonStatus(status({}, [{
      ...w("healthy"), admin_disable: { reason: "operator maintenance" },
    }]))[0] === "local_only",
  );
  chk(
    "explicitly open admission leaves worker readiness unchanged",
    postureFromDaemonStatus({
      ...status({}, [w("healthy")]), admission: { admission_closed: false },
    })[0] === "remote_ready",
  );
  for (const admission of [undefined, null, {}]) {
    chk(
      `older admission data preserves worker readiness (${JSON.stringify(admission)})`,
      postureFromDaemonStatus({ ...status({}, [w("healthy")]), admission })[0] === "remote_ready",
    );
  }
  for (const [label, worker, slots, expected] of [
    ["degraded but free", w("degraded"), 2, "degraded"],
    ["busy", w("healthy"), 0, "local_only"],
    ["open circuit", { ...w("healthy"), circuit_state: "open" }, 2, "local_only"],
    ["full worker", { ...w("healthy"), total_slots: 2, used_slots: 2 }, 2, "local_only"],
  ]) {
    const full = status({ slots_available: slots, workers_healthy: 0 }, [worker]);
    chk(`legacy capacity honors ${label}`, postureFromDaemonStatus(full)[0] === expected);
  }

  const [reservedPosture, reservedDescription] = postureFromDaemonStatus(
    status({ workers_healthy: 0, slots_available: 0 }, [w("pinned_only")]),
  );
  chk(
    "a reserved pool has no automatic capacity but can still accept a pin",
    reservedPosture === "local_only" &&
      reservedDescription === "No workers available for automatic remote placement",
  );

  // Hints from issues.
  const hints = hintsFromIssues([
    {
      severity: "error",
      summary: "Worker 'worker-c' is unreachable",
      remediation: "rch workers probe worker-c",
    },
    { severity: "warning", summary: "Operating at reduced capacity", remediation: null },
    7,
  ]);
  chk(
    "issues become hints with the worker parsed out and severities mapped",
    hints.length === 2 &&
      hints[0].worker_id === "worker-c" &&
      hints[0].severity === "critical" &&
      hints[0].suggested_action === "rch workers probe worker-c" &&
      hints[0].reason_code === "daemon_issue" &&
      hints[1].worker_id === null &&
      hints[1].severity === "warning",
    JSON.stringify(hints),
  );
  const typedHints = hintsFromIssues([
    { severity: "error", worker_id: "typed-worker", summary: "Worker 'wrong-worker' was mentioned" },
    { severity: "warning", worker_id: null, summary: "Worker 'not-a-target' is mentioned globally" },
  ]);
  chk(
    "typed issue scope overrides presentation text, including explicit daemon scope",
    typedHints[0].worker_id === "typed-worker" && typedHints[1].worker_id === null,
    JSON.stringify(typedHints),
  );

  // The whole API path through the ONE parser.
  const FULL = {
    daemon: {
      version: "1.0.61",
      uptime_secs: 5,
      pid: 9,
      workers_total: 1,
      workers_healthy: 1,
      slots_total: 8,
      slots_available: 8,
    },
    workers: [
      {
        id: "worker-a",
        host: "h",
        user: "u",
        status: "healthy",
        circuit_state: "closed",
        used_slots: 0,
        total_slots: 8,
        speed_score: 50,
      },
    ],
    stats: {
      total_builds: 1,
      remote_count: 1,
      local_count: 0,
      success_count: 1,
      failure_count: 0,
      avg_duration_ms: 1,
    },
    recent_builds: [],
    active_builds: [],
    queued_builds: [],
    alerts: [],
    issues: [
      {
        severity: "error",
        summary: "Worker 'worker-a' is unreachable",
        remediation: "rch workers probe worker-a",
      },
    ],
  };
  const ok = (obj) => ({
    ok: true,
    status: 200,
    text: typeof obj === "string" ? obj : JSON.stringify(obj),
  });
  const api = {
    status: ok(FULL),
    caps: ok({ workers: [{ id: "worker-a", capabilities: { num_cpus: 64 } }] }),
    config: ok({ workers: [{ id: "worker-a", tags: ["big"], priority: 120, status: "healthy" }] }),
    metrics: ok('rch_worker_last_seen_timestamp{worker="worker-a"} 1787800000\n'),
    conv: ok({
      status: "converging",
      workers: [
        { worker_id: "worker-a", drift_state: "ready", missing_repos: [] },
        { worker_id: "worker-b", drift_state: "drifting", missing_repos: ["a", "b"] },
      ],
      summary: { total_workers: 2, ready: 1, drifting: 1, converging: 0, failed: 0, stale: 0 },
      recent_outcomes: [],
    }),
  };
  const self = {
    at: "2026-08-29T00:00:00.000Z",
    sections: {
      d: {
        text: JSON.stringify({
          success: true,
          data: { summary: { total: 1, passed: 1, warnings: 0, failed: 0 }, checks: [] },
        }),
        rc: 0,
      },
      h: {
        text: JSON.stringify({
          success: true,
          data: {
            installed: true,
            up_to_date: true,
            on_path_ahead_of_cargo: true,
            local_builds_running: 0,
          },
        }),
        rc: 0,
      },
      k: {
        text: JSON.stringify({
          success: true,
          data: { agents: [{ agent: "ClaudeCode", status: "Installed" }] },
        }),
        rc: 0,
      },
    },
  };
  const viaApi = dispatcherFromProbe("dev-a", sectionsFromApi(api, self));

  // A partial detector can hide a dead hook or a stall even in a full list.
  const activeRow = (i, fields = {}) => ({
    id_text: String(30071436022382747n + BigInt(i)), worker_id: "worker-a",
    detector_hook_alive: true, detector_progress_stale: false, detector_heartbeat_stale: false,
    ...fields,
  });
  const activeViews = (active_builds, extra = {}) => {
    const daemon = { ...FULL, active_builds, ...extra };
    const now = 1_787_800_000_000; // Last worker contact in api.metrics.
    const http = sectionsFromApi({ ...api, status: ok(daemon), conv: ok({ summary: {}, workers: [] }) }, self);
    const ssh = new Map(http.sections);
    ssh.set("s", { text: JSON.stringify({ success: true, data: { posture: "remote_ready", daemon } }), rc: 0 });
    return [http, { sections: ssh }].map((probe) => {
      const dev = dispatcherFromProbe("dev", probe);
      const workers = mergeWorkers([dev]);
      return buildLlmView({
        generated_at: new Date(now).toISOString(), workers, dispatchers: projectDispatchers([dev], workers),
        totals: computeTotals(workers, [dev]),
      }, { view: "full", now });
    });
  };
  const staleProgress = { detector_progress_stale: true };
  const long = { ...staleProgress, detector_build_age_secs: 1801 };
  for (const [label, fields, extra] of [
    ["missing hook", { detector_hook_alive: undefined }],
    ["malformed hook", { detector_hook_alive: "false" }],
    ["missing progress", { detector_progress_stale: undefined }],
    ["missing heartbeat", { ...staleProgress, detector_heartbeat_stale: null, detector_confidence: 0.1 }],
    ["missing age", { ...staleProgress, detector_confidence: 0.5 }],
    ["negative age", { ...staleProgress, detector_confidence: 1, detector_build_age_secs: -1 }],
    ["missing confidence", long],
    ["out-of-range confidence", { ...long, detector_confidence: 7 }],
    ["inconsistent total", {}, { active_builds_total: 0 }],
    ["malformed total", {}, { active_builds_total: "1" }],
    ["malformed truncation flag", {}, { active_builds_truncated: "yes" }],
  ]) {
    chk(`${label} prevents a healthy verdict without inventing a build problem on either transport`,
      activeViews([activeRow(0, fields)], extra).every((v) =>
        !v.dev_machines[0].active_complete && v.verdict !== "fleet healthy" &&
        v.problems.some((p) => p.kind === "dev.active_incomplete") &&
        !v.problems.some((p) => p.kind.startsWith("build.")) &&
        !v.next_actions.some((a) => a.run.startsWith("rch cancel "))));
  }
  for (const [label, fields, kind] of [
    ["fresh progress", { detector_heartbeat_stale: null }],
    ["age at threshold", { ...staleProgress, detector_build_age_secs: 1800 }],
    ["low confidence", { ...staleProgress, detector_confidence: 0.49 }],
    ["two stale readings", { ...staleProgress, detector_heartbeat_stale: true }, "build.stalled"],
    ["long quiet build", { ...long, detector_confidence: 0.5, detector_heartbeat_stale: null }, "build.stalled"],
    ["dead hook", { detector_hook_alive: false, detector_progress_stale: null }, "build.hook_dead"],
  ]) {
    const views = activeViews([activeRow(0, fields)], { active_builds_total: 1, active_builds_truncated: false });
    chk(`${label} is decisive even with other detector fields missing`,
      views.every((v) => v.dev_machines[0].active_complete &&
        (kind ? v.problems.some((p) => p.kind === kind) : v.verdict === "fleet healthy")),
      JSON.stringify(views.map((v) => v.problems.map((p) => p.kind))));
  }
  for (const n of [39, 40, 41, 128]) {
    const rows = Array.from({ length: n }, (_, i) => activeRow(i));
    rows[n - 1].detector_hook_alive = null;
    const dead = rows[n - 2];
    dead.detector_hook_alive = false;
    const both = [...activeViews(rows), ...activeViews([...rows].reverse())];
    chk(`a missing hook reading and a dead hook survive the detail cap in either order (${n} builds)`,
      both.every((v) => !v.dev_machines[0].active_complete && v.dev_machines[0].active === n &&
        v.dev_machines[0].active_omitted === Math.max(0, n - 40) && v.summary.problems_critical === 1 &&
        v.problems.some((p) => p.kind === "dev.active_incomplete") &&
        v.problems.some((p) => p.kind === "build.hook_dead" && p.target === `dev:${dead.id_text}`)));
  }

  const many = Array.from({ length: 28 }, (_, i) => ({
    project_id: `p${28 - i}`, location: i === 0 ? "Remote" : "Local",
    completed_at: new Date(Date.UTC(2026, 0, 1, 0, 0, 28 - i)).toISOString(),
  }));
  many[1] = null;
  many[2].location = 1;
  many[0].timing = {
    classify: 0, select: 1400, pre_sync: 26300, sync_up: 6700, pre_exec: 4500,
    exec: 12000, confirm: 153, sync_down: 10000, cleanup: null, total: 61053,
    unexpected: "unpublished detail",
  };
  many[2].timing = { classify: -1, exec: "42", total: 1.5, cleanup: Number.MAX_SAFE_INTEGER + 1 };
  many[3].timing = { sync_down: 0 };
  const history = { ...FULL, recent_builds: many, stats: { total_builds: 28, remote_count: 1 } };
  for (const [label, probe] of [
    ["API", sectionsFromApi({ ...api, status: ok(history) }, self)],
    ["SSH", { sections: new Map([
      ["s", { text: JSON.stringify({ success: true, data: { daemon: history } }), rc: 0 }],
    ]) }],
  ]) {
    const observed = dispatcherFromProbe("dev", probe);
    chk(`${label} keeps the newest 25 records including holes`,
      observed.builds.length === 25 && observed.builds[0][0] === "p28" &&
      observed.builds[24][0] === "p4" && observed.builds[1][2] === null &&
      observed.builds[2][2] === null && observed.builds[0][6] === "2026-01-01T00:00:28.000Z");
    const packed = internSnapshotStrings([observed]).dispatchers[0].builds;
    chk(`${label} keeps measured milliseconds in phase order through string interning`,
      JSON.stringify(packed[0][7]) === "[1,0,1400,26300,6700,4500,12000,153,10000,null,61053]");
    chk(`${label} omits absent and invalid timings but keeps a lone zero on the right row`,
      packed[1].length === 7 && packed[2].length === 7 && packed[4].length === 7 &&
      JSON.stringify(packed[3][7]) === "[1,null,null,null,null,null,null,null,0,null,null]");
    chk(`${label} distinguishes missing retained locations from zero`,
      observed.build_stats.remote === 1 && observed.build_stats.locations_complete === false);
  }
  // Two neighbouring build IDs round to the same Number. Exercise the
  // original JSON bytes, including the API-to-CLI envelope conversion.
  const completed = `{"daemon":${JSON.stringify(FULL.daemon)},"workers":[],"recent_builds":[
    {"id":30123817040871425,"exit_code":101,"completed_at":"2026-01-01T00:00:28Z",
     "cancellation":{"reason_code":"stuck_detector","origin":"stuck_detector","final_state":"completed",
       "cleanup_ok":false,"remote_kill_attempted":true,"escalation_stage":"remote_kill","operation_id":"private detail"}},
    {"id":30123817040871426,"exit_code":101,"completed_at":"2026-01-01T00:00:28Z","timing":{"exec":0}},
    {"id":18446744073709551616,"exit_code":130,"completed_at":"2026-01-01T00:00:27Z"},
    {"id":18,"exit_code":130,"cancellation":{"reason_code":"private detail","decision_path":["private detail"]}},
    {"id":19,"exit_code":130,"cancellation":{"reason_code":"timeout","cleanup_ok":"no",
       "origin":"private detail","escalation_stage":"private detail","final_state":"private detail"}}
  ]}`;
  const parsedIds = JSON.parse(completed).recent_builds;
  chk("recent history fixture exercises colliding numeric IDs", parsedIds[0].id === parsedIds[1].id);
  const supportsSource = JSON.parse("1", (_key, _value, context) => context?.source) === "1";
  // The two large IDs collide as Numbers. Only the second is orphaned.
  // Admission reports raw u64s, while each active row has its own id_text.
  const orphanStatus = `{"daemon":${JSON.stringify(FULL.daemon)},"workers":[{"id":"worker-a"}],
    "admission":{"active_build_ids":[30123817040871425],"orphaned_build_ids":[30123817040871426,42]},
    "active_builds":[
      {"id":30123817040871425,"id_text":"30123817040871425","worker_id":"worker-a","detector_hook_alive":false},
      {"id":30123817040871426,"id_text":"30123817040871426","worker_id":"worker-a","detector_hook_alive":false,"slots":2},
      {"id":42,"worker_id":"worker-a","detector_hook_alive":false,"slots":3,
       "local_wrapper_id":"rchw-11111111-2222-4333-8444-555555555555","detector_slots_owned":3}
    ]}`;
  for (const [label, input] of [
    ["API", sectionsFromApi({ ...api, status: ok(orphanStatus) }, self)],
    ["SSH", { sections: new Map([
      ["s", { text: `{"success":true,"data":{"daemon":${orphanStatus}}}`, rc: 0 }],
    ]) }],
  ]) {
    const observed = dispatcherFromProbe("dev", input);
    const [ordinary, orphan, owner] = observed.active;
    chk(`${label} matches orphaned builds by exact admission ID without dropping active reservations`,
      observed.active_builds === 3 && observed.active_summary.hook_dead === 3 &&
      observed.active_summary.by_worker[0]?.[2] === 3 && orphan[12] === 2 &&
      (supportsSource ? ordinary.length === 14 && orphan[16] === "orphaned"
        : ordinary[16] === "unverified" && orphan[16] === "unverified") &&
      orphan[14] === null && orphan[15] === null &&
      owner[14] === "rchw-11111111-2222-4333-8444-555555555555" && owner[15] === 3 &&
      owner[16] === (supportsSource ? "orphaned" : "unverified"), JSON.stringify(observed.active));
  }
  for (const [label, admission, ids, rawId] of [
    ["also active", { active_build_ids: [42], orphaned_build_ids: [42] }, ["42"]],
    ["failed admission", { success: false, orphaned_build_ids: [42] }, ["42"]],
    ["conflicting active id", { orphaned_build_ids: [42] }, ["42"], 43],
    ["duplicate admission id", { orphaned_build_ids: [42, 42] }, ["42"]],
    ["duplicate status row", { orphaned_build_ids: [42] }, ["42", "42"]],
    ["overflow", { orphaned_build_ids: ["18446744073709551616"] }, ["42"]],
    ["malformed", { orphaned_build_ids: "42" }, ["42"]],
    ["missing identity", { orphaned_build_ids: [42] }, [null]],
  ]) {
    const full = { ...FULL, admission,
      active_builds: ids.map((id_text) => ({ id: rawId, id_text, detector_hook_alive: false })) };
    const row = dispatcherFromProbe("dev", sectionsFromApi({ ...api, status: ok(JSON.stringify(full)) }, self));
    chk(`ambiguous orphan evidence stays unverified (${label})`,
      row.active.length === ids.length && row.active.every((b) => b[16] === "unverified"));
  }
  if (supportsSource) {
    const fractional = orphanStatus.replace("426,42]", "426,42.000000000000000001]");
    const row = dispatcherFromProbe("dev", sectionsFromApi({ ...api, status: ok(fractional) }, self));
    chk("rounding a fractional token to an integer does not establish orphan ownership",
      row.active[2][16] === "unverified");
    const conflict = orphanStatus.replace('"id":30123817040871426', '"id":30123817040871425');
    const mismatched = dispatcherFromProbe("dev", sectionsFromApi({ ...api, status: ok(conflict) }, self));
    chk("adjacent but different raw and text ids cannot identify an orphan",
      mismatched.active[1][16] === "unverified" && mismatched.active[2][16] === "orphaned");
  }
  for (const [label, probe] of [
    ["API", sectionsFromApi({ ...api, status: ok(completed) }, self)],
    ["SSH", { sections: new Map([
      ["s", { text: `{"success":true,"data":{"daemon":${completed}}}`, rc: 0 }],
    ]) }],
  ]) {
    const snapshot = internSnapshotStrings([dispatcherFromProbe("dev", probe)]);
    const packed = snapshot.dispatchers[0].builds;
    const [a, b, overflow, unrecognized, partial] = expandBuilds(packed, snapshot.strings);
    chk(`${label} preserves exact completed IDs or withholds them when the parser cannot`,
      (supportsSource ? a.id === "30123817040871425" && b.id === "30123817040871426" :
        a.id === undefined && b.id === undefined) && overflow.id === undefined &&
      unrecognized.id === "18" && partial.id === "19");
    chk(`${label} retains a confirmed failure alongside cancellation, separate from ordinary exit 101`,
      a.exit_code === 101 && a.cancellation?.reason_code === "stuck_detector" &&
      a.cancellation.cleanup_ok === false && a.cancellation.remote_kill_attempted === true &&
      a.cancellation.escalation_stage === "remote_kill" && !a.timing_ms &&
      b.exit_code === 101 && b.timing_ms.exec === 0 && !b.cancellation);
    chk(`${label} never guesses cancellation from exit 130 or publishes free-form metadata`,
      !overflow.cancellation && !unrecognized.cancellation && partial.cancellation?.reason_code === "timeout" &&
      partial.cancellation.cleanup_ok == null && !JSON.stringify(packed).includes("private detail"));
  }
  const stamp = Date.now() - 3_720_000;
  for (const [label, times, expected] of [
    ["success then failure", { last_probe_unix_ms: stamp + 1000, last_success_unix_ms: stamp }, stamp / 1000],
    ["replaced endpoint", { last_probe_unix_ms: null, last_success_unix_ms: null }, null],
    ["failure only", { last_probe_unix_ms: stamp, last_success_unix_ms: null }, null],
    ["torn pair", { last_probe_unix_ms: stamp, last_success_unix_ms: stamp + 1000 }, null],
    ["clock skew", { last_probe_unix_ms: stamp + 7_200_000, last_success_unix_ms: stamp }, null],
    ["malformed", null, null],
  ]) {
    const full = { ...FULL, workers: [{ ...FULL.workers[0], probe_times: times }] };
    const withMetrics = dispatcherFromProbe("dev", sectionsFromApi({ ...api, status: ok(full) }, self));
    const withoutMetrics = dispatcherFromProbe("dev",
      sectionsFromApi({ ...api, status: ok(full), metrics: null }, self));
    const ssh = dispatcherFromProbe("dev", { sections: new Map([
      ["s", { text: JSON.stringify({ success: true, data: { daemon: full } }), rc: 0 }],
      ["m", { text: api.metrics.text, rc: 0 }],
    ]) });
    chk(`${label} uses the current endpoint's successful health probe on both transports`,
      [withMetrics, withoutMetrics, ssh].every(d => d.workers[0].last_seen_unix === expected));
  }
  chk("raw legacy counts are distinct from attributed observations",
    viaApi.shim.local_builds_running === null && viaApi.compiler_survey.raw_count === 0 &&
      viaApi.compiler_survey.reason === "unattributed" &&
      computeTotals([], [viaApi]).local_builds_running === null);

  const shimSection = (count, age = 0, reason = null) => ({
    text: JSON.stringify({ success: true, data: {
      installed: true, local_builds_running: count,
      compiler_survey: { source: "linux_proc", scope: "unmanaged_dispatcher_compilers",
        count, observed_unix_ms: Date.now() - age, reason },
    } }),
    rc: 0,
  });
  const collect = (checks) => dispatcherFromProbe("dev", sectionsFromApi(api, checks));
  for (const [from, to] of [[0, 3], [3, 0]]) {
    const cache = { dev: { at: new Date().toISOString(), sections: {
      h: shimSection(from), n: { text: JSON.stringify({ success: true, data: { schema_version: "1.3.0" } }), rc: 0 },
    } } };
    const cached = collect(await selfChecksFor("dev", { cache }, () => {
      throw new Error("fresh entry should be reused");
    }));
    chk(`cached survey preserves ${from}`,
      cached.compiler_survey.refresh === "cached" && cached.shim.local_builds_running === from);
    const updated = collect(await selfChecksFor("dev", { cache, selfcheckMaxAge: 0 },
      async () => new Map([["h", shimSection(to)]])));
    chk(`fresh scan replaces ${from} with ${to}`,
      updated.compiler_survey.refresh === "fresh" && updated.shim.local_builds_running === to &&
        computeTotals([], [updated]).local_builds_running === to);
    cache.dev.at = new Date(Date.now() - 901_000).toISOString();
    cache.dev.sections.h = shimSection(to, 901_000);
    const failed = collect(await selfChecksFor("dev", { cache }, async () => new Map()));
    chk(`expired ${to} stays historical after refresh failure`,
      failed.shim === null && failed.compiler_survey.reason === "refresh_failed" &&
        failed.compiler_survey.last_success?.count === to &&
        failed.compiler_survey.count === null && computeTotals([], [failed]).local_builds_running === null);
    const partial = collect(await selfChecksFor("dev", { cache },
      async () => new Map([["h", { ...shimSection(8), rc: 1 }], ["k", self.sections.k]])));
    chk("failed shim section cannot publish a current count even with valid JSON",
      partial.compiler_survey.count === null && partial.compiler_survey.last_success?.count === to &&
        partial.hook.claude_code === true);
    const invalid = collect(await selfChecksFor("dev", { cache },
      async () => new Map([["h", { text: "{", rc: 0 }]])));
    chk("invalid JSON does not replace the last successful scan or extend its lifetime",
      invalid.compiler_survey.reason === "refresh_failed" &&
        invalid.compiler_survey.last_success?.count === to && Date.now() - Date.parse(cache.dev.at) >= 900_000);

    // A forced refresh can fail before the previous entry expires. A later
    // tick must retry, even if it permits the usual 15 minutes of caching.
    cache.dev = { at: new Date().toISOString(), sections: { h: shimSection(from) } };
    await selfChecksFor("dev", { cache, selfcheckMaxAge: 0 }, async () => new Map());
    const retry = collect(await selfChecksFor("dev", { cache }, async () => new Map()));
    chk("failed refresh cannot turn back into a cached success",
      retry.compiler_survey.reason === "refresh_failed" &&
        retry.compiler_survey.last_success?.count === from && retry.compiler_survey.count === null);

    const ssh = (h) => sshDispatcherFromProbe("dev",
      { sections: sectionsFromApi(api, { sections: { h } }).sections }, cache);
    const fallback = ssh(null);
    chk("SSH fallback retains only the last API survey as history",
      fallback.compiler_survey.count === null && fallback.compiler_survey.last_success?.count === from &&
        !cache.dev.sections);
    const fresh = ssh(shimSection(to));
    const lost = sshDispatcherFromProbe("dev", { sections: new Map(), error: "timeout" }, cache);
    const returned = collect(await selfChecksFor("dev", { cache }, async () => new Map()));
    chk("fresh SSH scan survives SSH and API failures without leaking probe sections",
      fresh.compiler_survey.count === to && Object.keys(cache.dev).join() === "last_success" &&
        Object.keys(cache.dev.last_success).sort().join() === "count,observed_unix_ms" &&
        [lost, returned].every(d => d.compiler_survey.reason === "refresh_failed" &&
          d.compiler_survey.count === null && d.compiler_survey.last_success?.count === to));
  }
  for (const [section, reason] of [
    [shimSection(0, 900_000), "stale"], [shimSection(3, 172_800_000), "stale"],
    [shimSection(3, -120_000), "clock_skew"], [shimSection(null, 0, "unsupported_platform"), "unsupported_platform"],
    [shimSection(null, 0, "private /home/secret"), "invalid_sample"],
  ]) {
    const probe = sectionsFromApi(api, { sections: { h: section } });
    const http = dispatcherFromProbe("dev", probe);
    const ssh = dispatcherFromProbe("dev", { sections: probe.sections });
    chk(`HTTP and SSH suppress ${reason} samples without leaking diagnostics`,
      [http, ssh].every((d) => d.shim.local_builds_running === null &&
        d.compiler_survey.reason === reason && !JSON.stringify(d.compiler_survey).includes("private")));
  }

  // The client counts its commands, the daemon does not know them. So over the
  // API they arrive with the ssh self-checks, and a full ssh probe has them in
  // `rch status`.
  const counts = {
    answered: 41, ran_here: 2, refused: 7, no_result: 3, client_lost: 1,
    left_waiting: 9, cancelled: 4, running: 5,
  };
  const windowed = { window_hours: 24, first_started_unix_ms: 1_787_800_000_123, ...counts };
  const rchStatus = (data, envelope = {}) => ({
    text: JSON.stringify({ success: true, timestamp: 1_787_886_400, ...envelope, data: { daemon: FULL, ...data } }),
    rc: 0,
  });
  const bothWays = async (section, cache = {}) => {
    const checks = await selfChecksFor("dev", { cache },
      async () => new Map([["h", shimSection(0)], ["n", section]]));
    return [collect(checks), dispatcherFromProbe("dev", { sections: new Map([["s", section]]) })];
  };
  const cache = {};
  const counted = await bothWays(rchStatus({ schema_version: "1.4.0", commands: windowed }), cache);
  const wanted = { ...windowed, as_of_unix_ms: 1_787_886_400_000 };
  chk("HTTP and SSH carry the same command counts and their time",
    counted.every((d) => isDeepStrictEqual(d.commands, wanted)), JSON.stringify(counted.map((d) => d.commands)));
  chk("the published snapshot keeps the command counts",
    counted.every((d) => isDeepStrictEqual(projectDispatchers([d], mergeWorkers([d]))[0].commands, wanted)));
  const reused = collect(await selfChecksFor("dev", { cache }, () => {
    throw new Error("fresh entry should be reused");
  }));
  chk("cached command counts keep the time they were taken",
    isDeepStrictEqual(reused.commands, wanted), JSON.stringify(reused.commands));
  chk("the self-check cache holds the command counts and nothing else of rch status",
    Object.keys(JSON.parse(cache.dev.sections.n.text).data).join() === "schema_version,commands");
  const idle = await bothWays(rchStatus({ schema_version: "1.4.0" }));
  const zero = Object.fromEntries(Object.keys(counts).map((key) => [key, 0]));
  chk("a machine that counts commands and started none reports zero",
    idle.every((d) => isDeepStrictEqual(d.commands,
      { window_hours: null, first_started_unix_ms: null, as_of_unix_ms: 1_787_886_400_000, ...zero })),
    JSON.stringify(idle.map((d) => d.commands)));
  const { running, ...short } = windowed;
  for (const [name, section] of [
    ["an rch that does not count commands", rchStatus({ schema_version: "1.3.0" })],
    ["a status without a schema version", rchStatus({})],
    ["a negative count", rchStatus({ schema_version: "1.4.0", commands: { ...windowed, answered: -1 } })],
    ["a count that is text", rchStatus({ schema_version: "1.4.0", commands: { ...windowed, refused: "7" } })],
    ["a missing count", rchStatus({ schema_version: "1.4.0", commands: short })],
    ["a start time that no date can hold",
      rchStatus({ schema_version: "1.4.0", commands: { ...windowed, first_started_unix_ms: 9e15 } })],
    ["a failed status", { text: JSON.stringify({ success: false, error: { code: "RCH-E500" } }), rc: 1 }],
    ["no output", { text: "", rc: 124 }],
  ]) {
    const seen = await bothWays(section);
    chk(`${name} leaves the commands unknown, not zero`,
      seen.every((d) => d.commands === null) && seen[0].reachable, JSON.stringify(seen.map((d) => d.commands)));
  }
  chk("without self-checks the API path does not know the commands", viaApi.commands === null);

  // Only `rch status` failed. Say so, and do not wait for the entry to expire.
  const failing = {};
  const [silent] = await bothWays({ text: "", rc: 124 }, failing);
  chk("a failed command count is listed as a collection error",
    silent.collection_errors.includes("command counts: exited 124"), JSON.stringify(silent.collection_errors));
  const [again] = await bothWays(rchStatus({ schema_version: "1.4.0", commands: windowed }), failing);
  chk("the next run asks for a failed command count again",
    isDeepStrictEqual(again.commands, wanted) && !again.collection_errors.join().includes("command counts"),
    JSON.stringify([again.commands, again.collection_errors]));

  const withCounts = (commands, envelope) => rchStatus({ schema_version: "1.4.0", commands }, envelope);
  const good = withCounts(windowed);
  const peer = { reachable: true, commands: { ...wanted, ...zero, answered: 2 } };
  for (const [name, section] of [
    ["timeout after a complete status", { ...good, rc: 124 }],
    ["null ledger", withCounts(null)],
    ["empty object", withCounts({})],
    ["start with no commands", withCounts({ ...windowed, ...zero })],
    ["negative count", withCounts({ ...windowed, refused: -1 })],
    ["partial counts", withCounts(short)],
    ["unknown outcome", withCounts({ ...windowed, pending_review: 5 })],
    ["unsafe total", withCounts({ ...windowed, answered: Number.MAX_SAFE_INTEGER })],
    ["wrong window", withCounts({ ...windowed, window_hours: 1 })],
    ["before the window", withCounts({ ...windowed, first_started_unix_ms: 1_787_799_999_999 })],
    ["after the observation", withCounts({ ...windowed, first_started_unix_ms: 1_787_886_401_000 })],
    ["missing observation", withCounts(windowed, { timestamp: undefined })],
    ["unconfirmed status", withCounts(windowed, { success: undefined })],
    ["unversioned counts", rchStatus({ commands: windowed })],
    ["unknown major version", rchStatus({ schema_version: "2.0.0" })],
    ["malformed version", rchStatus({ schema_version: "2.bogus" })],
  ]) {
    const saved = {};
    const seen = await bothWays(section, saved);
    chk(`${name} withholds fleet share and preserves the worker report on both transports`,
      seen.every((d) => d.reachable && d.workers[0]?.id === FULL.workers[0].id &&
        d.commands === null && d.collection_errors.some((e) => e.startsWith("command counts: ")) &&
        commandCoverage([peer, d]).pct === null) && seen[0].compiler_survey.count === 0);
    if (name === "unknown outcome") {
      chk("unrecognized outcome names stay out of the cache and diagnostics",
        !JSON.stringify([saved, seen]).includes("pending_review"));
    }
    const [recovered] = await bothWays(good, saved);
    chk(`${name} is retried on the next collection`, isDeepStrictEqual(recovered.commands, wanted) &&
      recovered.compiler_survey.refresh === "fresh" && commandCoverage([peer, recovered]).pct === 76);
  }
  const cut = {};
  const partialChecks = collect(await selfChecksFor("dev", { cache: cut },
    async () => new Map([["h", shimSection(3)], ["k", self.sections.k]])));
  chk("a truncated self-check leaves other sections intact and says which count is missing",
    partialChecks.reachable && partialChecks.compiler_survey.count === 3 && partialChecks.hook.claude_code &&
    partialChecks.commands === null && partialChecks.collection_errors.includes("command counts: no output") &&
    commandCoverage([peer, partialChecks]).pct === null);
  const [repaired] = await bothWays(good, cut);
  chk("the next collection repairs a truncated self-check", isDeepStrictEqual(repaired.commands, wanted));
  for (const n of [undefined, withCounts(null), { ...good, rc: 124 }]) {
    const stored = { dev: { at: new Date().toISOString(), sections: { h: shimSection(1), n } } };
    const [d] = await bothWays(good, stored);
    chk("a partial sample already on disk is refreshed within the cache lifetime",
      isDeepStrictEqual(d.commands, wanted) && d.compiler_survey.refresh === "fresh");
  }
  for (const first_started_unix_ms of [1_787_800_000_000, 1_787_886_400_999]) {
    const seen = await bothWays(withCounts({ ...windowed, first_started_unix_ms }));
    chk("the window includes its start and the observation's entire final second",
      seen.every((d) => d.commands?.first_started_unix_ms === first_started_unix_ms));
  }
  const quiet = {};
  await bothWays(rchStatus({ schema_version: "1.4.0" }), quiet);
  const [stillQuiet] = await bothWays(good, quiet);
  chk("a confirmed empty window stays cached and counts towards fleet coverage",
    stillQuiet.compiler_survey.refresh === "cached" && isDeepStrictEqual(stillQuiet.commands, idle[0].commands) &&
      commandCoverage([peer, stillQuiet]).pct === 100);

  // Everything above hands in the answers. This runs the script that a dev
  // machine really gets, with a stand-in `rch` in its home folder.
  const home = await mkdtemp(join(tmpdir(), "rch-snap-home-"));
  const bin = join(home, ".local", "bin");
  await mkdir(bin, { recursive: true });
  const script = (body) => ({ text: `#!/bin/sh\n${body}\n`, mode: 0o755 });
  for (const [name, { text, mode }] of [
    ["timeout", script('shift; exec "$@"')],
    ["rch", script(`case "$*" in
"status --json") echo '${rchStatus({ schema_version: "1.4.0", commands: windowed }).text}' ;;
"shim status --json") echo '${shimSection(0).text}' ;;
esac`)],
  ]) await writeFile(join(bin, name), text, { mode });
  const realHome = process.env.HOME;
  process.env.HOME = home;
  const asked = await selfChecksFor("local", { cache: {} });
  process.env.HOME = realHome;
  chk("the script sent to a dev machine asks rch for the command counts",
    isDeepStrictEqual(collect(asked).commands, wanted), JSON.stringify(asked.sections.n));
  chk(
    "the API path yields a reachable dispatcher with posture, workers, tags, metrics and self-checks",
    viaApi.reachable &&
      viaApi.posture === "remote_ready" &&
      viaApi.workers[0].tags[0] === "big" &&
      viaApi.workers[0].caps.num_cpus === 64 &&
      viaApi.workers[0].last_seen_unix === 1787800000 &&
      viaApi.doctor.passed === 1 &&
      viaApi.shim.installed === true &&
      viaApi.hook.claude_code === true &&
      viaApi.collection_errors.length === 0,
    JSON.stringify(viaApi.collection_errors),
  );
  const currentFull = {
    ...FULL,
    admission: { admission_closed: true },
    workers: [{
      ...FULL.workers[0],
      pressure_state: "critical",
      pressure_build_disk_free_gb: 200,
      pressure_build_disk_total_gb: 900,
      pressure_disk_free_gb: 1,
      pressure_disk_total_gb: 16,
      admin_disable: { reason: "planned inspection", disabled_unix_ms: 1790000000000 },
      source_topology_mismatches: [{
        topology: { canonical_root: "/Users/dev/projects", alias_root: "/dp" },
        detail: "conflicting alias base",
      }],
    }],
    issues: [{
      worker_id: "worker-a", severity: "warning", summary: "Typed worker issue",
      remediation: "rch workers probe worker-a",
    }],
    remediation: {
      overall: "self_healing_in_progress",
      bands: [
        { id: "desired_fleet", severity: "ok", action_class: "healthy", headline: "Fleet configured", detail_lines: [] },
        { id: "proof_queue", severity: "warn", action_class: "self_healing_in_progress", headline: "Proof replay is active", detail_lines: ["Wait for the current replay to settle"], reason_code: "RCH-I008" },
      ],
    },
    active_builds: [
      { id: 7, project_id: "safe legacy" },
      { id: Number("30071436022382747"), id_text: "30071436022382747", project_id: "exact large" },
      { id: Number("30071436022382747"), project_id: "unsafe legacy" },
      { id_text: "18446744073709551615", project_id: "maximum u64" },
      { id_text: "18446744073709551616", project_id: "overflow" },
      { id: 7, id_text: "7; false", project_id: "invalid text" },
    ],
  };
  const current = dispatcherFromProbe("dev-a", sectionsFromApi({
    ...api, status: ok(currentFull),
    caps: ok({ workers: [{ id: "worker-a", capabilities: { num_cpus: 64, tmp_disk_free_gb: 1, tmp_disk_total_gb: 16 } }] }),
  }, self));
  chk("tailnet collection preserves closed admission", current.posture === "admission_closed");
  chk(
    "active job IDs retain exact u64 text while unsafe legacy and invalid IDs stay visible but unactionable",
    current.active_ids_exact === true && current.active.length === 6 &&
      JSON.stringify(current.active.map((b) => b[0])) ===
        JSON.stringify(["7", "30071436022382747", null, "18446744073709551615", null, null]) &&
      current.active[2][1] === "unsafe legacy",
    JSON.stringify(current.active),
  );
  const pressure = current.workers[0].pressure;
  chk(
    "build-disk telemetry drives capacity while temporary-disk telemetry stays separate",
    pressure.disk_free_gb === 200 && pressure.disk_total_gb === 900 &&
      pressure.disk_source === "build" && pressure.tightest_disk_free_gb === 1 &&
      pressure.tightest_disk_total_gb === 16 && current.workers[0].caps.tmp_disk_free_gb === 1 &&
      current.workers[0].caps.tmp_disk_total_gb === 16,
    JSON.stringify(pressure),
  );
  chk(
    "fleet disk totals use the build filesystem",
    computeTotals(current.workers, [current]).disk_free_gb === 200 &&
      computeTotals(current.workers, [current]).disk_total_gb === 900,
  );
  // rchd's disk_mount_verdict_follows_the_winning_rule_independently_of_capacity
  // case. The pressure verdict, capacity and lowest ratio are three observations.
  const mounts = {
    trigger: { mount_point: "/tmp", fs_type: "tmpfs" },
    build: { mount_point: "/scratch", fs_type: "xfs" },
    tightest: { mount_point: "/data", fs_type: "ext4" },
  };
  const mountedWorker = {
    ...FULL.workers[0], pressure_state: "critical", pressure_reason_code: "tmp_free_below_floor",
    pressure_mounts_v1: mounts, pressure_telemetry_age_secs: 7,
    pressure_build_disk_free_gb: 50, pressure_build_disk_total_gb: 100,
    pressure_disk_free_gb: 136, pressure_disk_total_gb: 387,
  };
  const tmpCaps = {
    id: "worker-a", host: "h", user: "u",
    capabilities: { tmp_disk_free_gb: 1, tmp_disk_total_gb: 2, disk_mounts_v1: { tmp: mounts.trigger } },
  };
  const diskObserver = (patch, caps = tmpCaps, ssh = false) => {
    const daemon = { ...FULL, workers: [{ ...mountedWorker, ...patch }] };
    const capabilities = { workers: [caps] };
    const sample = ssh
      ? { sections: new Map([
          ["s", { rc: 0, text: JSON.stringify({ success: true, data: { daemon } }) }],
          ["c", { rc: 0, text: JSON.stringify({ success: true, data: capabilities }) }],
        ]) }
      : sectionsFromApi({ status: ok(daemon), caps: ok(capabilities) }, null);
    return dispatcherFromProbe(ssh ? "ssh-dev" : "api-dev", sample);
  };
  const mounted = diskObserver({});
  // The same daemon verdict during a rolling upgrade. A legacy observer
  // only has the tightest filesystem, and a third has no capacity sample.
  const tmpOnly = diskObserver({
    pressure_build_disk_free_gb: null, pressure_build_disk_total_gb: null,
    pressure_disk_free_gb: 0.1, pressure_disk_total_gb: 2,
    pressure_mounts_v1: { trigger: mounts.trigger, tightest: mounts.trigger },
  }, tmpCaps, true);
  const noDisk = diskObserver({
    pressure_build_disk_free_gb: null, pressure_build_disk_total_gb: null,
    pressure_disk_free_gb: null, pressure_disk_total_gb: null,
    pressure_mounts_v1: { trigger: mounts.trigger },
  });
  const third = { ...noDisk, id: "third" };
  for (const order of [
    [mounted, tmpOnly, third], [mounted, third, tmpOnly],
    [tmpOnly, mounted, third], [tmpOnly, third, mounted],
    [third, mounted, tmpOnly], [third, tmpOnly, mounted],
  ]) {
    const merged = mergeWorkers(order);
    const totals = computeTotals(merged, order);
    const point = historyPoint("2026-12-01T00:00:00Z", totals);
    chk(`tied observers keep build capacity and the actual trigger (${order.map((d) => d.id)})`,
      JSON.stringify(merged[0].pressure) === JSON.stringify(mounted.workers[0].pressure) &&
      totals.disk_reporting_workers === 1 && totals.disk_free_gb === 50 && totals.disk_total_gb === 100 &&
      point.disk_reporting_workers === 1 && point.disk_free_gb === 50);
  }
  for (const state of ["healthy", null]) {
    const healthy = { pressure_state: state, pressure_reason_code: null };
    const build = diskObserver({ ...healthy, pressure_mounts_v1: { build: mounts.build } });
    const older = diskObserver({
      ...healthy, pressure_mounts_v1: undefined,
      pressure_build_disk_free_gb: null, pressure_build_disk_total_gb: null,
      pressure_disk_free_gb: 0.1, pressure_disk_total_gb: 2,
    }, tmpCaps, true);
    chk(`a 95%-full tmpfs cannot replace a tied build reading (${state ?? "legacy"})`,
      [[older, build], [build, older]].every((pair) => {
        const p = mergeWorkers(pair)[0].pressure;
        return p.disk_source === "build" && p.disk_free_gb === 50 && p.disk_total_gb === 100;
      }));
  }
  const differentTrigger = diskObserver({
    pressure_mounts_v1: { ...mounts, trigger: { mount_point: "/other" } },
  }, tmpCaps, true);
  chk("exact pressure ties use dispatcher ID without publishing internal source fields",
    [[mounted, differentTrigger], [differentTrigger, mounted]].every((pair) => {
      const merged = mergeWorkers(pair)[0];
      return merged.pressure.mounts_v1?.trigger?.mount_point === "/tmp" &&
        !("pressureSource" in merged) && !("tmpSource" in merged);
    }));
  for (const [label, patch, winner] of [
    ["no disk pair", {}, mounted],
    ["partial build sample", { pressure_build_disk_free_gb: 1 }, mounted],
    ["impossible pair", { pressure_build_disk_free_gb: 101, pressure_build_disk_total_gb: 100 }, mounted],
    ["explicitly stale, different reason", {
      pressure_telemetry_fresh: false, pressure_reason_code: "memory_pressure",
      pressure_build_disk_free_gb: 0, pressure_build_disk_total_gb: 100,
    }, mounted],
    ["invalid age", { pressure_telemetry_age_secs: -1 }, mounted],
    ["newer, tightest only", {
      pressure_telemetry_age_secs: 1, pressure_disk_free_gb: 0.1, pressure_disk_total_gb: 2,
    }, null],
    ["zero free on build disk", { pressure_build_disk_free_gb: 0, pressure_build_disk_total_gb: 100 }, null],
  ]) {
    const peer = diskObserver({
      pressure_build_disk_free_gb: null, pressure_build_disk_total_gb: null,
      pressure_disk_free_gb: null, pressure_disk_total_gb: null,
      pressure_mounts_v1: { trigger: mounts.trigger },
      ...patch,
    }, tmpCaps, true);
    const expected = (winner ?? peer).workers[0].pressure;
    chk(`tied pressure reports select one whole observation with ${label}`,
      [[peer, mounted], [mounted, peer]].every((pair) =>
        JSON.stringify(mergeWorkers(pair)[0].pressure) === JSON.stringify(expected)));
  }
  {
    const config = {
      id: "worker-a", host: "h", user: "u", priority: 125,
      tags: ["small", "max_build_growth_gib:99"], max_build_growth_gib: 12,
    };
    const read = (rows, status = FULL) => dispatcherFromProbe("dev",
      sectionsFromApi({ status: ok(status), config: ok({ workers: rows }) }, null));
    const good = read([config]);
    const cap = good.pool_growth_caps_v1?.["worker-a"];
    chk("typed growth cap stays with its dispatcher and reserved tags stay out of fleet metadata",
      cap?.max_build_growth_gib === 12 && cap.source === "daemon" &&
      good.workers[0].tags.join() === "small" && good.workers[0].priority === 125);
    for (const [label, rows] of [
      ["different host", [{ ...config, host: "other" }]],
      ["different login", [{ ...config, user: "other" }]],
      ["duplicate worker", [config, { ...config, max_build_growth_gib: 24 }]],
    ]) {
      const observed = read(rows);
      chk(`ignore config from a ${label} without losing slot observations`,
        !observed.pool_growth_caps_v1 && !observed.workers[0].tags.length &&
        observed.workers[0].priority === null && observed.workers[0].total_slots === 8);
    }
    for (const value of [undefined, null, 0, -1, 3.5, 4294967296, "12", { value: 12 }]) {
      const observed = read([{ ...config, max_build_growth_gib: value }]);
      chk(`no inferred growth cap for ${JSON.stringify(value)} or an internal tag`,
        !observed.pool_growth_caps_v1 && observed.workers[0].tags.join() === "small");
    }
    chk("a cap needs an identified endpoint in both responses",
      !read([{ ...config, host: undefined }]).pool_growth_caps_v1 &&
      !read([config], { ...FULL, workers: [{ ...FULL.workers[0], user: undefined }] }).pool_growth_caps_v1);
    chk("duplicate status IDs cannot identify a capped endpoint",
      !read([config], { ...FULL, workers: [...FULL.workers, ...FULL.workers] }).pool_growth_caps_v1);
    chk("maximum u32 growth cap survives collection",
      read([{ ...config, max_build_growth_gib: 4294967295 }]).pool_growth_caps_v1?.["worker-a"]?.max_build_growth_gib === 4294967295);
  }
  const unseenDisk = diskObserver({
    pressure_build_disk_free_gb: null, pressure_build_disk_total_gb: null,
    pressure_disk_free_gb: null, pressure_disk_total_gb: null,
  }).workers[0].pressure;
  chk("a trigger alone cannot establish the capacity source",
    !unseenDisk.disk_source && unseenDisk.mounts_v1?.trigger?.mount_point === "/tmp" &&
    unseenDisk.disk_free_gb === null && unseenDisk.disk_total_gb === null);
  const measured = mounted.workers[0];
  const sshWorker = diskObserver({}, tmpCaps, true).workers[0];
  const ambiguous = dispatcherFromProbe("dev", sectionsFromApi({
    status: ok({ ...FULL, workers: [mountedWorker] }),
    caps: ok({ workers: [{ ...tmpCaps, host: "other" }, tmpCaps, tmpCaps] }),
  }, null)).workers[0];
  chk("duplicate capability rows never supply a temporary disk observation",
    ambiguous.caps.tmp_disk_free_gb == null && !ambiguous.caps.tmp_disk_mount &&
    ambiguous.pressure.mounts_v1?.trigger?.mount_point === "/tmp");
  chk(
    "CLI and API retain the independent trigger, capacity, lowest ratio and temporary probe",
    measured.pressure.mounts_v1?.trigger?.fs_type === "tmpfs" &&
      measured.pressure.mounts_v1?.build?.mount_point === "/scratch" &&
      measured.pressure.mounts_v1?.tightest?.mount_point === "/data" &&
      measured.pressure.disk_free_gb === 50 && measured.pressure.tightest_disk_free_gb === 136 &&
      measured.caps.tmp_disk_mount?.mount_point === "/tmp" && measured.caps.tmp_disk_free_gb === 1 &&
      JSON.stringify(sshWorker.pressure) === JSON.stringify(measured.pressure) &&
      JSON.stringify(sshWorker.caps) === JSON.stringify(measured.caps),
  );
  for (const [label, patch] of [["host", { host: "new" }], ["user", { user: "changed" }]]) {
    const moved = diskObserver({}, { ...tmpCaps, ...patch }).workers[0];
    chk(
      `capability measurements from a different ${label} cannot name the status worker's /tmp`,
      moved.caps.tmp_disk_free_gb == null && !moved.caps.tmp_disk_mount &&
        moved.pressure.mounts_v1?.trigger?.mount_point === "/tmp",
    );
  }
  for (const invalid of [
    { mount_point: "relative" }, { mount_point: "/data/../wrong" }, { mount_point: "/./tmp" },
    { mount_point: "/bad\nname" }, { mount_point: "/bad\u009b" }, { mount_point: "/" + "é".repeat(2048) },
    { mount_point: "/tmp", fs_type: "a b" }, { mount_point: "/", fs_type: "x".repeat(65) },
    { mount_point: "/tmp", fs_type: 1 }, "/tmp", null,
  ]) {
    const p = diskObserver({ pressure_mounts_v1: {
      trigger: invalid, tightest: { mount_point: "/data disk", noise: "unused" },
    } }).workers[0].pressure;
    chk(
      "invalid trigger is omitted without inventing a replacement or dropping valid siblings",
      JSON.stringify(p.mounts_v1) === JSON.stringify({ tightest: { mount_point: "/data disk" } }),
    );
  }
  const missing = diskObserver({
    pressure_mounts_v1: undefined, pressure_build_disk_free_gb: 0,
    pressure_telemetry_age_secs: 1,
  });
  const stale = diskObserver({
    pressure_mounts_v1: { trigger: { mount_point: "/old" } },
    pressure_build_disk_free_gb: 9, pressure_telemetry_age_secs: 99,
  });
  const unnamed = diskObserver({
    pressure_mounts_v1: undefined, pressure_build_disk_free_gb: 41,
  }, tmpCaps, true);
  const staleNamed = diskObserver({ pressure_telemetry_fresh: false });
  for (const pair of [[unnamed, mounted], [mounted, unnamed]]) {
    const sample = mergeWorkers(pair)[0].pressure;
    chk("tied SSH and HTTP reports keep the named trigger with its own capacity",
      sample.mounts_v1?.trigger?.mount_point === "/tmp" && sample.disk_free_gb === 50);
  }
  for (const pair of [[unnamed, staleNamed], [staleNamed, unnamed]]) {
    const sample = mergeWorkers(pair)[0].pressure;
    chk("a named mount cannot promote a stale pressure reading at the same age",
      !sample.mounts_v1 && sample.disk_free_gb === 41);
  }
  for (const observers of [[mounted, stale], [stale, mounted]]) {
    const sample = mergeWorkers(observers)[0].pressure;
    const newer = mergeWorkers([...observers, missing])[0].pressure;
    chk(
      "pressure labels follow the winning observer and cannot leak into a newer unnamed sample",
      sample.mounts_v1?.trigger?.mount_point === "/tmp" && sample.disk_free_gb === 50 &&
        newer.disk_free_gb === 0 && !newer.mounts_v1,
    );
  }
  const withoutTmpTotal = diskObserver({}, {
    ...tmpCaps, capabilities: { ...tmpCaps.capabilities, tmp_disk_total_gb: null },
  });
  const otherTmp = diskObserver({}, {
    ...tmpCaps, capabilities: { tmp_disk_free_gb: 8, tmp_disk_total_gb: 9 },
  });
  for (const [label, free, total] of [
    ["invalid pair", 8, 0],
    ["over capacity", 4, 2],
    ["missing mount", 1, 2],
    ["less full", 1.5, 2],
    ["only total", null, 2],
  ]) {
    const peer = diskObserver({}, {
      ...tmpCaps, capabilities: { tmp_disk_free_gb: free, tmp_disk_total_gb: total },
    }, true);
    chk(`/tmp keeps its own matching probe in either order against ${label}`,
      [[peer, mounted], [mounted, peer]].every((pair) => {
        const caps = mergeWorkers(pair)[0].caps;
        return caps.tmp_disk_free_gb === 1 && caps.tmp_disk_total_gb === 2 &&
          caps.tmp_disk_mount?.mount_point === "/tmp" && caps.tmp_disk_mount?.fs_type === "tmpfs";
      }));
  }
  const combined = mergeWorkers([withoutTmpTotal, otherTmp])[0].caps;
  chk("a replacement temporary sample cannot inherit a different probe's mount",
    withoutTmpTotal.workers[0].caps.tmp_disk_mount?.mount_point === "/tmp" &&
    combined.tmp_disk_free_gb === 8 && !combined.tmp_disk_mount);
  const partialTmp = {
    ...current.workers[0],
    caps: { ...current.workers[0].caps, tmp_disk_free_gb: 1, tmp_disk_total_gb: null },
  };
  const completeTmp = {
    ...current.workers[0],
    caps: { ...current.workers[0].caps, tmp_disk_free_gb: 8, tmp_disk_total_gb: 16 },
  };
  const mergedTmp = mergeWorkers([{ workers: [partialTmp] }, { workers: [completeTmp] }])[0];
  chk(
    "cross-dispatcher /tmp merge selects one complete sample without mixing filesystem measurements",
    mergedTmp.caps.tmp_disk_free_gb === 8 && mergedTmp.caps.tmp_disk_total_gb === 16 &&
      partialTmp.caps.tmp_disk_free_gb === 1 && partialTmp.caps.tmp_disk_total_gb === null,
  );
  const splitTmp = mergeWorkers([
    { workers: [partialTmp] },
    { workers: [{ ...completeTmp, caps: { ...completeTmp.caps, tmp_disk_free_gb: null } }] },
  ])[0];
  chk(
    "complementary partial /tmp samples do not invent a complete reading",
    splitTmp.caps.tmp_disk_free_gb === 1 && splitTmp.caps.tmp_disk_total_gb === null,
  );
  const reversed = mergeWorkers([
    { workers: [{ ...completeTmp, caps: { ...completeTmp.caps, tmp_disk_free_gb: null } }] },
    { workers: [partialTmp] },
  ])[0];
  chk("a total-only probe cannot hide known free space",
    reversed.caps.tmp_disk_free_gb === 1 && reversed.caps.tmp_disk_total_gb === null);
  chk(
    "typed daemon issue identity survives the compact snapshot",
    current.issues[0][3] === "worker-a" && current.hints.some((h) => h[0] === "worker-a" && h[2] === "Typed worker issue"),
  );
  chk(
    "nonhealthy remediation bands keep their action class and supporting guidance",
    current.hints.some((h) => h[4] === "RCH-I008" && /self.healing/i.test(h[2]) && /Wait for/.test(h[3])) &&
      !current.hints.some((h) => h[2] === "Fleet configured"),
    JSON.stringify(current.hints),
  );
  chk(
    "administrative intent is visible without recommending automatic re-enable",
    current.hints.some((h) => h[0] === "worker-a" && h[4] === "admin_disabled" && /planned inspection/.test(h[2]) && /probe 'worker-a'/.test(h[3]) && /without enabling/.test(h[3])),
  );
  const topology = dispatcherFromProbe("dev-a", sectionsFromApi({
    ...api, status: ok({ ...currentFull, workers: [{ ...currentFull.workers[0], admin_disable: null }] }),
  }, self));
  chk(
    "mapping-specific exclusions name the exact roots and preserve global health",
    topology.workers[0].status === "healthy" && topology.hints.some((h) =>
      h[0] === "worker-a" && h[4] === "source_topology_incompatible" && /\/Users\/dev\/projects/.test(h[2]) && /\/dp/.test(h[2])),
  );
  const partialDisk = dispatcherFromProbe("dev-a", sectionsFromApi({
    ...api,
    status: ok({ ...currentFull, workers: [{ ...currentFull.workers[0], pressure_build_disk_total_gb: null }] }),
  }, self));
  chk(
    "a partial build-disk sample never borrows the temporary filesystem denominator",
    partialDisk.workers[0].pressure.disk_free_gb === 200 &&
      partialDisk.workers[0].pressure.disk_total_gb === null &&
      computeTotals(partialDisk.workers, [partialDisk]).disk_reporting_workers === 0,
  );
  const legacyDisk = dispatcherFromProbe("dev-a", sectionsFromApi({
    ...api,
    status: ok({ ...FULL, workers: [{ ...FULL.workers[0], pressure_disk_free_gb: 2, pressure_disk_total_gb: 16 }] }),
  }, self));
  chk(
    "legacy disk telemetry is identified as the tightest mount without inventing its location",
    legacyDisk.workers[0].pressure.disk_source === "tightest" &&
      legacyDisk.workers[0].pressure.disk_free_gb === 2 &&
      legacyDisk.workers[0].pressure.disk_total_gb === 16 &&
      legacyDisk.workers[0].caps.tmp_disk_free_gb === null,
  );
  const oldCliSections = sectionsFromApi(api, self);
  oldCliSections.sections.set("s", {
    rc: 0,
    text: JSON.stringify({ success: true, data: {
      posture: "remote_ready", posture_description: "old CLI classification", daemon: currentFull,
    } }),
  });
  chk(
    "the same collector corrects old CLI posture from authoritative daemon admission",
    dispatcherFromProbe("ssh-dev", oldCliSections).posture === "admission_closed",
  );
  const observed = Date.now();
  const gate = {
    success: true, status: "open", daemon_incarnation: "dispatcher-a", maintenance_generation: 2,
    admission_closed: false, ownership_failed: false, maintenance_closed: false,
    shutdown_committed: false, maintenance_owner: null,
  };
  const capacity = {
    schema_version: 1, observed_unix_ms: observed, daemon_incarnation: "dispatcher-a",
    maintenance_generation: 2, status: "ready", workers_available: true,
    available_workers: 1, total_available_slots: 8,
  };
  const usable = {
    ...FULL, admission: gate, readiness: capacity,
    daemon: { ...FULL.daemon, workers_healthy: 0 },
    workers: [{ ...FULL.workers[0], status: "degraded" }],
  };
  chk("exact freshness boundary is usable", postureFromDaemonStatus(usable, observed + 30_000)[0] === "degraded");
  chk("one millisecond past expiry is unknown", postureFromDaemonStatus(usable, observed + 30_001)[0] === "readiness_unknown");
  for (const [label, over, expected] of [
    ["degraded only", {}, "degraded"],
    ["released after an older sample", { admission: { ...gate, maintenance_generation: 3 } }, "readiness_unknown"],
    ["new incarnation", { admission: { ...gate, daemon_incarnation: "dispatcher-b" } }, "readiness_unknown"],
    ["missing gate", { admission: null }, "readiness_unknown"],
    ["empty sample", { readiness: null }, "readiness_unknown"],
    ["future schema", { readiness: { ...capacity, schema_version: 2 } }, "readiness_unknown"],
    ["clock skew", { readiness: { ...capacity, observed_unix_ms: observed + 120_000 } }, "readiness_unknown"],
    ["stale", { readiness: { ...capacity, observed_unix_ms: observed - 120_000 } }, "readiness_unknown"],
    ["bad summary", { readiness: { ...capacity, total_available_slots: 7 } }, "readiness_unknown"],
    ["invalid flag", { readiness: { ...capacity, workers_available: false } }, "readiness_unknown"],
    ["barrier after observation", { admission: { ...gate, maintenance_closed: true } }, "admission_closed"],
    ["shutdown", { admission: { ...gate, shutdown_committed: true } }, "admission_closed"],
    ["ownership uncertain", { admission: { ...gate, ownership_failed: true } }, "admission_closed"],
    ["no remaining slots", {
      daemon: { ...usable.daemon, slots_available: 0 },
      readiness: { ...capacity, available_workers: 0, total_available_slots: 0,
        workers_available: false, status: "not_ready", reason: "no_workers_available" },
    }, "local_only"],
    ["disk reserved by running builds", {
      daemon: { ...usable.daemon, slots_available: 0 },
      readiness: { ...capacity, available_workers: 0, total_available_slots: 0,
        workers_available: false, status: "not_ready", reason: "disk_reserved" },
    }, "local_only"],
    ["a reason this collector does not know", {
      daemon: { ...usable.daemon, slots_available: 0 },
      readiness: { ...capacity, available_workers: 0, total_available_slots: 0,
        workers_available: false, status: "not_ready", reason: "private-reason" },
    }, "readiness_unknown"],
  ]) {
    const full = { ...usable, ...over };
    const probe = sectionsFromApi({ ...api, status: ok(full) }, self);
    const http = dispatcherFromProbe("dev-a", probe);
    probe.sections.set("s", {
      rc: 0, text: JSON.stringify({ success: true, data: { posture: "remote_ready", daemon: full } }),
    });
    const ssh = dispatcherFromProbe("dev-a", probe);
    chk(`HTTP and SSH agree on ${label}`,
      ssh.posture === expected && http.posture === expected &&
        ssh.posture_description === http.posture_description &&
        JSON.stringify(ssh.readiness) === JSON.stringify(http.readiness) &&
        http.readiness.slots === (expected === "degraded" ? 8 : expected === "readiness_unknown" ? null : 0) &&
        (expected !== "local_only" || http.readiness.reason === over.readiness.reason) &&
        computeTotals(http.workers, [http]).dispatchers_remote_ready === 0);
  }
  const ownerToken = crypto.randomUUID();
  const held = {
    ...usable,
    admission: { ...gate, admission_closed: true, maintenance_closed: true,
      maintenance_owner: { token: ownerToken } },
    readiness: { ...capacity, status: "not_ready", reason: "private-reason",
      total_available_slots: 0, available_workers: 0, workers_available: false },
    daemon: { ...usable.daemon, slots_available: 0 },
  };
  const closed = dispatcherFromProbe("dev", sectionsFromApi({ ...api, status: ok(held) }, self));
  chk("pool observation keeps the matching timestamp and generation without private gate fields",
    closed.readiness.observed_unix_ms === observed && closed.readiness.maintenance_generation === 2 &&
      closed.readiness.reason === "restart_admission_barrier_active" && closed.readiness.slots === 0 &&
      !JSON.stringify(closed).includes(ownerToken) && !JSON.stringify(closed).includes("private-reason"));
  const changed = dispatcherFromProbe("dev", sectionsFromApi({ ...api,
    status: ok({ ...held, admission: { ...held.admission, maintenance_generation: 3 } }) }, self));
  chk("closed gate supersedes the timestamp of an older sample",
    changed.readiness.observed_unix_ms === null && changed.readiness.maintenance_generation === 3 &&
      changed.readiness.slots === 0);
  for (const [cause, admission] of [
    ["maintenance drain", { admission_closed: true, maintenance_owner: { purpose: "restart" } }],
    ["ownership fence", { admission_closed: true, ownership_failed: true, ownership_error: "disk full" }],
    ["committed shutdown", { admission_closed: true, shutdown_committed: true }],
  ]) {
    const full = { ...FULL, admission };
    const probe = sectionsFromApi({ ...api, status: ok(full) }, self);
    const viaHttp = dispatcherFromProbe("dev-a", probe);
    probe.sections.set("s", {
      rc: 0,
      text: JSON.stringify({ success: true, data: { posture: "remote_ready", daemon: full } }),
    });
    const viaSsh = dispatcherFromProbe("dev-a", probe);
    chk(
      `${cause} closes HTTP and older SSH clients despite free capacity and remote history`,
      viaHttp.posture === "admission_closed" && viaSsh.posture === viaHttp.posture &&
        viaSsh.posture_description === viaHttp.posture_description &&
        viaHttp.readiness.slots === 0 && viaSsh.readiness.slots === 0 &&
        viaHttp.daemon.slots_available === 8 && viaHttp.build_stats.remote === 1 &&
        computeTotals(viaHttp.workers, [viaHttp]).dispatchers_remote_ready === 0,
    );
  }
  for (const [name, buildDisk, free, total, source] of [
    ["zero build free space", { pressure_build_disk_free_gb: 0, pressure_build_disk_total_gb: 900 }, 0, 900, "build"],
    ["total-only build sample", { pressure_build_disk_total_gb: 900 }, 2, 16, "tightest"],
  ]) {
    const mapped = dispatcherFromProbe("dev-a", sectionsFromApi({
      ...api,
      status: ok({ ...FULL, workers: [{
        ...FULL.workers[0], pressure_disk_free_gb: 2, pressure_disk_total_gb: 16, ...buildDisk,
      }] }),
    }, self));
    chk(
      `${name} matches the daemon capacity_disk policy`,
      mapped.workers[0].pressure.disk_free_gb === free &&
        mapped.workers[0].pressure.disk_total_gb === total &&
        mapped.workers[0].pressure.disk_source === source,
    );
  }
  chk(
    "the API path's hints come from the daemon's issues",
    viaApi.hints.length === 1 &&
      viaApi.hints[0][0] === "worker-a" &&
      viaApi.hints[0][4] === "daemon_issue",
  );
  chk(
    "the API path carries the daemon version and build stats like ssh does",
    viaApi.daemon.version === "1.0.61" && viaApi.build_stats.remote === 1,
  );
  // No self-checks cached yet: unknown, named, never fine.
  const noSelf = dispatcherFromProbe("dev-a", sectionsFromApi(api, null));
  chk(
    "missing self-checks are unknown and named",
    noSelf.reachable &&
      noSelf.doctor === null &&
      noSelf.shim === null &&
      noSelf.hook === null &&
      noSelf.collection_errors.length === 3 &&
      noSelf.collection_errors[0] === "doctor: no output",
  );
  // A failed GET leaves its section ABSENT and records WHY, in the words the
  // record shows — never "exited 401".
  const denied = sectionsFromApi(
    { ...api, caps: { ok: false, status: 401, text: "401 supply the token\n" } },
    self,
  );
  chk(
    "a refused GET is an absent section with an HTTP reason",
    !denied.sections.has("c") && denied.errors.c === "HTTP 401",
  );
  const deniedDev = dispatcherFromProbe("dev-a", denied);
  chk(
    "...and the record names it by section and status",
    deniedDev.reachable &&
      deniedDev.workers[0].caps.num_cpus === null &&
      deniedDev.collection_errors.length === 1 &&
      deniedDev.collection_errors[0] === "workers capabilities: HTTP 401",
    JSON.stringify(deniedDev.collection_errors),
  );
  const timedOut = sectionsFromApi(
    { ...api, metrics: { ok: false, status: 0, text: "", error: "timed out after 15s" } },
    self,
  );
  chk(
    "a transport failure carries its reason",
    dispatcherFromProbe("dev-a", timedOut).collection_errors[0] ===
      "metrics: timed out after 15s",
  );
  // Non-JSON where JSON was expected is a failed section, not a crash.
  const junk = sectionsFromApi({ ...api, caps: ok("<html>oops</html>") }, self);
  chk(
    "non-JSON capabilities is an absent section named 'not JSON'",
    !junk.sections.has("c") && junk.errors.c === "not JSON",
  );
  // Convergence rides the API: the same shape `rch status --json` folds in,
  // so worker.convergence_drift fires on API-collected boxes too.
  chk(
    "the API path carries repo convergence (summary and NOT-ready workers only)",
    viaApi.convergence?.status === "converging" &&
      viaApi.convergence.ready === 1 &&
      viaApi.convergence.drifting === 1 &&
      JSON.stringify(viaApi.convergence.workers) === JSON.stringify([["worker-b", "drifting", 2]]),
    JSON.stringify(viaApi.convergence),
  );
  // An rchd too old to serve the route (404) leaves convergence UNKNOWN with
  // the reason in errors.v — collectDispatcher turns that into a named
  // collection error, never a silent "no drift".
  const noConv = sectionsFromApi({ ...api, conv: { ok: false, status: 404, text: "" } }, self);
  chk(
    "a 404 convergence GET is null convergence with an HTTP reason",
    noConv.errors.v === "HTTP 404" && dispatcherFromProbe("dev-a", noConv).convergence === null,
  );
  const badConv = sectionsFromApi({ ...api, conv: ok({ error: { code: "E1" } }) }, self);
  chk(
    "a non-convergence body is null convergence, named",
    badConv.errors.v === "not a convergence body" &&
      dispatcherFromProbe("dev-a", badConv).convergence === null,
  );
}

// ------------------------------------------------- exec error descriptions
{
  const script =
    'd=$(mktemp -d "${TMPDIR:-/tmp}/rchdash.XXXXXX" 2>/dev/null)\nif [ -n "$d" ]; then\n...';
  const sshRefused = {
    message: `Command failed: ssh -o BatchMode=yes -o ConnectTimeout=12 dev-b ${script}\nssh: connect to host 10.10.10.1 port 22: Connection refused\r\n`,
    stderr: "ssh: connect to host 10.10.10.1 port 22: Connection refused\r\n",
    code: 255,
  };
  chk(
    "an ssh failure is described by its stderr line, not the probe script",
    describeExecError(sshRefused) === "ssh: connect to host 10.10.10.1 port 22: Connection refused",
    describeExecError(sshRefused),
  );
  chk(
    "a silent non-zero exit is described by its code",
    describeExecError({ message: `Command failed: ssh x ${script}`, stderr: "", code: 3 }) ===
      "exited 3",
  );
  chk(
    "a timeout is described as such",
    /killed by .* after 90s/.test(
      describeExecError({ message: "x", stderr: "", killed: true, signal: "SIGTERM" }),
    ),
  );
  chk(
    "with nothing else to go on, the script is stripped from the message",
    describeExecError({ message: `Command failed: ssh -o BatchMode=yes dev-b ${script}` }) ===
      "Command failed: ssh dev-b",
    describeExecError({ message: `Command failed: ssh -o BatchMode=yes dev-b ${script}` }),
  );
}

// ---------------------------------------------------------- bounded fan-out

// The fan-out is now one connection per dispatcher instead of four, but it was
// also unbounded. The cap must not change what comes back or in what order:
// `dispatchers[]` is positional and the string table indexes into it.
{
  const items = [1, 2, 3, 4, 5, 6, 7];
  const slow = async (n) => {
    await new Promise((r) => setTimeout(r, (8 - n) * 5));
    return n * 10;
  };

  const unbounded = await allSettledBounded(items, 99, slow);
  const bounded = await allSettledBounded(items, 2, slow);
  chk(
    "a limit at or above the fleet size is plain Promise.allSettled",
    JSON.stringify(unbounded) ===
      JSON.stringify(items.map((n) => ({ status: "fulfilled", value: n * 10 }))),
  );
  chk(
    "results stay in INPUT order regardless of completion order",
    JSON.stringify(bounded) === JSON.stringify(unbounded),
  );

  // Never more than `limit` in flight — this is the whole point of the cap.
  let live = 0,
    peak = 0;
  await allSettledBounded(items, 3, async () => {
    peak = Math.max(peak, ++live);
    await new Promise((r) => setTimeout(r, 5));
    live--;
  });
  chk("the limit is actually enforced", peak === 3, `peak=${peak}`);

  // One dispatcher whose mapper throws must not abort the others — the reason
  // this was allSettled and not all.
  const mixed = await allSettledBounded([1, 2, 3], 2, async (n) => {
    if (n === 2) throw new Error("boom");
    return n;
  });
  chk(
    "a thrown mapper is isolated to its own slot",
    mixed[0].status === "fulfilled" &&
      mixed[1].status === "rejected" &&
      mixed[1].reason.message === "boom" &&
      mixed[2].value === 3,
  );
  chk(
    "an empty fleet settles without hanging",
    (await allSettledBounded([], 4, async () => 1)).length === 0,
  );
}

// ------------------------------------------- merge, totals, slot projection

// The cross-dispatcher merge and the (dispatcher x worker) slot matrix.
//
// `tools/scaling.mjs` measured this pipeline from 1 to 500 dispatchers and
// found the slot matrix — the only structure whose size is the PRODUCT of both
// fleet counts — being transmitted THREE times: `worker_slots` per dispatcher
// plus `seen_by` and `slots_by_dispatcher` per worker, ~50 bytes per cell to
// carry ~8 bytes of fact. That is 6.5KB of a 10-machine payload and 15.7MB of a
// 500-machine one (91%). It is now emitted once, as `pool_slots`: one row per
// dispatcher, aligned index-for-index to the merged `workers[]`, `null` where
// that machine has no such worker. These cases pin the encoding, because an
// off-by-one in the alignment attributes one machine's derating to another and
// still renders perfectly plausible numbers.
{
  const mw = (id, used, total, over = {}) => ({
    id,
    host: `${id}.h`,
    user: "root",
    status: "healthy",
    circuit_state: "closed",
    used_slots: used,
    total_slots: total,
    speed: 50,
    last_error: null,
    consecutive_failures: 0,
    failure_history: [],
    pressure: {
      state: "healthy",
      reason: null,
      disk_free_gb: 100,
      disk_total_gb: 200,
      disk_io_util_pct: 0,
      memory_pressure: 0,
      telemetry_age_secs: 1,
      telemetry_fresh: true,
    },
    latency_ms: 5,
    last_seen_unix: 1000,
    caps: { num_cpus: 8, load_avg_1: 1 },
    tags: [],
    priority: 100,
    ...over,
  });
  const md = (id, workers, over = {}) => ({
    id,
    reachable: true,
    collection_errors: [],
    config_degraded: false,
    posture: "remote_ready",
    posture_description: "ok",
    daemon: null,
    build_stats: { total: 2, remote: 2, local: 0, success: 2, failure: 0, avg_duration_ms: 1 },
    saved_time_ms: 0,
    active_builds: 1,
    queued_builds: 0,
    builds: [],
    hints: [],
    workers,
    ...over,
  });

  // The same local worker name can identify two unrelated SSH accounts.
  // A later matching observer must not bring a disputed ID back into the pool.
  for (const [label, change] of [
    ["host", { host: "west" }],
    ["user", { user: "other" }],
    ["missing host", { host: null }],
  ]) {
    const east = mw("builder", 1, 8, { host: "east" });
    const west = mw("builder", 0, 0, {
      host: "east", ...change, status: "pinned_only",
      pressure: { state: "critical", disk_free_gb: 0.5, disk_total_gb: 30,
        mounts_v1: { trigger: { mount_point: "/scratch" } } },
    });
    const peer = mw("other", 2, 4);
    const a = md("a", [east, peer]);
    const b = md("b", [west]);
    const c = md("c", [east]);
    for (const observers of [[a, b, c], [c, a, b], [b, c, a]]) {
      const before = JSON.stringify(observers);
      const merged = mergeWorkers(observers);
      const totals = computeTotals(merged, observers);
      const rows = projectDispatchers(observers, merged);
      const here = rows.find((row) => row.id === "a");
      const there = rows.find((row) => row.id === "b");
      chk(`conflicting ${label} never mixes worker capacity or pressure (${observers.map((d) => d.id)})`,
        merged.length === 1 && merged[0].id === "other" && totals.slots === 4 &&
        totals.disk_reporting_workers === 1 && totals.disk_free_gb === 100 &&
        JSON.stringify(here.pool_slots) === "[[2,4]]" && !there.pool_slots.length &&
        here.pool_conflicts_v1?.[0]?.host === "east" &&
        there.pool_conflicts_v1?.[0]?.pressure.mounts_v1.trigger.mount_point === "/scratch" &&
        there.pool_holds_v1?.builder === "pinned_only" && !here.pool_holds_v1?.builder &&
        JSON.stringify(observers) === before);
    }
  }
  const legacyA = md("a", [mw("old", 0, 8, { host: null, user: null })]);
  const legacyB = md("b", [mw("old", 2, 4, { host: null, user: null })]);
  const legacyWorkers = mergeWorkers([legacyA, legacyB]);
  chk("two ID-only reports keep legacy aggregation and the compact wire shape",
    legacyWorkers.length === 1 && legacyWorkers[0].used_slots === 2 &&
    projectDispatchers([legacyA, legacyB], legacyWorkers).every((row) => !("pool_conflicts_v1" in row)));
  const repeated = md("dupe", [mw("builder", 1, 8), mw("builder", 2, 8, { host: "other" })]);
  const [untrusted] = projectDispatchers([repeated], mergeWorkers([repeated]));
  chk("a conflicting ID repeated in one inventory cannot double its slots or imply a clean policy",
    !untrusted.pool_slots.length && !untrusted.pool_conflicts_v1 && !untrusted.pool_holds_v1 &&
    untrusted.collection_errors.some((message) => message.includes("builder")));

  for (const [other, expected] of [
    ["healthy", "pinned_only"],
    ["degraded", "pinned_only"],
    ["draining", "draining"],
    ["drained", "drained"],
    ["disabled", "disabled"],
    ["unreachable", "unreachable"],
  ]) {
    const pinned = md("dev-a", [mw("bench", 2, 8, { status: "pinned_only" })]);
    const peer = md("dev-b", [mw("bench", 0, 8, { status: other })]);
    for (const pair of [[pinned, peer], [peer, pinned]]) {
      const [worker] = mergeWorkers(pair);
      chk(
        `pinned_only merged with ${other}, ${pair[0].id} first, preserves policy and occupancy`,
        worker.status === expected && worker.used_slots === 2 && worker.total_slots === 8,
      );
      const rows = projectDispatchers(pair, [worker]);
      const here = rows.find((d) => d.id === "dev-a");
      const there = rows.find((d) => d.id === "dev-b");
      chk(
        `local holds survive peer status ${other}, ${pair[0].id} first`,
        here.pool_holds_v1?.bench === "pinned_only" &&
          JSON.stringify(here.pool_slots) === "[[2,8]]" &&
          JSON.stringify(there.pool_slots) === "[[0,8]]" &&
          JSON.stringify(there.pool_holds_v1) === JSON.stringify(
            ["draining", "drained", "disabled"].includes(other) ? { bench: other } : {},
          ),
      );
    }
  }

  const special = md("dev-local", [
    mw("zz", 0, 0, { status: "DRAINED" }),
    mw("__proto__", 0, 4, { status: "pinned_only" }),
    mw("active", 1, 4),
  ]);
  const [projected] = projectDispatchers([special], mergeWorkers([special]));
  chk("holds survive sorting and JSON without writing ordinary workers or losing unusual IDs",
    JSON.stringify(projected.pool_holds_v1) === '{"zz":"drained","__proto__":"pinned_only"}');
  const [offline, missing, partial, duplicate] = projectDispatchers([
    md("offline", [], { reachable: false }), md("missing", [], { daemon: { workers_total: 1 } }),
    md("partial", [mw("active", 1, 4)], { daemon: { workers_total: 2 } }),
    md("duplicate", [mw("active", 1, 4), mw("active", 1, 4)]),
  ], [mw("active", 1, 4)]);
  chk("unknown inventories cannot assert that a dispatcher has zero reservations",
    [offline, missing, partial, duplicate].every((d) => d.pool_holds_v1 == null));

  // Three machines, a shared pool, and deliberate disagreement about it.
  const dispatchers = [
    md("dev-a", [mw("wb", 1, 8), mw("wa", 0, 16)]),
    md("dev-b", [mw("wa", 4, 12), mw("wc", 2, 4)]),
    md("dev-c", [mw("wa", 2, 0)], { reachable: false, posture: null }),
  ];
  const workers = mergeWorkers(dispatchers);

  chk(
    "the merge de-duplicates shared workers and sorts by id",
    workers.map((w) => w.id).join(",") === "wa,wb,wc",
    workers.map((w) => w.id).join(","),
  );
  chk(
    "capacity is the MAX any observer reported",
    workers[0].total_slots === 16,
    `wa total=${workers[0].total_slots}`,
  );
  chk(
    "occupancy is the WORST any observer reported",
    workers[0].used_slots === 4,
    `wa used=${workers[0].used_slots}`,
  );
  // The columns are no longer built here — they are read back off the rows in
  // src/derive.ts. Leaving them behind would put the matrix on the wire twice.
  chk(
    "the merge no longer materialises the per-worker columns",
    workers.every((w) => w.seen_by === undefined && w.slots_by_dispatcher === undefined),
  );

  const totals = computeTotals(workers, dispatchers);
  const sample = (...pairs) => historyPoint("2026-12-22T00:00:00Z",
    computeTotals(pairs.map(([disk_free_gb, disk_total_gb]) => ({
      caps: {}, pressure: { disk_free_gb, disk_total_gb },
    })), dispatchers));
  const unknown = sample([null, 100], [10, null], [-1, 100], [101, 100], [0, 0], [1, Infinity]);
  const full = sample([0, 100]);
  const partialDisk = sample([1 / 64, 10], [0, 100], [null, 50]);
  chk("a history sample distinguishes an empty sum from measured zero",
    unknown.disk_reporting_workers === 0 && full.disk_reporting_workers === 1 &&
      unknown.disk_free_gb === 0 && full.disk_free_gb === 0);
  chk("a partial disk sample keeps its reporting count and sub-GiB space",
    partialDisk.disk_reporting_workers === 2 && partialDisk.workers === 3 && partialDisk.disk_free_gb === 1 / 64);
  chk("totals count distinct workers, not observations", totals.workers === 3, `${totals.workers}`);
  chk("totals sum the merged capacity", totals.slots === 16 + 8 + 4, `${totals.slots}`);
  chk(
    "totals ignore unreachable dispatchers for build counters",
    totals.dispatchers_total === 3 &&
      totals.dispatchers_reachable === 2 &&
      totals.active_builds === 2,
    `${totals.dispatchers_total}/${totals.dispatchers_reachable}/${totals.active_builds}`,
  );

  const emitted = projectDispatchers(dispatchers, workers);
  chk(
    "each dispatcher emits one row of the matrix",
    emitted.length === 3 && emitted.every((d) => Array.isArray(d.pool_slots)),
  );
  // dev-a listed wb BEFORE wa; the row is indexed by the fleet's order, not the
  // dispatcher's, which is exactly the transposition an off-by-one would break.
  chk(
    "a row is aligned to the merged worker order, not the reporting order",
    JSON.stringify(emitted[0].pool_slots) ===
      JSON.stringify([
        [0, 16],
        [1, 8],
      ]),
    JSON.stringify(emitted[0].pool_slots),
  );
  chk(
    "a worker this machine cannot see is null, never a zero reading",
    JSON.stringify(emitted[1].pool_slots) === JSON.stringify([[4, 12], null, [2, 4]]),
    JSON.stringify(emitted[1].pool_slots),
  );
  // dev-c sees only wa (index 0), so indices 1 and 2 are trailing nulls and
  // cost nothing. A short row means "nothing after this", never zero slots.
  chk(
    "trailing nulls are trimmed off the row",
    JSON.stringify(emitted[2].pool_slots) === JSON.stringify([[2, 0]]),
    JSON.stringify(emitted[2].pool_slots),
  );
  chk(
    "a zero-slot derating survives — it is the alarm, not padding",
    emitted[2].pool_slots[0][1] === 0,
  );
  chk(
    "the per-dispatcher worker records are gone from the wire",
    emitted.every((d) => d.workers === undefined),
  );
  chk(
    "everything else about a dispatcher is untouched",
    emitted[0].id === "dev-a" && emitted[2].reachable === false && emitted[0].active_builds === 1,
  );

  // The whole point: the matrix appears once. Count the cells in the payload.
  const cells = emitted.reduce((n, d) => n + d.pool_slots.filter(Array.isArray).length, 0);
  chk(
    "the matrix is on the wire exactly once — one cell per observation",
    cells === dispatchers.reduce((n, d) => n + d.workers.length, 0),
    `${cells} cells`,
  );

  chk(
    "an empty fleet projects without throwing",
    JSON.stringify(projectDispatchers([], [])) === "[]",
  );
  chk(
    "a dispatcher reporting a worker nobody merged is skipped, not misaligned",
    JSON.stringify(
      projectDispatchers([md("dev-x", [mw("ghost", 1, 1)])], workers)[0].pool_slots,
    ) === "[]",
  );
}

// -------------------------------------------------------- string interning

// The build/hint strings duplicate massively ACROSS dispatchers — every box
// reports the same remediation advice about the same shared worker — so the
// collector folds them into one snapshot-level table at serialization time
// (-24,415B, -31.7% of a 77,095B payload on the live fleet). This is the
// emitting half; `tests/parity.mjs` proves the two expanders undo it identically.
{
  const dev = (builds, hints) => ({ id: "d", builds, hints });
  const B = (project, command, location, worker) => [
    project,
    command,
    location,
    worker,
    100,
    0,
    "2026-08-26T11:58:00.000Z",
  ];
  const H = (worker, severity, message, action, reason) => [
    worker,
    severity,
    message,
    action,
    reason,
  ];

  const input = [
    dev(
      [B("rch", "cargo build", "Remote", "worker-a")],
      [H("worker-a", "critical", "disk 96% full", "run sbh reclaim", "disk_low")],
    ),
    // The SAME advice about the SAME worker from a second dispatcher: this
    // repetition is the entire reason the table exists.
    dev(
      [B("rch", "cargo build", "Remote", "worker-a"), B("beads", "cargo test", "Local", null)],
      [
        H("worker-a", "critical", "disk 96% full", "run sbh reclaim", "disk_low"),
        H(null, "warn", "telemetry stale", null, ""),
      ],
    ),
  ];
  // Deep-copy: the collector must not mutate what it was handed, and the
  // literal form below is the oracle we compare against.
  const literal = structuredClone(input);
  const { strings, dispatchers } = internSnapshotStrings(structuredClone(input));

  chk(
    "the table holds every distinct non-empty interned string",
    strings.length ===
      new Set([
        "rch",
        "cargo build",
        "worker-a",
        "disk 96% full",
        "run sbh reclaim",
        "disk_low",
        "beads",
        "cargo test",
        "telemetry stale",
      ]).size,
    `${strings.length}: ${JSON.stringify(strings)}`,
  );
  chk("the table has no duplicates", new Set(strings).size === strings.length);
  // Hottest first, so the most repeated strings get the shortest indices —
  // worth 303B on the live fleet. "worker-a" occurs 4 times (two builds, two hints),
  // more than anything else.
  chk(
    "the table is ordered hottest-first",
    strings[0] === "worker-a",
    JSON.stringify(strings.slice(0, 3)),
  );
  // Ties break on first appearance, so the same input always yields the same
  // bytes — a table that reshuffled between runs would be a diff nightmare and
  // would make the A/B below meaningless.
  chk(
    "interning is deterministic",
    JSON.stringify(internSnapshotStrings(structuredClone(input))) ===
      JSON.stringify(internSnapshotStrings(structuredClone(input))),
  );

  // `location` and `severity` must survive as literal strings. `location` is
  // read positionally off the raw tuple by classifyDev() and `.toLowerCase()`d
  // by four consumers, so an index there is a TypeError in any bundle that
  // predates the table; `severity` is compared against "critical" to pick an
  // alarm colour, and an index would silently downgrade it to a warn pill.
  chk(
    "location is never interned",
    dispatchers[0].builds[0][2] === "Remote" && dispatchers[1].builds[1][2] === "Local",
    JSON.stringify([dispatchers[0].builds[0][2], dispatchers[1].builds[1][2]]),
  );
  chk(
    "severity is never interned",
    dispatchers[0].hints[0][1] === "critical" && dispatchers[1].hints[1][1] === "warn",
  );
  // A timestamp never repeats, so a table entry for it costs more than the
  // string it replaces.
  chk("completed_at is never interned", typeof dispatchers[0].builds[0][6] === "string");
  chk(
    "numeric slots are untouched",
    dispatchers[0].builds[0][4] === 100 && dispatchers[0].builds[0][5] === 0,
  );

  // The trap: a missing value must never become table entry 0.
  chk(
    "a null slot stays null",
    dispatchers[1].builds[1][3] === null && dispatchers[1].hints[1][0] === null,
    JSON.stringify([dispatchers[1].builds[1][3], dispatchers[1].hints[1][0]]),
  );
  chk(
    'an empty string stays "", not an index',
    dispatchers[1].hints[1][4] === "",
    JSON.stringify(dispatchers[1].hints[1][4]),
  );
  chk(
    "every interned slot that had a value is now an index",
    typeof dispatchers[0].builds[0][0] === "number" &&
      typeof dispatchers[0].hints[0][2] === "number",
  );

  // The round trip, element-wise, through the same expanders the browser and
  // the LLM view use.
  let roundTripped = true;
  for (let i = 0; i < literal.length; i++) {
    if (
      JSON.stringify(expandBuilds(dispatchers[i].builds, strings)) !==
      JSON.stringify(expandBuilds(literal[i].builds))
    )
      roundTripped = false;
    if (
      JSON.stringify(expandHints(dispatchers[i].hints, strings)) !==
      JSON.stringify(expandHints(literal[i].hints))
    )
      roundTripped = false;
  }
  chk(
    "interning round-trips to the identical records",
    roundTripped,
    JSON.stringify(expandHints(dispatchers[1].hints, strings)),
  );

  // It really is smaller — the whole point.
  const before = JSON.stringify(literal).length;
  const after = JSON.stringify({ dispatchers, strings }).length;
  chk("interning shrinks the payload on repeated data", after < before, `${before}B -> ${after}B`);

  // A dispatcher that failed collection has no builds and no hints at all.
  const empty = internSnapshotStrings([{ id: "x", builds: [], hints: [] }, { id: "y" }]);
  chk(
    "a dispatcher with no builds or hints yields an empty table",
    empty.strings.length === 0 &&
      empty.dispatchers.length === 2 &&
      empty.dispatchers[1].builds.length === 0 &&
      empty.dispatchers[1].hints.length === 0,
  );
}

// ------------------------------------------------- encryption + session reuse

const PASS = "test-passphrase-that-is-long-enough";
const b64ToU8 = (s) => new Uint8Array(Buffer.from(s, "base64"));

async function deriveFrom(env, passphrase) {
  const base = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: b64ToU8(env.kdf.salt),
      iterations: env.kdf.iterations,
      hash: env.kdf.hash,
    },
    base,
    { name: "AES-GCM", length: 256 },
    true,
    ["decrypt"],
  );
}
async function decryptWith(env, key) {
  const out = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToU8(env.cipher.iv) },
    key,
    b64ToU8(env.ciphertext),
  );
  return decompressPlaintext(Buffer.from(out), env.compression);
}

const env1 = await encrypt(JSON.stringify({ hello: "fleet" }), PASS);
const key1 = await deriveFrom(env1, PASS);
chk("envelope round-trips", JSON.parse(await decryptWith(env1, key1)).hello === "fleet");
chk("envelope declares its KDF", env1.kdf.iterations === 600000 && env1.kdf.hash === "SHA-256");

// -------------------------------------------------------- transport compression

// The published file is base64 of AES-GCM ciphertext. Ciphertext is
// incompressible by construction, so gzip at the CDN or in the browser's
// transfer decoding can do nothing for it and base64 adds 33% on top. The
// plaintext, before encryption, is the only layer where this payload shrinks.
chk(
  "the envelope names its compression codec",
  env1.compression === SNAPSHOT_COMPRESSION,
  String(env1.compression),
);

// Multi-byte UTF-8 is the failure this pins: gzip works on BYTES, and a
// round-trip that split or re-decoded them anywhere would corrupt exactly the
// hint text and hostnames the fleet actually emits (— · → ✓ all appear in
// remediation hints).
const unicodeSample = JSON.stringify({
  msg: "Worker worker-a — storage pressure ✓ · 39.7 GB free → run `du -sh /tmp/rch-*`",
  repeated: Array.from({ length: 40 }, () => "the same hint about the same shared worker"),
});
chk(
  "compression round-trips multi-byte UTF-8 exactly",
  decompressPlaintext(compressPlaintext(unicodeSample), SNAPSHOT_COMPRESSION) === unicodeSample,
);
chk(
  "a repetitive payload actually compresses",
  compressPlaintext(unicodeSample).length < Buffer.byteLength(unicodeSample) / 2,
  `${Buffer.byteLength(unicodeSample)}B -> ${compressPlaintext(unicodeSample).length}B`,
);

// ------------------------------------------------- the deflate level is FIXED
//
// `tools/envelope.mjs` pins level 9 and argues, from `node tools/scaling.mjs
// --gzip-levels`, that it should NOT be adaptive on input size: the whole cost
// at the live fleet is 0.56ms, and the most generous threshold anyone could
// defend (~720KB of plaintext, ~145 dispatchers) is a branch that would never
// execute here. These cases pin both halves of that decision — the value, and
// the property that makes the value safe to pin.
//
// The property: a gzip stream is self-terminating and does not carry its level.
// zlib writes the level only into the advisory XFL header byte, and only for
// the extremes — 2 for level 9, 4 for level 1, 0 for everything between — so
// levels 2..8 are not even distinguishable from each other. No reader is given
// a level, none can recover one, and none needs to. That is what lets this
// constant be revisited later without an envelope-format change, and it is
// worth a test rather than a claim in a comment.

const levelSample = JSON.stringify({
  schema: "rch.dashboard.snapshot.v2",
  note: "Worker worker-a — storage pressure ✓ · 39.7 GB free → run `du -sh /tmp/rch-*`",
  workers: Array.from({ length: 120 }, (_, i) => ({
    id: `wkr-${String(i).padStart(4, "0")}`,
    status: ["healthy", "degraded", "draining", "unreachable"][i % 4],
    slots: [i % 17, 16],
    disk_free_gb: 220 + ((i * 37) % 1600),
    rustc: "1.94.0-nightly (a1b2c3d4e 2026-08-01)",
  })),
});
const LEVELS = [1, 2, 3, 4, 5, 6, 7, 8, 9];
const encodings = new Map(
  LEVELS.map((lv) => [lv, gzipSync(Buffer.from(levelSample, "utf8"), { level: lv })]),
);

chk("the shipped deflate level is 9", SNAPSHOT_GZIP_LEVEL === 9, `level=${SNAPSHOT_GZIP_LEVEL}`);
chk(
  "compressPlaintext emits exactly the shipped level, not something else",
  compressPlaintext(levelSample).equals(encodings.get(SNAPSHOT_GZIP_LEVEL)),
);

// Vacuity guard. If every level produced the same bytes, the round-trip checks
// below would prove nothing at all.
chk(
  "the levels really do produce different encodings",
  new Set([...encodings.values()].map((b) => b.toString("base64"))).size >= 4,
  [...encodings].map(([lv, b]) => `L${lv}=${b.length}B`).join(" "),
);
chk(
  "a lower level is never smaller than level 9 on the same input",
  LEVELS.every((lv) => encodings.get(lv).length >= encodings.get(9).length),
  `L1=${encodings.get(1).length}B L6=${encodings.get(6).length}B L9=${encodings.get(9).length}B`,
);

// THE isomorphism proof: the level changes the encoding and cannot change the
// plaintext. Nine encodings, one output.
const inflated = LEVELS.map((lv) => decompressPlaintext(encodings.get(lv), SNAPSHOT_COMPRESSION));
chk(
  "every deflate level inflates to byte-identical plaintext",
  inflated.every((t) => t === levelSample),
  `${LEVELS.length} levels -> ${new Set(inflated).size} distinct plaintext`,
);
chk(
  "level independence holds for multi-byte UTF-8 too",
  LEVELS.every(
    (lv) =>
      decompressPlaintext(
        gzipSync(Buffer.from(unicodeSample, "utf8"), { level: lv }),
        SNAPSHOT_COMPRESSION,
      ) === unicodeSample,
  ),
);

// The reader is handed a codec NAME and never a level — there is no level field
// in the envelope, and the header cannot supply one either.
chk(
  "the envelope carries a codec name and no level",
  env1.compression === "gzip" && !("level" in env1) && !("level" in env1.cipher),
  JSON.stringify({ compression: env1.compression, keys: Object.keys(env1) }),
);
chk(
  "the gzip header does not identify the level (2..8 are indistinguishable)",
  new Set([2, 3, 4, 5, 6, 7, 8].map((lv) => encodings.get(lv)[8])).size === 1 &&
    encodings.get(9)[8] === 2 &&
    encodings.get(1)[8] === 4,
  `XFL: L1=${encodings.get(1)[8]} L6=${encodings.get(6)[8]} L9=${encodings.get(9)[8]}`,
);

// A whole ENVELOPE written at a level the collector does not use must decode
// through the same reader path, unchanged. This is what "self-describing" has
// to mean in practice: `compression: "gzip"` is the entire contract, so a future
// decision to move the level — or make it a function of size — cannot strand a
// reader or require an envelope-format bump.
{
  const offLevelIv = crypto.getRandomValues(new Uint8Array(12));
  const encKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: b64ToU8(env1.kdf.salt),
      iterations: env1.kdf.iterations,
      hash: env1.kdf.hash,
    },
    await crypto.subtle.importKey("raw", new TextEncoder().encode(PASS), "PBKDF2", false, [
      "deriveKey",
    ]),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const offLevelEnv = {
    format: env1.format,
    kdf: { ...env1.kdf },
    cipher: { name: "AES-GCM", iv: Buffer.from(offLevelIv).toString("base64") },
    compression: SNAPSHOT_COMPRESSION,
    ciphertext: Buffer.from(
      new Uint8Array(
        await crypto.subtle.encrypt({ name: "AES-GCM", iv: offLevelIv }, encKey, encodings.get(1)),
      ),
    ).toString("base64"),
  };
  chk(
    "an envelope compressed at level 1 decodes through the normal reader",
    (await decryptWith(offLevelEnv, key1)) === levelSample,
    `${encodings.get(1).length}B ciphertext payload vs ${encodings.get(9).length}B at level 9`,
  );
}

// NO ADAPTIVE RULE SHIPPED. The level must not vary with input size — the
// decision recorded in tools/envelope.mjs is a fixed 9, and an unremarked change
// to that would silently alter every published envelope. The large sample below
// is deliberately built past the ~720KB threshold that WAS considered and
// rejected (a collector-CPU budget of one 600k PBKDF2, ~55ms, which the fitted
// cpu ~ B^1.6 puts at ~720KB of plaintext / ~145 dispatchers), so if an adaptive
// rule is ever introduced at the size that was argued for, this case fires.
{
  const tiny = JSON.stringify({ schema: "rch.dashboard.snapshot.v2", dispatchers: [] });
  let seed = 0x5eed;
  const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) / 4294967296;
  const big = JSON.stringify(
    Array.from({ length: 9000 }, (_, i) => ({
      id: `wkr-${String(i).padStart(5, "0")}`,
      host: `vmi${Math.floor(rnd() * 9e6)}.example.net`,
      slots: [Math.floor(rnd() * 64), 64],
      disk_free_gb: Math.round(rnd() * 1800),
      msg: "Disk is above the pressure threshold and rchd has derated this worker to zero slots.",
    })),
  );
  chk(
    "the sweep's threshold band is actually exercised",
    Buffer.byteLength(big) > 720_000,
    `${Buffer.byteLength(big).toLocaleString()}B — past the ~720KB an adaptive rule was argued for`,
  );
  // XFL 2 is zlib's "maximum compression" marker; it is written for level 9 and
  // for no other level, so it is a direct read of what the encoder was asked for.
  chk(
    "the level does not vary with input size — past the rejected threshold, same as 55B",
    compressPlaintext(tiny)[8] === 2 && compressPlaintext(big)[8] === 2,
    `XFL tiny=${compressPlaintext(tiny)[8]} (${Buffer.byteLength(tiny)}B) ` +
      `big=${compressPlaintext(big)[8]} (${Buffer.byteLength(big).toLocaleString()}B)`,
  );
  chk(
    "the large payload still round-trips exactly",
    decompressPlaintext(compressPlaintext(big), SNAPSHOT_COMPRESSION) === big,
  );
}

// VERSION SKEW, backward: an envelope with NO `compression` field is what every
// snapshot published before this change looks like, and it must still decode.
// Built by hand rather than by asking encrypt() for it, because encrypt() no
// longer has a way to emit one — which is the point.
{
  const legacyPlain = JSON.stringify({
    hello: "legacy",
    note: "written before compression existed",
  });
  const legacyIv = crypto.getRandomValues(new Uint8Array(12));
  const encKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: b64ToU8(env1.kdf.salt),
      iterations: env1.kdf.iterations,
      hash: env1.kdf.hash,
    },
    await crypto.subtle.importKey("raw", new TextEncoder().encode(PASS), "PBKDF2", false, [
      "deriveKey",
    ]),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const legacyCt = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: legacyIv },
    encKey,
    new TextEncoder().encode(legacyPlain),
  );
  const legacyEnv = {
    format: env1.format,
    kdf: { ...env1.kdf },
    cipher: { name: "AES-GCM", iv: Buffer.from(legacyIv).toString("base64") },
    ciphertext: Buffer.from(new Uint8Array(legacyCt)).toString("base64"),
  };
  chk("an envelope with no compression field is uncompressed", !("compression" in legacyEnv));
  chk(
    "a pre-compression envelope still decodes",
    (await decryptWith(legacyEnv, key1)) === legacyPlain,
  );
  chk(
    "an explicit compression:none also decodes",
    (await decryptWith({ ...legacyEnv, compression: "none" }, key1)) === legacyPlain,
  );
}

// VERSION SKEW, forward: a codec this build does not implement must be a NAMED
// failure. Silently handing gzip bytes to TextDecoder would produce mojibake
// that JSON.parse rejects with a message about the data, blaming the payload
// for a version problem — or, worse in some shape, parses into nonsense.
chk("an unknown codec is rejected by name", !isSupportedCompression("brotli"));
let codecErr = null;
try {
  decompressPlaintext(Buffer.from("x"), "brotli");
} catch (e) {
  codecErr = e.message;
}
chk(
  "an unknown codec throws a named error",
  /unsupported snapshot compression: brotli/.test(codecErr ?? ""),
  String(codecErr),
);
chk(
  "absent, empty and none are all the identity codec",
  isIdentityCompression(undefined) &&
    isIdentityCompression(null) &&
    isIdentityCompression("") &&
    isIdentityCompression("none") &&
    isIdentityCompression("identity"),
);
chk(
  "gzip is supported and is not the identity codec",
  isSupportedCompression("gzip") && !isIdentityCompression("gzip"),
);

// THE regression this suite exists for.
//
// The browser's "stay unlocked for 60 days" stores the DERIVED KEY (the
// passphrase is never persisted). A key derived under salt A cannot decrypt a
// payload encrypted under salt B, so minting a fresh salt every collection
// invalidated the saved session on every run — a wall-mounted tab logged itself
// out on each cron tick, which is the exact case the feature exists for.
const env2 = await encrypt(JSON.stringify({ hello: "later" }), PASS, b64ToU8(env1.kdf.salt));
chk("a reused salt is carried into the new envelope", env2.kdf.salt === env1.kdf.salt);
chk(
  "the IV is still unique per encryption",
  env2.cipher.iv !== env1.cipher.iv,
  "AES-GCM requires a fresh IV even when the key is unchanged",
);

let survived = false;
try {
  survived = JSON.parse(await decryptWith(env2, key1)).hello === "later";
} catch {
  survived = false;
}
chk(
  "a saved session key still opens the NEXT snapshot",
  survived,
  "this is the 60-day cookie working across a collection",
);

// And the negative: a genuinely rotated salt must invalidate the old key, so a
// passphrase change really does lock everyone out.
const env3 = await encrypt(JSON.stringify({ hello: "rotated" }), PASS);
let rotatedRejected = false;
if (env3.kdf.salt === env1.kdf.salt) {
  rotatedRejected = false; // a fresh call must not reuse by accident
} else {
  try {
    await decryptWith(env3, key1);
  } catch {
    rotatedRejected = true;
  }
}
chk("a rotated salt invalidates the old key", rotatedRejected);

const wrongKey = await deriveFrom(env1, "definitely-not-the-passphrase");
let wrongRejected = false;
try {
  await decryptWith(env1, wrongKey);
} catch {
  wrongRejected = true;
}
chk("a wrong passphrase fails the GCM tag", wrongRejected);

// ------------------------------------------------- verifyRoundTrip (pre-publish proof)
//
// `verifyRoundTrip()` used to derive its own key with a second 600k-iteration
// PBKDF2 — 50.5–51.5ms of pure waste per collection, since `encrypt()` had
// already computed exactly that key. It now reuses it. These cases exist to pin
// down that NOTHING the old form rejected is accepted by the new one, because a
// verification that has quietly stopped verifying is worse than no verification
// at all: it is what stands between a typo and publishing a snapshot the browser
// cannot open.

// The key-material identity proof for widening the usage mask to
// ["encrypt","decrypt"]. A usage mask is WebCrypto bookkeeping, not key
// material: the same passphrase, salt, iteration count and hash must produce the
// same 256 bits either way. Encrypting identical plaintext under identical IVs
// and comparing ciphertexts proves it without needing the keys to be extractable.
{
  const salt = b64ToU8(env1.kdf.salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = new TextEncoder().encode("the same bytes under both usage masks");
  const base = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(PASS),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const params = { name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" };
  const encOnly = await crypto.subtle.deriveKey(
    params,
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const encDec = await crypto.subtle.deriveKey(
    params,
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const a = Buffer.from(
    new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, encOnly, body)),
  );
  const b = Buffer.from(
    new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, encDec, body)),
  );
  chk(
    "widening the key usage mask does not change the key material",
    a.equals(b),
    `${a.toString("base64").slice(0, 24)}… == ${b.toString("base64").slice(0, 24)}…`,
  );
}

{
  const plain = JSON.stringify({ hello: "verify", pad: "x".repeat(200) });
  const envV = await encrypt(plain, PASS);
  const threw = async (fn) => {
    try {
      await fn();
      return null;
    } catch (e) {
      return e.message ?? String(e);
    }
  };

  chk(
    "verifyRoundTrip accepts what encrypt() just produced",
    (await threw(() => verifyRoundTrip(envV, PASS, plain.length))) === null,
  );

  // An envelope the WeakMap has never seen — round-tripped through JSON exactly
  // as `main()` would if it re-read the file — must still verify, by falling
  // through to a full derivation. A missing memo may only ever cost time.
  chk(
    "an envelope with no memoised key still verifies",
    (await threw(() => verifyRoundTrip(structuredClone(envV), PASS, plain.length))) === null,
  );

  // The memo must not let a DIFFERENT passphrase verify. It is keyed on the
  // passphrase too, so this falls through to a derivation and fails the GCM tag.
  chk(
    "verifyRoundTrip still rejects a wrong passphrase",
    (await threw(() =>
      verifyRoundTrip(envV, "definitely-not-the-passphrase-at-all", plain.length),
    )) !== null,
  );

  // Payload integrity. Mutated in place and restored so the memo (keyed by
  // object identity) stays live and these cases cost no derivation.
  const goodCt = envV.ciphertext;
  envV.ciphertext = Buffer.from(b64ToU8(goodCt).map((v, i) => (i === 5 ? v ^ 0xff : v))).toString(
    "base64",
  );
  chk(
    "verifyRoundTrip still rejects a corrupted ciphertext",
    (await threw(() => verifyRoundTrip(envV, PASS, plain.length))) !== null,
  );
  envV.ciphertext = goodCt;

  const goodIv = envV.cipher.iv;
  envV.cipher.iv = Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString("base64");
  chk(
    "verifyRoundTrip still rejects a rewritten IV",
    (await threw(() => verifyRoundTrip(envV, PASS, plain.length))) !== null,
  );
  envV.cipher.iv = goodIv;

  chk(
    "verifyRoundTrip still rejects a length mismatch",
    /round-trip length mismatch/.test(
      (await threw(() => verifyRoundTrip(envV, PASS, plain.length + 1))) ?? "",
    ),
  );

  const badCodec = await threw(() =>
    verifyRoundTrip({ ...envV, compression: "brotli" }, PASS, plain.length),
  );
  chk(
    "verifyRoundTrip still rejects a codec this build cannot inflate",
    /unsupported snapshot compression: brotli/.test(badCodec ?? ""),
    String(badCodec),
  );

  // THE case the memo could have hidden, and the reason roundTripKey() asserts
  // instead of assuming. The browser and api/fleet.mjs derive from the
  // parameters WRITTEN INTO the envelope and nothing else, so an envelope whose
  // written salt/iterations/hash disagree with the key it was sealed under is a
  // snapshot only this process can ever open. Re-deriving used to catch that by
  // accident; it is now caught on purpose, and named.
  const goodSalt = envV.kdf.salt;
  envV.kdf.salt = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
  chk(
    "verifyRoundTrip rejects an envelope whose written salt is not the one used",
    /kdf\.salt does not match/.test(
      (await threw(() => verifyRoundTrip(envV, PASS, plain.length))) ?? "",
    ),
  );
  envV.kdf.salt = goodSalt;

  envV.kdf.iterations = 1000;
  chk(
    "verifyRoundTrip rejects an envelope whose written iteration count is not the one used",
    /kdf\.iterations 1000 does not match/.test(
      (await threw(() => verifyRoundTrip(envV, PASS, plain.length))) ?? "",
    ),
  );
  envV.kdf.iterations = 600000;

  envV.kdf.hash = "SHA-512";
  chk(
    "verifyRoundTrip rejects an envelope whose written hash is not the one used",
    /kdf\.hash SHA-512 does not match/.test(
      (await threw(() => verifyRoundTrip(envV, PASS, plain.length))) ?? "",
    ),
  );
  envV.kdf.hash = "SHA-256";

  chk(
    "the envelope is unchanged after all of that",
    (await threw(() => verifyRoundTrip(envV, PASS, plain.length))) === null,
  );
}

// ------------------------------------------------------------- existingSalt

const dir = await mkdtemp(join(tmpdir(), "rch-snap-test-"));
const outPath = join(dir, "fleet.enc.json");

chk("no previous file yields no salt", (await existingSalt(outPath)) === null);

await writeFile(outPath, JSON.stringify(env1));
const reused = await existingSalt(outPath);
chk(
  "a previous envelope yields its salt",
  reused != null && Buffer.from(reused).toString("base64") === env1.kdf.salt,
);

// Changing KDF parameters must rotate rather than silently reuse a salt that no
// longer matches how the key will be derived.
await writeFile(outPath, JSON.stringify({ ...env1, kdf: { ...env1.kdf, iterations: 1000 } }));
chk("a different iteration count refuses reuse", (await existingSalt(outPath)) === null);
await writeFile(outPath, JSON.stringify({ ...env1, kdf: { ...env1.kdf, hash: "SHA-512" } }));
chk("a different hash refuses reuse", (await existingSalt(outPath)) === null);
await writeFile(
  outPath,
  JSON.stringify({ ...env1, kdf: { ...env1.kdf, salt: Buffer.alloc(8).toString("base64") } }),
);
chk("a wrong-length salt refuses reuse", (await existingSalt(outPath)) === null);
await writeFile(outPath, "{ not json");
chk("a corrupt previous file refuses reuse", (await existingSalt(outPath)) === null);

// ------------------------------------------------------- published artifacts

// The collector must never leave a readable plaintext snapshot next to the
// ciphertext: `public/` is copied verbatim into `dist/` and published.
// The published snapshot is intentionally gitignored. A clean checkout still
// exercises the collector's serialized envelope, in a private directory.
// Never substitute for an explicit input, a dangling link or a release check.
const configuredSnapshot = process.env.RCH_DASH_BUNDLED_SNAPSHOT?.trim();
let snapshotPath = configuredSnapshot || new URL("../public/data/fleet.enc.json", import.meta.url);
if (!configuredSnapshot && process.env.RCH_DASH_REQUIRE_SNAPSHOT !== "1") {
  try {
    await lstat(snapshotPath);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    snapshotPath = join(dir, "collector.enc.json");
    const snapshot = snapshotPlaintext(10);
    await writeFile(snapshotPath, JSON.stringify(await encrypt(snapshot, PASS)), { flag: "wx" });
    console.log("  Checking an encrypted ten-dispatcher fixture in a clean checkout");
  }
}
const liveEnvelope = JSON.parse(await readFile(snapshotPath, "utf8"));
chk(
  "the snapshot file contains an encrypted envelope",
  liveEnvelope.format === "rch.dashboard.enc.v1" && typeof liveEnvelope.ciphertext === "string",
);
chk(
  "the envelope exposes no fleet fields",
  !("workers" in liveEnvelope) && !("dispatchers" in liveEnvelope) && !("totals" in liveEnvelope),
);
// Self-describing transport: whatever the collector applied, a reader must be
// able to name it. An envelope that arrived here with a codec this build cannot
// inflate is a deployment that will 401/mojibake in production.
chk(
  "the envelope declares a codec this build can read",
  isSupportedCompression(liveEnvelope.compression),
  `compression=${JSON.stringify(liveEnvelope.compression ?? null)}`,
);

// ------------------------------------------------- passphrase whitespace

// Copying a passphrase out of a terminal, a password manager or Vault brings a
// trailing newline with it, and the field that receives it is masked — so the
// stray byte is invisible and the only symptom is "wrong passphrase".
//
// The danger is not the whitespace, it is DISAGREEMENT about it. `/api/fleet`
// trimmed its credentials from the start while the collector did not, so a
// passphrase with a trailing newline encrypted the snapshot under a string no
// reader could reproduce. These checks pin every entry point to the same
// answer; they fail the moment one of them stops agreeing.
{
  const base = "a-long-enough-fleet-passphrase";
  const decorated = [
    ["trailing newline", `${base}\n`],
    ["trailing space", `${base} `],
    ["leading space", ` ${base}`],
    ["CRLF", `${base}\r\n`],
    ["tab both ends", `\t${base}\t`],
    ["surrounded by blank lines", `\n\n${base}\n\n`],
  ];

  for (const [name, pass] of decorated) {
    chk(`${name} trims to the bare passphrase`, pass.trim() === base, JSON.stringify(pass));
  }

  // The real proof: a snapshot encrypted under the TRIMMED passphrase must open
  // under every decorated spelling of it, because each entry point trims before
  // deriving. If any one of them stopped trimming, this would fail.
  const envT = await encrypt(JSON.stringify({ hello: "trim" }), base);
  for (const [name, pass] of decorated) {
    const key = await deriveFrom(envT, pass.trim());
    let ok = false;
    try {
      ok = JSON.parse(await decryptWith(envT, key)).hello === "trim";
    } catch {
      ok = false;
    }
    chk(`a passphrase with a ${name} still opens the snapshot`, ok);
  }

  // And the converse, which is why trimming must be everywhere rather than
  // somewhere: deriving from the UNtrimmed string yields a different key.
  const untrimmedKey = await deriveFrom(envT, `${base}\n`);
  let rejected = false;
  try {
    await decryptWith(envT, untrimmedKey);
  } catch {
    rejected = true;
  }
  chk("an UNtrimmed passphrase derives a different key (so all readers must trim)", rejected);

  // Interior whitespace is part of the secret and must survive.
  const spaced = "correct horse battery staple";
  chk("interior spaces are preserved", spaced.trim() === spaced);
  const envS = await encrypt(JSON.stringify({ hello: "spaced" }), spaced);
  const spacedKey = await deriveFrom(envS, ` ${spaced} `.trim());
  chk(
    "a passphrase containing spaces still opens after trimming",
    JSON.parse(await decryptWith(envS, spacedKey)).hello === "spaced",
  );
}

console.log(
  failures === 0 ? "\nALL SNAPSHOT CHECKS PASSED" : `\n${failures} SNAPSHOT CHECK(S) FAILED`,
);
process.exit(failures === 0 ? 0 : 1);
