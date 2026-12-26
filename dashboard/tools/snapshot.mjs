#!/usr/bin/env node
/**
 * rch fleet dashboard — snapshot collector.
 *
 * Collects live state from every rch DEV MACHINE (dispatcher) over SSH, folds in
 * the worker pool each one can see, encrypts the result with AES-256-GCM (key
 * derived from a passphrase via PBKDF2-HMAC-SHA256), and writes an encrypted
 * envelope.
 *
 * The encryption is NOT decoration. `remote_compilation_helper` is a PUBLIC
 * repository and this payload contains fleet hostnames, IP addresses and
 * hardware inventory. Everything that reaches disk here is ciphertext; the
 * passphrase never leaves the operator's machine or browser.
 *
 * Primary data source is `rch status --json`, which is far richer than the
 * individual `workers`/`queue` commands:
 *   - `posture`                     -> is this dev machine actually able to offload
 *   - `stats.remote_count/local_count` -> is it in fact offloading, or silently local
 *   - `recent_builds[].location`    -> per-build local-vs-remote with worker id
 *   - `workers[].used_slots/total_slots` -> the REAL derated slot counts
 *                                      (`rch workers list` shows only the
 *                                       CONFIGURED ceiling and hides derating,
 *                                       which is what hid the 2026-08-26
 *                                       admission outage)
 *   - `workers[].pressure_*`        -> disk/mem/io pressure with reason codes
 *   - `remediation_hints`           -> actionable per-worker advice
 *
 * Usage:
 *   RCH_DASH_PASSPHRASE='<long passphrase>' node tools/snapshot.mjs \
 *       --dispatchers builder-a,builder-b,local \
 *       --out public/data/fleet.enc.json
 *
 * `--dispatchers` takes ssh targets that RUN rch. Use `local` for the machine
 * you collect from, so it monitors itself too. Keep your real host list in a
 * gitignored .env rather than in source.
 */

import { execFile } from "node:child_process";
import { webcrypto as crypto } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";

import { compressPlaintext, decompressPlaintext, SNAPSHOT_COMPRESSION } from "./envelope.mjs";
import {
  canonicalWrapper, compilerSurvey, compilerTotals, diskUsagePct, exactBuildId, isHookDead, isStalledBuild,
  packBuildCompletion, packBuildTiming, placementHold, queueBlockers, validGrowthCap, workerTags,
} from "../src/problems.js";

const execFileAsync = promisify(execFile);

const PBKDF2_ITERATIONS = 600_000;
const SCHEMA = "rch.dashboard.snapshot.v2";
const SSH_TIMEOUT_MS = 90_000;
const MAX_BUFFER = 64 * 1024 * 1024;

/**
 * How many dispatchers to probe at once.
 *
 * The fan-out used to be unbounded AND four-wide per host: every dispatcher
 * issued `rch status`, `rch workers capabilities`, `rch workers list` and a
 * curl of the metrics endpoint as four independent `ssh` processes, so a
 * 10-machine fleet opened 36 simultaneous TCP connections and paid 36 full
 * key-exchange handshakes — on the COLLECTOR's cpu, which is the machine that
 * is usually already busy. Each host now needs exactly one connection, so the
 * count is N, not 4N; this caps N as well so a 60-machine fleet cannot melt the
 * collector's file-descriptor and process budget.
 *
 * 16 is above every fleet this has run against, so today it throttles nothing
 * and the collection order and output are bit-identical to the unbounded form.
 */
const DEFAULT_MAX_PARALLEL = 16;

// ---------------------------------------------------------------- arg parsing

function parseArgs(argv) {
  const args = {
    dispatchers: ["local"],
    out: "public/data/fleet.enc.json",
    historyFile: ".snapshot-history.json",
    historyMax: 96,
    label: "rch fleet",
    maxParallel: DEFAULT_MAX_PARALLEL,
    // rchd tailnet API (bd-2f5ms): bearer token, and how long the ssh-only
    // self-checks (doctor / shim / hook / command counts) may be reused between ticks.
    apiToken: null,
    selfcheckMaxAge: 900,
    selfcheckCache: ".selfcheck-cache.json",
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    // A trailing flag used to hand `undefined` to .split() and die with a stack
    // trace instead of saying which option was missing its value.
    const next = () => {
      const v = argv[++i];
      if (v === undefined) {
        console.error(`${a} requires a value`);
        process.exit(2);
      }
      return v;
    };
    if (a === "--dispatchers")
      args.dispatchers = next()
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    else if (a === "--out") args.out = next();
    else if (a === "--label") args.label = next();
    else if (a === "--history-file") args.historyFile = next();
    else if (a === "--history-max") {
      const n = Number(next());
      // slice(-0) and slice(-NaN) both return the WHOLE array, so a bad value
      // here silently made history grow without bound.
      if (!Number.isInteger(n) || n < 1) {
        console.error("--history-max must be a positive integer");
        process.exit(2);
      }
      args.historyMax = n;
    } else if (a === "--max-parallel") {
      const n = Number(next());
      if (!Number.isInteger(n) || n < 1) {
        console.error("--max-parallel must be a positive integer");
        process.exit(2);
      }
      args.maxParallel = n;
    } else if (a === "--api-token") args.apiToken = next();
    else if (a === "--selfcheck-max-age") {
      const n = Number(next());
      if (!Number.isInteger(n) || n < 0) {
        console.error("--selfcheck-max-age must be a non-negative integer (seconds)");
        process.exit(2);
      }
      args.selfcheckMaxAge = n;
    } else if (a === "--selfcheck-cache") args.selfcheckCache = next();
    else if (a === "--help" || a === "-h") {
      console.log(
        "usage: RCH_DASH_PASSPHRASE=... node tools/snapshot.mjs\n" +
          "  [--dispatchers a,b=100.x.y.z:9101,c]\n" +
          "                         dev machines. `name` = probe over ssh; `name=host:port` = ask\n" +
          "                         rchd's tailnet status API (config [api]) and ssh only for the\n" +
          "                         doctor/shim/hook self-checks and the command counts.\n" +
          "                         Use `local` for this machine\n" +
          "  [--api-token T]        bearer token for the API (or RCH_DASH_API_TOKEN)\n" +
          "  [--selfcheck-max-age S] reuse ssh self-checks this old, in seconds (default 900)\n" +
          "  [--selfcheck-cache path] where they are kept (default .selfcheck-cache.json)\n" +
          "  [--out path] [--label name] [--history-file path] [--history-max N]\n" +
          `  [--max-parallel N]     dispatchers probed at once (default ${DEFAULT_MAX_PARALLEL})`,
      );
      process.exit(0);
    } else {
      console.error(`unknown argument: ${a}`);
      process.exit(2);
    }
  }
  return args;
}

// ------------------------------------------------------------------ ssh layer

const LOCAL_ALIASES = new Set(
  ["local", "localhost", hostname(), hostname().split(".")[0]].map((s) => s.toLowerCase()),
);

/**
 * Is this dispatcher THIS machine? Compared case-insensitively and with any
 * `user@` prefix stripped: `os.hostname()` returns the mixed-case name
 * (`Mac-mini-max`) while the ssh alias people actually write is lowercase, so a
 * case-sensitive match silently made the local box ssh to itself.
 */
export function isLocalDispatcher(host) {
  const h = String(host).trim().toLowerCase();
  const at = h.lastIndexOf("@");
  return LOCAL_ALIASES.has(at === -1 ? h : h.slice(at + 1));
}

/** Canonical dispatcher id, so `local`, `localhost` and `user@host` don't produce duplicate entries for one machine. */
export function dispatcherId(host) {
  return isLocalDispatcher(host) ? hostname().split(".")[0] : String(host).trim();
}

/**
 * Run a command on a dispatcher. `local` (or this machine's own hostname) runs
 * without ssh, so the machine you collect FROM can also be monitored — the macs
 * are dispatchers too. Never throws; returns {ok, stdout, error}.
 */
async function run(host, command) {
  const isLocal = isLocalDispatcher(host);
  try {
    const { stdout } = isLocal
      ? await execFileAsync("bash", ["-lc", command], {
          timeout: SSH_TIMEOUT_MS,
          maxBuffer: MAX_BUFFER,
        })
      : await execFileAsync(
          "ssh",
          [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=12",
            "-o",
            "StrictHostKeyChecking=accept-new",
            host,
            command,
          ],
          { timeout: SSH_TIMEOUT_MS, maxBuffer: MAX_BUFFER },
        );
    return { ok: true, stdout };
  } catch (err) {
    // A non-zero exit still yields useful stdout for some rch subcommands.
    const stdout = err?.stdout ?? "";
    return { ok: stdout.trim().length > 0, stdout, error: describeExecError(err) };
  }
}

/**
 * One line that says what went wrong, not the command that went wrong.
 *
 * `execFile`'s message is "Command failed: ssh <host> <the entire probe
 * script>\n<stderr>", so surfacing it verbatim put ~2KB of shell into every
 * unreachable machine's problem row and buried the one useful line —
 * "ssh: connect to host 10.10.10.1 port 22: Connection refused" — at the end.
 * ssh and rch both put the reason on stderr's last non-empty line; fall back
 * to the exit/signal code, then to the first line of the message with the
 * script stripped.
 */
export function describeExecError(err) {
  const stderrLines = String(err?.stderr ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const last = stderrLines[stderrLines.length - 1];
  if (last) return last.slice(0, 200);
  if (err?.killed || err?.signal)
    return `killed by ${err.signal ?? "timeout"} after ${SSH_TIMEOUT_MS / 1000}s`;
  if (typeof err?.code === "number") return `exited ${err.code}`;
  const msg = String(err?.shortMessage || err?.message || err).split(/\r?\n/)[0];
  // "Command failed: ssh -o ... host d=$(mktemp" -> "Command failed: ssh host"
  return msg
    .replace(/\s+d=\$\(mktemp[\s\S]*$/, "")
    .replace(/-o \S+=\S+\s+/g, "")
    .slice(0, 200);
}

// --------------------------------------------------------- the combined probe

/**
 * The seven questions asked of every dispatcher, in wire order (four about the
 * pool as this box sees it, three about the box itself).
 *
 * These used to be FOUR separate `ssh` invocations fired with `Promise.all`,
 * which meant four TCP connections and four full key-exchange handshakes per
 * host — 36 of them on a 10-machine fleet, all racing on the collector's own
 * cpu. They are now one connection per host, and the four commands still run
 * CONCURRENTLY, on the far side.
 *
 * `cmd` is byte-for-byte what each command used to be, including the per-command
 * `timeout` budget and the `2>/dev/null`. That matters more than it looks:
 *   - the budgets genuinely differ (70/70/45/10s) and running them serially in
 *     one shell would let a wedged `rch status` eat the whole run — measured at
 *     p50 2,955ms/host against 834ms for the parallel form, so the far side
 *     must fork, not sequence;
 *   - `timeout(1)` does not exist on a stock macOS, and one dispatcher is a Mac.
 *     It resolves there only because Homebrew's coreutils is on the default
 *     non-login ssh PATH. Keeping the command text identical keeps that working
 *     (and keeps it failing the same recognisable way if Homebrew ever goes).
 *   - the `export PATH` prefix stays INSIDE each rch section's subshell, so it
 *     cannot leak into the `curl` section and change which curl runs.
 */
const PROBE_SECTIONS = [
  { key: "s", cmd: rchProbeCommand("status", 70) },
  { key: "c", cmd: rchProbeCommand("workers capabilities", 70) },
  { key: "l", cmd: rchProbeCommand("workers list", 45) },
  { key: "m", cmd: "curl -s --max-time 10 http://127.0.0.1:9100/metrics 2>/dev/null" },
  // The three questions `rch status` cannot answer about the DEV MACHINE
  // itself. Each is a distinct way a box quietly stops offloading while every
  // worker looks fine:
  //   doctor      -> is the hook wired, is the daemon socket up, config valid,
  //                  SSH keys sane (34 checks, ~1.5s, no worker probes)
  //   shim status -> is the cargo shim installed/current/first on PATH, and
  //                  when the dispatcher last scanned for unmanaged compilers
  //   hook status -> per-agent PreToolUse hook install state (Claude Code,
  //                  Codex, Gemini, Continue), ~40ms
  { key: "d", cmd: rchProbeCommand("doctor", 40) },
  { key: "h", cmd: rchProbeCommand("shim status", 20) },
  { key: "k", cmd: rchProbeCommand("hook status", 20) },
];

function rchProbeCommand(subcommand, timeoutSec) {
  return `export PATH="$HOME/.local/bin:$PATH"; timeout ${timeoutSec} rch ${subcommand} --json 2>/dev/null`;
}

/**
 * Per-process section marker. Random, because the payload is not ours: a build
 * command string in `rch status` or a Prometheus label could in principle
 * contain any fixed sentinel we picked, and a payload that can forge a frame
 * boundary can move bytes from one section into another. A 16-hex-digit nonce
 * that only exists inside this process cannot be guessed by the data.
 */
const PROBE_NONCE = Buffer.from(crypto.getRandomValues(new Uint8Array(8))).toString("hex");

/**
 * One shell script that answers all seven questions over a single connection.
 *
 * Shape, and why each piece is the way it is:
 *
 *   d=$(mktemp -d ...)     Temp files are what makes CONCURRENT sections
 *                          possible. Four background jobs cannot share one
 *                          stdout: `rch status --json` is tens of KB and writes
 *                          larger than PIPE_BUF are not atomic, so their bytes
 *                          would interleave and every section would be corrupt.
 *   if [ -n "$d" ] ... else
 *                          If `mktemp` fails — a full /data/tmp is a real
 *                          condition on this fleet — fall back to running the
 *                          four SEQUENTIALLY in the same connection. Slower, but
 *                          a slow dispatcher beats one that reports as dead.
 *   trap '... EXIT'        Removes exactly the four files this script created
 *                          and its own directory. Nothing else is touched, and
 *                          nothing is left behind on the host.
 *   wait $qN; eN=$?        The subcommand's OWN exit status, which is what makes
 *                          per-section failure reporting possible — see
 *                          sectionResult(). The four still ran in parallel;
 *                          waiting for them in order costs nothing.
 *   cat; echo; echo MARKER Content, then exactly one newline, then the marker on
 *                          its own line. splitProbeSections() relies on that
 *                          single added newline to reconstruct each section's
 *                          bytes EXACTLY, including the empty-output case that
 *                          the metrics scraper reports as an error.
 *
 * Everything here is POSIX sh: the fleet's login shells are a mix of bash and
 * zsh and ssh runs the command under whichever one the account has.
 */
export function buildProbeScript(nonce = PROBE_NONCE, sections = PROBE_SECTIONS) {
  const files = sections.map((s) => `"$d/${s.key}"`).join(" ");
  return [
    `d=$(mktemp -d "\${TMPDIR:-/tmp}/rchdash.XXXXXX" 2>/dev/null)`,
    `if [ -n "$d" ]; then`,
    `trap 'rm -f ${files}; rmdir "$d" 2>/dev/null' EXIT`,
    ...sections.map((s, i) => `{ ${s.cmd}; } > "$d/${s.key}" & q${i}=$!`),
    ...sections.map(
      (s, i) => `wait $q${i}; e${i}=$?\ncat "$d/${s.key}"; echo; echo "${nonce}:${s.key}:$e${i}"`,
    ),
    `else`,
    ...sections.map((s) => `( ${s.cmd} ); e=$?; echo; echo "${nonce}:${s.key}:$e"`),
    `fi`,
  ].join("\n");
}

/**
 * The ssh-only self-checks: what rchd's API cannot answer about the dev machine
 * itself. `n` is `rch status` again, for its `commands`: the client counts those
 * and the daemon does not know them. A full ssh probe has them in `s`.
 */
const SELFCHECK_KEYS = ["d", "h", "k", "n"];
const SELFCHECK_SECTIONS = [
  ...PROBE_SECTIONS.filter((s) => SELFCHECK_KEYS.includes(s.key)),
  { key: "n", cmd: rchProbeCommand("status", 70) },
];
const SELFCHECK_SCRIPT = buildProbeScript(PROBE_NONCE, SELFCHECK_SECTIONS);

/**
 * Split framed probe output back into `key -> {text, rc}`.
 *
 * The reconstruction is exact, not approximate. The emitter writes
 * `<content>\n<marker>\n`; splitting the whole stream on "\n" and re-joining a
 * section's tokens with "\n" consumes precisely the one newline the emitter
 * added, so `text` is the original bytes — `""` stays `""`, and a section whose
 * content already ended in a newline keeps it. That exactness is load-bearing:
 * `parseMetrics` reports "no response from 127.0.0.1:9100" on a FALSY stdout,
 * so a stray newline would silently convert a dead metrics endpoint into a
 * healthy-looking one with no workers in it.
 *
 * Bytes before the first marker belong to the first section, which is where ssh
 * banner noise landed before too — `rch`'s JSON is still located by scanning
 * from the first `{` to the last `}`.
 *
 * First marker for a key wins, so a duplicate frame cannot overwrite a section
 * that already parsed.
 */
export function splitProbeSections(stdout, nonce = PROBE_NONCE) {
  const out = new Map();
  const marker = new RegExp(`^${nonce}:([a-z]+):(-?\\d+)$`);
  let buf = [];
  for (const line of String(stdout ?? "").split("\n")) {
    const m = marker.exec(line);
    if (!m) {
      buf.push(line);
      continue;
    }
    if (!out.has(m[1])) out.set(m[1], { text: buf.join("\n"), rc: Number(m[2]) });
    buf = [];
  }
  return out;
}

/**
 * Turn one section of a probe into the `{stdout, error}` shape the parsers
 * below expect — the same shape `run()` used to hand them per command.
 *
 * This is where the old per-command failure isolation is preserved. The four
 * questions no longer have four exit statuses from four ssh processes, so the
 * far side reports each one's own status and it is reconstructed here:
 *
 *   section present, exit 0    -> {stdout, error: null}      (as before)
 *   section present, exit N!=0 -> {stdout, error: "exited N"} — and if stdout is
 *                                 non-empty the parsers IGNORE the error and use
 *                                 it, exactly as they did when a non-zero ssh
 *                                 still carried usable JSON.
 *   section absent             -> the transport error, or "no output". A section
 *                                 goes missing only when the connection itself
 *                                 failed, or the remote shell died before
 *                                 reaching it — in both cases every section is
 *                                 missing, which is precisely the old
 *                                 all-four-ssh-calls-failed case.
 *
 * So one failing subcommand degrades exactly one section: `workers list`
 * returning nothing still leaves `rch status` parsed, the dispatcher reachable,
 * and `config_degraded` set — see tests/snapshot.mjs.
 */
function sectionResult(probe, key) {
  const sec = probe.sections.get(key);
  if (sec) return { stdout: sec.text, error: sec.rc === 0 ? null : `exited ${sec.rc}` };
  // A per-section reason (the API transport records one per failed GET —
  // "HTTP 401", "timed out after 15s") beats the connection-wide one.
  return { stdout: "", error: probe.errors?.[key] ?? probe.error ?? null };
}

/**
 * Built once, so every dispatcher in a run is asked exactly the same question
 * under exactly the same nonce — the script is a pure function of
 * PROBE_SECTIONS and cannot drift between hosts.
 */
const PROBE_SCRIPT = buildProbeScript();

/** One connection per dispatcher. Never throws; returns {sections, error}. */
async function probeDispatcher(host) {
  const res = await run(host, PROBE_SCRIPT);
  return { sections: splitProbeSections(res.stdout), error: res.error ?? null };
}

// Completed BuildRecord IDs and admission ID lists contain JSON u64s.
// Preserve the tokens before re-encoding the API envelope or packing SSH.
// Older runtimes without source text can only vouch for safe integers.
function parseStatus(text) {
  // The reviver only learns the name of an array after visiting its entries.
  // Keep lossy or noncanonical tokens until then without changing other arrays.
  const tokens = new WeakMap();
  return JSON.parse(text, function (key, value, context) {
    if (key === "id" && typeof value === "number" &&
        (Object.hasOwn(this, "exit_code") || typeof this.id_text === "string")) {
      return exactBuildId(context?.source ?? value, true);
    }
    if (Array.isArray(this) && typeof value === "number" &&
        (!Number.isSafeInteger(value) || (context?.source && context.source !== String(value)))) {
      if (!tokens.has(this)) tokens.set(this, new Map());
      tokens.get(this).set(key, context?.source ?? null);
    }
    if ((key === "orphaned_build_ids" || key === "active_build_ids") && Array.isArray(value)) {
      for (const [index, source] of tokens.get(value) ?? []) value[index] = source;
    }
    return value;
  });
}

/**
 * Parse an rch subcommand's standard `{data: ...}` JSON envelope.
 * Returns `{data, error}` — `data` is null on every failure and `error` says
 * why, so a dead daemon can be told apart from an unreachable host.
 */
function parseRchJson(subcommand, res) {
  if (!res.stdout.trim()) {
    return {
      data: null,
      error: res.error ? `${subcommand}: ${res.error}` : `${subcommand}: no output`,
    };
  }
  let parsed;
  try {
    // Tolerate leading log noise: take from the first '{' to the last '}'.
    const s = res.stdout;
    const start = s.indexOf("{");
    const end = s.lastIndexOf("}");
    if (start === -1 || end <= start)
      return { data: null, error: `${subcommand}: no JSON object in output` };
    const body = s.slice(start, end + 1);
    parsed = subcommand === "status" ? parseStatus(body) : JSON.parse(body);
  } catch (err) {
    return {
      data: null,
      error: `${subcommand}: unparseable JSON (${String(err?.message || err).slice(0, 120)})`,
    };
  }

  // The API envelope reports failure in `success`, and omits `data` entirely
  // when it fails. Returning `parsed?.data ?? parsed` handed back the ERROR
  // envelope, which is truthy — so an erroring or dead rchd was recorded as a
  // reachable dispatcher with no posture, and rendered as a benign "idle" box.
  if (parsed && parsed.success === false) {
    const e = parsed.error ?? {};
    const detail = [e.code, e.message].filter(Boolean).join(" ").trim();
    return { data: null, error: `${subcommand}: ${detail || "rch reported failure"}` };
  }
  if (parsed && typeof parsed === "object" && "data" in parsed) {
    return parsed.data == null
      ? { data: null, error: `${subcommand}: envelope carried no data` }
      : { data: parsed.data, error: null, timestamp: parsed.timestamp, success: parsed.success };
  }
  return { data: parsed ?? null, error: parsed == null ? `${subcommand}: empty payload` : null };
}

/** Scrape the daemon's Prometheus endpoint for probe latency. */
function parseMetrics(res) {
  const out = { latency: {}, lastSeen: {}, error: null };
  if (!res.stdout) {
    // Older daemons only report successful contact on this endpoint.
    out.error = `metrics: ${res.error || "no response from 127.0.0.1:9100"}`;
    return out;
  }
  const sum = {},
    count = {};
  for (const line of res.stdout.split("\n")) {
    if (!line || line[0] === "#") continue;
    let m;
    if ((m = line.match(/^rch_worker_latency_ms_sum\{worker="([^"]+)"\}\s+(\S+)/)))
      sum[m[1]] = Number(m[2]);
    else if ((m = line.match(/^rch_worker_latency_ms_count\{worker="([^"]+)"\}\s+(\S+)/)))
      count[m[1]] = Number(m[2]);
    else if ((m = line.match(/^rch_worker_last_seen_timestamp\{worker="([^"]+)"\}\s+(\S+)/)))
      out.lastSeen[m[1]] = Number(m[2]);
  }
  for (const id of Object.keys(sum)) if (count[id] > 0) out.latency[id] = sum[id] / count[id];
  return out;
}

// ------------------------------------------------------------------ collection

function num(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

// Mirror rch_common::DiskMount::is_valid. Paths are measured labels only,
// never command arguments. Keep only the two fields in the wire contract.
function diskMount(value) {
  const path = value?.mount_point;
  const fs = value?.fs_type;
  if (typeof path !== "string" || !path.startsWith("/") || Buffer.byteLength(path) > 4096 ||
    /[\p{Cc}\p{Cs}]/u.test(path) || path.split("/").some((part) => part === "." || part === "..")) {
    return null;
  }
  if (fs == null) return { mount_point: path };
  if (typeof fs !== "string" || !/^[a-zA-Z0-9_.+-]{1,64}$/.test(fs)) return null;
  return { mount_point: path, fs_type: fs };
}

function pressureMounts(raw) {
  if (!raw) return undefined;
  const mounts = {};
  for (const role of ["trigger", "build", "tightest"]) {
    const mount = diskMount(raw[role]);
    if (mount) mounts[role] = mount;
  }
  return Object.keys(mounts).length ? mounts : undefined;
}

function validCount(n) {
  return Number.isSafeInteger(n) && n >= 0;
}

// Match TestRunReason and worker_refusal_label in rch-telemetry/src/protocol.rs.
// Never expose arbitrary diagnostics or paths as keys in the agent response.
const failureReasons = new Set([
  "tests_failed", "build_failed", "worker_refused", "timed_out", "killed", "failed",
]);
const sourceRefusals = new Set([
  "RCH_SOURCE_ACTIVITY_LIVENESS_UNAVAILABLE",
  "RCH_SOURCE_ADMISSION_CLOCK_UNAVAILABLE",
  "RCH_SOURCE_CLAIM_LINK_FAILED",
  "RCH_SOURCE_CLAIM_ROOTS_UNAVAILABLE",
  "RCH_SOURCE_CLAIM_WRITE_FAILED",
  "RCH_SOURCE_CONTENT_ERROR",
  "RCH_SOURCE_FRESHNESS_UNAVAILABLE",
  "RCH_SOURCE_LOCK_LIVENESS_UNAVAILABLE",
  "RCH_SOURCE_LOCK_PROTOCOL_ERROR",
  "RCH_SOURCE_LOCK_UNAVAILABLE",
  "RCH_SOURCE_NAMESPACE_INVALID",
  "RCH_SOURCE_NAMESPACE_METADATA_LOCK_BUSY",
  "RCH_SOURCE_NAMESPACE_METADATA_LOCK_INVALID",
  "RCH_SOURCE_NAMESPACE_OBSERVER_UNAVAILABLE",
  "RCH_SOURCE_NAMESPACE_PRE_ADMISSION_FAILED",
  "RCH_SOURCE_REGISTRY_PRESSURE",
  "RCH_SOURCE_RETENTION_REFUSED",
  "RCH_SOURCE_SETTLEMENT_LOCK_BUSY",
]);

function completeBreakdown(raw, expected, known) {
  if (!expected || !raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const counts = {};
  let remaining = expected;
  for (const [label, n] of Object.entries(raw)) {
    if (!validCount(n) || n > remaining) return null;
    if (n === 0) continue;
    remaining -= n;
    const key = known(label) ? label : "unknown";
    counts[key] = (counts[key] ?? 0) + n;
  }
  return remaining === 0 ? counts : null;
}

function testCommandStats(raw) {
  if (!raw) return null;
  const { total_runs: runs, passed_runs: passed, failed_runs: failed, scope } = raw;
  if (![runs, passed, failed].every(validCount) || passed + failed !== runs) return null;
  const tests = { runs, passed, failed, scope: { source: "unknown" } };
  if (scope?.source === "stored_history") {
    tests.scope = { source: "stored_history" };
  } else if (scope?.source === "recent_memory" && validCount(scope.max_records) && scope.max_records >= runs) {
    tests.scope = { source: "recent_memory", max_records: scope.max_records };
  }

  const reasons = completeBreakdown(raw.failures_by_reason, failed, (key) => failureReasons.has(key));
  if (reasons) {
    tests.failures_by_reason = reasons;
    // Codes subdivide worker refusals only. Neither dimension can be inferred
    // from the exit status or from the other counters on an older daemon.
    const codes = completeBreakdown(raw.worker_refusals_by_code, reasons.worker_refused,
      (key) => /^RCH-E3[0-9]{2}$/.test(key) || sourceRefusals.has(key));
    if (codes) tests.worker_refusals_by_code = codes;
  }
  return tests;
}

// CommandCounts in rch/src/command_ledger.rs. Each `rch exec` command is in
// exactly one of them, however many workers it tried.
const commandOutcomes = [
  "answered", "ran_here", "refused", "no_result", "client_lost", "left_waiting", "cancelled", "running",
];

/**
 * The daemon can still tell us about workers after a status failure. Only a
 * successful client status can vouch for the command ledger. In schema 1.4+
 * it omits the object when no command started in the window.
 */
function commandCounts({ data, timestamp, success }, rc) {
  const invalid = { counts: null, error: "command counts: invalid sample" };
  if (!data || typeof data !== "object" || Array.isArray(data)) return invalid;
  const schema = data.schema_version;
  const version = typeof schema === "string" && /^1\.(0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.exec(schema);
  const minor = version ? Number(version[1]) : null;
  const omitted = !Object.hasOwn(data, "commands");
  if (omitted && (schema === undefined || (minor !== null && minor < 4))) {
    return { counts: null }; // Older clients have no ledger.
  }
  if (!Number.isSafeInteger(rc)) return invalid;
  if (rc !== 0) return { counts: null, error: `command counts: exited ${rc}` };
  if (!validCount(minor) || minor < 4 || success !== true ||
      !validCount(timestamp) || timestamp === 0 || timestamp > 8.64e12) return invalid;
  const as_of_unix_ms = timestamp * 1000;
  if (omitted) {
    const none = Object.fromEntries(commandOutcomes.map((key) => [key, 0]));
    return { counts: { window_hours: null, first_started_unix_ms: null, as_of_unix_ms, ...none } };
  }
  const raw = data.commands;
  // An unfamiliar outcome could change the denominator. Require every known
  // field and reject extras until we know how to count them.
  if (!raw || typeof raw !== "object" || Object.keys(raw).length !== commandOutcomes.length + 2) return invalid;
  const { window_hours, first_started_unix_ms } = raw;
  // The envelope timestamp has whole seconds and command starts have milliseconds.
  if (window_hours !== 24 || !validCount(first_started_unix_ms) || first_started_unix_ms === 0 ||
      first_started_unix_ms < as_of_unix_ms - 86_400_000 ||
      first_started_unix_ms >= as_of_unix_ms + 1000 || first_started_unix_ms > 8.64e15) return invalid;
  const values = commandOutcomes.map((key) => raw[key]);
  if (!values.every(validCount)) return invalid;
  const total = values.reduce((a, b) => a + b);
  if (total === 0 || !Number.isSafeInteger(total * 100)) return invalid;
  return { counts: { ...raw, as_of_unix_ms } };
}

// A worker ID can point to a different endpoint after a reload. Only fall
// back to the ID-keyed metrics gauge when the daemon predates probe_times.
function lastSuccessfulProbe(worker, metrics) {
  if (!Object.hasOwn(worker, "probe_times")) {
    const seconds = num(metrics.lastSeen?.[worker.id]);
    return seconds > 0 && seconds <= Date.now() / 1000 + 30 ? seconds : null;
  }
  const { last_probe_unix_ms: probe, last_success_unix_ms: success } = worker.probe_times ?? {};
  return Number.isSafeInteger(success) && Number.isSafeInteger(probe) &&
    success > 0 && success <= probe && probe <= Date.now() + 30_000 ? success / 1000 : null;
}

/** Higher = more alarming, so a max() merge keeps the worst observation. */
// rchd overlays pinned_only on the worker's health in /status. A reservation
// restricts automatic placement but still accepts a single explicit pin.
export function statusRank(s) {
  switch ((s ?? "").toLowerCase()) {
    case "healthy":
      return 0;
    case "busy":
      return 1; // not emitted by rch, kept for tolerance
    case "degraded":
      return 2; // responding slowly, but still serving
    case "pinned_only":
      return 3;
    case "draining":
      return 4; // finishing current jobs
    case "drained":
      return 5; // idle and accepting nothing
    case "disabled":
      return 6;
    case "unreachable":
    case "down":
      return 7;
    default:
      return s ? 1 : -1; // unknown label beats "no reading at all"
  }
}

export function circuitRank(c) {
  switch ((c ?? "").toLowerCase()) {
    case "closed":
      return 0;
    case "half_open":
      return 1;
    case "open":
      return 2;
    default:
      return -1;
  }
}

// rch emits a fourth state, `telemetry_gap` (rch/src/status_types.rs), which it
// renders as a warning. Omitting it here ranked it -1 — below healthy — so a
// dispatcher explicitly reporting "I have no telemetry for this worker" lost
// the merge to any other dispatcher's stale healthy reading.
const PRESSURE_RANK = new Map([["healthy", 0], ["telemetry_gap", 1], ["warning", 2], ["critical", 3]]);

function pressureRank(state) {
  return typeof state === "string" ? PRESSURE_RANK.get(state.toLowerCase()) ?? -1 : -1;
}

function pressureAge(age) {
  return Number.isFinite(age) && age >= 0 ? age : Infinity;
}

function diskRank(sample, usedPct) {
  // Count a pair only when it would also contribute to computeTotals.
  // With only one measurement, known free space is more useful than size.
  if (usedPct != null) return sample.disk_source === "build" ? 5 : 4;
  if (sample.disk_total_gb == null && Number.isFinite(sample.disk_free_gb) && sample.disk_free_gb >= 0) {
    return sample.disk_source === "build" ? 3 : 2;
  }
  return sample.disk_free_gb == null && Number.isFinite(sample.disk_total_gb) && sample.disk_total_gb > 0 ? 1 : 0;
}

function preferDisk(next, cur, nextId, curId) {
  const nextUsed = diskUsagePct(next);
  const curUsed = diskUsagePct(cur);
  const nextRank = diskRank(next, nextUsed);
  const curRank = diskRank(cur, curUsed);
  if (nextRank !== curRank) return nextRank > curRank;
  // Keep the more constrained disk when comparable observations disagree.
  if (nextUsed !== curUsed) return nextUsed > curUsed;
  if (nextRank >= 2 && next.disk_free_gb !== cur.disk_free_gb) return next.disk_free_gb < cur.disk_free_gb;
  if (Boolean(next.mount) !== Boolean(cur.mount)) return Boolean(next.mount);
  if (Boolean(next.mount?.fs_type) !== Boolean(cur.mount?.fs_type)) return Boolean(next.mount?.fs_type);
  // Keep identical readings with different labels stable across poll orders.
  return nextId < curId;
}

function capacityDisk(pressure) {
  return {
    disk_free_gb: pressure.disk_free_gb,
    disk_total_gb: pressure.disk_total_gb,
    disk_source: pressure.disk_source,
    mount: pressure.mounts_v1?.[pressure.disk_source],
  };
}

function tmpDisk(caps) {
  return {
    disk_free_gb: caps.tmp_disk_free_gb,
    disk_total_gb: caps.tmp_disk_total_gb,
    mount: caps.tmp_disk_mount,
  };
}

/**
 * Prefer the pressure reading that is (a) more alarming, or (b) equally
 * alarming but fresher. A stale "healthy" must never override a live "critical".
 */
export function pressureIsBetter(next, cur, nextId = "", curId = "") {
  if (!next) return false;
  if (!cur) return true;
  const nextRank = pressureRank(next.state);
  const curRank = pressureRank(cur.state);
  if (nextRank !== curRank) return nextRank > curRank;
  const nextAge = pressureAge(next.telemetry_age_secs);
  const curAge = pressureAge(cur.telemetry_age_secs);
  if (nextAge !== curAge) return nextAge < curAge;
  if ((next.telemetry_fresh === false) !== (cur.telemetry_fresh === false)) {
    return cur.telemetry_fresh === false;
  }

  // Preserve the trigger that explains a refusal. Among equally informative
  // verdicts, a legacy tightest mount (often /tmp) must not displace a
  // measured build volume just because its dispatcher was listed first.
  const nextTrigger = Boolean(next.mounts_v1?.trigger);
  const curTrigger = Boolean(cur.mounts_v1?.trigger);
  if (nextTrigger !== curTrigger) return nextTrigger;
  return preferDisk(capacityDisk(next), capacityDisk(cur), nextId, curId);
}

/**
 * `Promise.allSettled` with a ceiling on how many run at once.
 *
 * Results are written back BY INDEX, so the returned array is in input order
 * and carries the same `{status, value}` / `{status, reason}` shape
 * `Promise.allSettled` returns. That is the isomorphism: with `limit >= n` this
 * is `Promise.allSettled`, and `dispatchers[]` — which is positional, and which
 * the string table and every consumer index into — keeps its order at any limit.
 */
export async function allSettledBounded(items, limit, fn) {
  const out = new Array(items.length);
  const width = Math.max(1, Math.min(limit, items.length));
  let next = 0;
  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      try {
        out[i] = { status: "fulfilled", value: await fn(items[i], i) };
      } catch (reason) {
        out[i] = { status: "rejected", reason };
      }
    }
  };
  await Promise.all(Array.from({ length: width }, worker));
  return out;
}

// ------------------------------------------ tailnet API transport (bd-2f5ms)
//
// rchd can serve its `/status` over TCP on the tailnet (`[api] bind =
// "tailscale"` in config.toml, bearer token). A dispatcher written as
// `name=host:port` is asked over HTTP instead of ssh: four small GETs, no key
// exchange, sub-second, so the collector can run every couple of minutes
// instead of every twenty. What the API cannot answer — `rch doctor`,
// `rch shim status`, `rch hook status`, which are dev-machine-local CLI
// checks — still comes over ssh, but only every `--selfcheck-max-age` seconds,
// cached in a plaintext sidecar OUTSIDE public/ (it holds check names and
// messages, never hosts or IPs).
//
// If the API does not answer (down, wrong token, old rchd), the collector
// falls back to the full ssh probe for that machine and records why, so a
// half-rolled fleet keeps reporting instead of going dark.

/**
 * `name` -> ssh (the original transport). `name=host:port` (or `name=http://…`)
 * -> rchd's tailnet API. The name is still the ssh target for self-checks and
 * for the fallback.
 */
export function parseDispatcherSpec(spec) {
  const s = String(spec).trim();
  const eq = s.indexOf("=");
  if (eq === -1) return { host: s, api: null };
  const host = s.slice(0, eq).trim();
  let api = s.slice(eq + 1).trim();
  if (api && !/^https?:\/\//i.test(api)) api = `http://${api}`;
  return { host, api: api ? api.replace(/\/+$/, "") : null };
}

const API_TIMEOUT_MS = 15_000;

async function fetchApi(base, path, token) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), API_TIMEOUT_MS);
  try {
    const res = await fetch(`${base}${path}`, {
      headers: token ? { authorization: `Bearer ${token}` } : {},
      signal: ctl.signal,
      cache: "no-store",
    });
    const text = await res.text();
    return { ok: res.ok, status: res.status, text };
  } catch (e) {
    const reason =
      e?.name === "AbortError"
        ? `timed out after ${API_TIMEOUT_MS / 1000}s`
        : String(e?.cause?.message || e?.message || e);
    return { ok: false, status: 0, text: "", error: reason };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Mirror of `SystemPosture::from_status` in rch/src/status_types.rs, which
 * the CLI computes from the daemon's status and the API does not carry.
 * Returns `[posture, description]` with the CLI's exact strings, so the
 * dashboard's dev-machine verdict is the same whichever transport served it.
 */
export function postureFromDaemonStatus(full, now = Date.now()) {
  const gate = full?.admission;
  if (gate?.admission_closed === true || gate?.maintenance_closed === true ||
      gate?.shutdown_committed === true || gate?.ownership_failed === true || gate?.maintenance_owner) {
    return ["admission_closed", "Daemon admission is closed; new remote builds are waiting or refused"];
  }
  const d = full?.daemon ?? {};
  const workers = Array.isArray(full?.workers) ? full.workers : [];
  const critical = workers.filter((w) => w?.pressure_state === "critical").length;
  const total = num(d.workers_total) ?? 0;
  const healthy = num(d.workers_healthy) ?? 0;
  const unknown = ["readiness_unknown", "Daemon readiness is stale or inconsistent. Refresh status."];
  let available;
  if (Object.hasOwn(full ?? {}, "readiness")) {
    const r = full.readiness;
    const count = (n) => Number.isSafeInteger(n) && n >= 0;
    // Never combine a sample with another daemon's gate or a later hold.
    // This check runs at collection time, including on the SSH/CLI path.
    if (r?.schema_version !== 1 || !count(r.observed_unix_ms) || !r.observed_unix_ms ||
        Math.abs(now - r.observed_unix_ms) > 30_000 ||
        gate?.success !== true || gate.status !== "open" || gate.admission_closed !== false ||
        gate.maintenance_closed !== false || gate.ownership_failed !== false ||
        gate.shutdown_committed !== false || gate.maintenance_owner !== null ||
        typeof r.daemon_incarnation !== "string" || !r.daemon_incarnation ||
        r.daemon_incarnation !== gate.daemon_incarnation ||
        !count(r.maintenance_generation) || r.maintenance_generation !== gate.maintenance_generation ||
        !count(d.workers_total) || !count(d.workers_healthy) || healthy > total ||
        !count(d.slots_total) || !count(r.total_available_slots) ||
        r.total_available_slots !== d.slots_available || r.total_available_slots > d.slots_total ||
        !count(r.available_workers) || r.available_workers > total ||
        r.available_workers > r.total_available_slots) return unknown;
    available = r.available_workers > 0;
    if (r.workers_available !== available || (available
      ? r.status !== "ready" || r.reason != null
      : r.status !== "not_ready" || !["no_workers_available", "disk_reserved"].includes(r.reason) ||
        r.total_available_slots !== 0
    )) return unknown;
  } else {
    // A legacy summary can lack slot counts, circuit details, or the whole gate.
    if (gate?.success === false || (gate?.status != null && !["open", "admission_open"].includes(gate.status)) ||
        healthy > total || (d.slots_total != null && d.slots_available > d.slots_total) ||
        gate?.daemon_incarnation === "") return unknown;
    available = d.slots_available !== 0 && (workers.length === 0 ? healthy > 0 : workers.some(
      (w) => ["healthy", "degraded"].includes(w?.status) && !w.admin_disable &&
        w.pressure_state !== "critical" &&
        (w.circuit_state == null || ["closed", "half_open"].includes(w.circuit_state)) &&
        (w.total_slots == null || (w.used_slots ?? 0) < w.total_slots),
    ));
  }
  if (total === 0 || !available) {
    return ["local_only", "No workers available for automatic remote placement"];
  }
  if (healthy < total || critical > 0) {
    return ["degraded", "Some workers unavailable or pressure-blocked, partial remote capability"];
  }
  return ["remote_ready", "All workers healthy, remote compilation available"];
}

// Export bounded fields only. An owner's token, arbitrary daemon messages and
// stale free-slot counts must never accompany an admission verdict.
function poolObservation(full, posture) {
  const gate = full?.admission;
  const r = full?.readiness;
  const observed = r?.observed_unix_ms;
  const generation = gate?.maintenance_generation;
  const paired = r?.schema_version === 1 && gate && r.daemon_incarnation &&
    r.daemon_incarnation === gate.daemon_incarnation && r.maintenance_generation === generation;
  let reason = null;
  let slots = null;
  if (posture === "admission_closed") {
    slots = 0;
    if (gate?.shutdown_committed) reason = "shutdown_committed";
    else if (gate?.ownership_failed) reason = "durable_ownership_uncertain";
    else if (gate?.maintenance_closed || gate?.maintenance_owner) reason = "restart_admission_barrier_active";
    else reason = "admission_closed";
  } else if (posture === "readiness_unknown") {
    reason = "readiness_unknown";
  } else if (paired) {
    slots = r.total_available_slots;
    // Free slots, but running builds have reserved the disk (bd-8u95x).
    if (slots === 0) reason = r.reason === "disk_reserved" ? "disk_reserved" : "no_workers_available";
  } else return null;
  return {
    observed_unix_ms: paired && Number.isSafeInteger(observed) && observed > 0 && observed <= 8.64e15
      ? observed : null,
    maintenance_generation: Number.isSafeInteger(generation) && generation >= 0 ? generation : null,
    reason, slots,
  };
}

/**
 * Remediation hints for the API path. The CLI's hint generator
 * (`generate_worker_remediations`) lives in the `rch` binary and is not
 * served over HTTP; the daemon's own `issues[]` carry the same worker, a
 * summary and the command it wants run, so they become the hints. Their
 * `reason_code` is `daemon_issue` so a reader can tell the two sources apart.
 */
export function hintsFromIssues(issues) {
  return (Array.isArray(issues) ? issues : [])
    .filter((i) => i && typeof i === "object")
    .map((i) => {
      const worker = issueWorkerId(i);
      const sev = String(i.severity ?? "").toLowerCase();
      return {
        worker_id: worker,
        severity:
          sev === "error" || sev === "critical"
            ? "critical"
            : sev === "warning" || sev === "warn"
              ? "warning"
              : "info",
        message: i.summary ?? null,
        suggested_action: i.remediation ?? null,
        reason_code: "daemon_issue",
      };
    });
}

function issueWorkerId(issue) {
  // Typed scope wins even when a daemon-wide issue mentions a worker in its
  // prose. Only older daemons without this field need the legacy fallback.
  if (Object.hasOwn(issue, "worker_id")) {
    return typeof issue.worker_id === "string" && issue.worker_id ? issue.worker_id : null;
  }
  return /Worker '([^']+)'/.exec(String(issue.summary ?? ""))?.[1] ?? null;
}

function hintsFromRemediation(view) {
  const labels = {
    normal_fail_open: "normal local fallback",
    self_healing_in_progress: "self-healing in progress",
    operator_action_required: "operator action required",
  };
  return (Array.isArray(view?.bands) ? view.bands : [])
    .filter((band) => band && labels[band.action_class] && typeof band.headline === "string")
    .map((band) => ({
      worker_id: null,
      severity: band.severity === "critical" ? "critical" : band.severity === "warn" ? "warning" : "info",
      message: `${band.headline} (${labels[band.action_class]})`,
      suggested_action: (Array.isArray(band.detail_lines) ? band.detail_lines : [])
        .filter((line) => typeof line === "string").join("; ") || null,
      reason_code: band.reason_code ?? `remediation_${band.id}`,
    }));
}

function shQuote(value) {
  return "'" + String(value).replaceAll("'", "'\"'\"'") + "'";
}

function hintsFromWorkerAdmission(workers) {
  return workers.flatMap((worker) => {
    if (worker.admin_disable && typeof worker.admin_disable === "object") {
      return [{
        worker_id: worker.id,
        severity: "warning",
        message: `Worker ${worker.id} is administratively disabled: ${worker.admin_disable.reason ?? "no reason recorded"}`,
        suggested_action: `Review the recorded reason; rch workers probe ${shQuote(worker.id)} --verify-disabled <connectivity|cpu-v3|disk> checks a selected condition without enabling the worker`,
        reason_code: "admin_disabled",
      }];
    }
    return (Array.isArray(worker.source_topology_mismatches) ? worker.source_topology_mismatches : [])
      .filter((mismatch) => mismatch?.topology && typeof mismatch.detail === "string")
      .map((mismatch) => ({
        worker_id: worker.id,
        severity: "warning",
        message: `Worker ${worker.id} is excluded for source topology (canonical ${JSON.stringify(mismatch.topology.canonical_root)}, alias ${JSON.stringify(mismatch.topology.alias_root)}): ${mismatch.detail}`,
        suggested_action: "Choose a compatible worker, or safely correct the reported mapping and run rch workers capabilities --refresh; preserve existing aliases and source directories",
        reason_code: "source_topology_incompatible",
      }));
  });
}

/**
 * Turn the API responses into the `sections` map the ssh probe produces, so
 * `dispatcherFromProbe` stays the ONE parser for both transports. Each
 * section is re-wrapped in the `{success, data}` envelope the CLI prints;
 * an API response that is not JSON becomes a failed section, named.
 */
export function sectionsFromApi(r, selfChecks) {
  const sections = new Map();
  // Why a GET did not become a section, per key, in the words the record will
  // show: "HTTP 401", "timed out after 15s", "not JSON". A failed section is
  // left ABSENT so `sectionResult` reports this reason instead of "exited N".
  const errors = {};
  const why = (res) => {
    if (!res) return "no response";
    if (res.error) return res.error;
    if (!res.ok) return `HTTP ${res.status}`;
    return "not JSON";
  };
  const parsed = (key, res) => {
    if (res?.ok) {
      try {
        return key === "s" ? parseStatus(res.text) : JSON.parse(res.text);
      } catch {
        /* fall through */
      }
    }
    errors[key] = why(res);
    return null;
  };

  // Repo convergence over the API (rchd >= 1.0.62 serves the socket's
  // /repo-convergence/status on the tailnet listener). `null` means UNKNOWN —
  // an older rchd 404s, and the reason lands in `errors.v` so the record can
  // say why the column is blank instead of rendering "no drift".
  let conv = null;
  if ("conv" in r) {
    const body = parsed("v", r.conv);
    if (body && typeof body === "object" && body.summary && Array.isArray(body.workers)) {
      conv = body;
    } else if (body) {
      errors.v = "not a convergence body";
    }
  }
  const full = parsed("s", r.status);
  if (full) {
    const [posture, posture_description] = postureFromDaemonStatus(full);
    sections.set("s", {
      text: JSON.stringify({
        success: true,
        data: {
          posture,
          posture_description,
          daemon: full,
          convergence: conv,
          remediation_hints: hintsFromIssues(full.issues),
        },
      }),
      rc: 0,
    });
  }
  const caps = parsed("c", r.caps);
  if (caps) sections.set("c", { text: JSON.stringify({ success: true, data: caps }), rc: 0 });
  const cfg = parsed("l", r.config);
  if (cfg)
    sections.set("l", {
      text: JSON.stringify({ success: true, data: { workers: cfg.workers ?? [] } }),
      rc: 0,
    });
  if (r.metrics?.ok) sections.set("m", { text: r.metrics.text, rc: 0 });
  else errors.m = why(r.metrics);
  for (const key of SELFCHECK_KEYS) {
    const sec = selfChecks?.sections?.[key];
    if (sec && typeof sec.text === "string") sections.set(key, { text: sec.text, rc: sec.rc ?? 0 });
  }
  return { sections, error: null, errors, selfChecks, configSource: "daemon" };
}

function parsedShim(section) {
  return section?.rc === 0 && typeof section.text === "string"
    ? parseRchJson("shim status", { stdout: section.text }).data : null;
}

function commandSection(section) {
  if (!section || typeof section.text !== "string" || !Number.isSafeInteger(section.rc)) {
    return { counts: null, error: "command counts: no output" };
  }
  if (section.rc !== 0) return { counts: null, error: `command counts: exited ${section.rc}` };
  const status = parseRchJson("command counts", { stdout: section.text });
  if (status.error) return { counts: null, error: status.error };
  return commandCounts(status, section.rc);
}

/** The API already answered the rest of `rch status`. Keep only these fields
 * and never persist arbitrary keys from a malformed command report. */
function onlyCommands(section) {
  if (section.rc !== 0 || typeof section.text !== "string") return "";
  const status = parseRchJson("command counts", { stdout: section.text });
  if (!status.data) return "";
  if (commandCounts(status, section.rc).error) {
    return JSON.stringify({ success: false, error: { message: "invalid sample" } });
  }
  const { schema_version, commands } = status.data;
  return JSON.stringify({ success: status.success, timestamp: status.timestamp, data: { schema_version, commands } });
}

function cachedSurvey(entry, shim = parsedShim(entry?.sections?.h)) {
  return compilerSurvey({
    reachable: true,
    compiler_survey: { ...shim?.compiler_survey, refresh: "cached", last_success: entry?.last_success },
  });
}

/**
 * The ssh-only self-checks for one machine, from the cache when fresh enough,
 * otherwise re-probed and cached. Keep the last successful observation for
 * context, without copying a previous ssh response into a new snapshot.
 */
export async function selfChecksFor(host, opts, refresh = async () => {
  const res = await run(host, SELFCHECK_SCRIPT);
  return splitProbeSections(res.stdout);
}) {
  const cache = opts?.cache ?? {};
  const maxAgeMs = Math.min(900, opts?.selfcheckMaxAge ?? 900) * 1000;
  const entry = cache[host];
  const age = Date.now() - Date.parse(entry?.at);
  const shim = parsedShim(entry?.sections?.h);
  const prior = cachedSurvey(entry, shim);
  // A truncated probe can have a healthy shim but no final status frame.
  // Validate persisted samples too, before trusting them for another tick.
  if (shim && age >= 0 && age < maxAgeMs && entry.refresh !== "failed" && !commandSection(entry.sections.n).error &&
      !["stale", "clock_skew", "scan_failed", "invalid_sample"].includes(prior.reason)) {
    return { ...entry, refresh: "cached" };
  }
  const split = await refresh();
  const fresh = {
    at: split.size ? new Date().toISOString() : null, sections: {},
    refresh: parsedShim(split.get("h")) ? "fresh" : "failed",
    last_success: prior.last_success,
  };
  for (const key of SELFCHECK_KEYS) {
    const sec = split.get(key);
    if (sec) fresh.sections[key] = { text: key === "n" ? onlyCommands(sec) : sec.text, rc: sec.rc };
  }
  fresh.sections.n ??= { text: "", rc: 0 };
  if (fresh.refresh === "fresh") cache[host] = fresh;
  else if (entry?.sections) cache[host] = { ...entry, refresh: "failed" };
  return fresh;
}

/** A full SSH probe always runs the checks. Retain only the last successful
 * count and timestamp so a transport switch never resurrects an old section. */
export function sshDispatcherFromProbe(host, probe, cache = {}) {
  const last_success = cachedSurvey(cache[host]).last_success;
  const d = dispatcherFromProbe(host, { ...probe, selfChecks: { last_success } });
  d.transport = "ssh";
  if (d.compiler_survey.last_success || cache[host]) {
    cache[host] = { last_success: d.compiler_survey.last_success };
  }
  return d;
}

/** One dispatcher: the tailnet API when it has one and answers, ssh otherwise. */
async function collectDispatcher(spec, opts = {}) {
  const { host, api } = parseDispatcherSpec(spec);
  if (!api) {
    return sshDispatcherFromProbe(host, await probeDispatcher(host), opts.cache);
  }
  const token = opts.apiToken ?? null;
  const [status, caps, config, metrics, conv] = await Promise.all([
    fetchApi(api, "/status", token),
    fetchApi(api, "/workers/capabilities", token),
    fetchApi(api, "/workers/config", token),
    fetchApi(api, "/metrics", null),
    fetchApi(api, "/repo-convergence/status", token),
  ]);
  // The API is the fast path, not the only path. A /status that is not a 200
  // carrying a daemon record — wrong token, old rchd, a proxy's HTML, a
  // truncated body — means the full ssh probe for this tick, with the reason
  // on the record, so a half-rolled fleet keeps reporting instead of going
  // dark or showing a machine as unreachable that ssh can still see.
  let statusBody = null;
  if (status.ok) {
    try {
      statusBody = JSON.parse(status.text);
    } catch {
      statusBody = null;
    }
  }
  if (!statusBody || typeof statusBody !== "object" || !statusBody.daemon) {
    const reason = !status.ok
      ? status.status
        ? `HTTP ${status.status}`
        : (status.error ?? "no response")
      : "200 but not a daemon status body";
    const d = sshDispatcherFromProbe(host, await probeDispatcher(host), opts.cache);
    d.collection_errors.push(`api ${api}/status: ${reason} — fell back to ssh`);
    return d;
  }
  const self = await selfChecksFor(host, opts);
  const secs = sectionsFromApi({ status, caps, config, metrics, conv }, self);
  const d = dispatcherFromProbe(host, secs);
  // The convergence GET is not one of the seven probe sections, so its
  // failure reason has to be surfaced here: a 404 (old rchd) or refusal means
  // the convergence column for this box is UNKNOWN, never "no drift".
  if (secs.errors.v) d.collection_errors.push(`repo-convergence: ${secs.errors.v}`);
  d.transport = "api";
  d.selfchecks_at = self?.at ?? null;
  return d;
}

function activeId(b) {
  return b?.id_text != null ? exactBuildId(b.id_text, true) : exactBuildId(b?.id);
}

// Restart admission separately identifies exited wrappers whose ownership
// survives a restart. Join only within this dispatcher's status. Keep the
// index bounded by the retained details, even for an enormous admission list.
function markOrphans(admission, rows, details) {
  const reported = admission?.orphaned_build_ids;
  if (reported === undefined || (Array.isArray(reported) && !reported.length)) return;
  const candidates = new Map();
  for (const { tuple } of details) {
    if (tuple[8] === false && tuple[0] !== null) candidates.set(tuple[0], { count: 0 });
  }
  for (const row of rows) {
    const id = activeId(row);
    const match = candidates.get(id);
    if (!match) continue;
    match.count++;
    if (row.id !== undefined && exactBuildId(row.id, true) !== id) match.conflict = true;
  }
  let incomplete = admission.success === false;
  const { active_build_ids: active = [] } = admission;
  for (const [key, ids] of [["orphan", reported], ["active", active]]) {
    if (!Array.isArray(ids)) {
      incomplete = true;
      continue;
    }
    for (const raw of ids) {
      const id = exactBuildId(raw, true);
      if (id === null) incomplete = true;
      const match = candidates.get(id);
      if (match) {
        if (match[key]) match.conflict = true;
        match[key] = true;
      }
    }
  }
  for (const { tuple } of details) {
    if (tuple[8] !== false) continue;
    const match = candidates.get(tuple[0]);
    if (match && !match.orphan && !match.conflict && !incomplete) continue;
    if (tuple.length === 14) tuple.push(null, null);
    tuple.push(!incomplete && match?.orphan && !match.active && !match.conflict && match.count === 1
      ? "orphaned" : "unverified");
  }
}

// Each stall condition gets stronger with staler signals, higher confidence
// and greater age. If even the upper bounds cannot trigger a stall, missing
// fields cannot change a healthy verdict. Only actual readings reach the wire.
function possibleStall(detector) {
  return isStalledBuild({
    heartbeat_stale: detector.heartbeat_stale ?? true,
    progress_stale: detector.progress_stale ?? true,
    confidence: detector.confidence ?? 1,
    build_age_secs: detector.build_age_secs ?? Number.MAX_SAFE_INTEGER,
  });
}

// The daemon enumerates a map, not a severity queue. Count every observation
// and retain only the worst 40 details. Memory is bounded by the existing
// worker inventory and the detail limit, even for malformed worker IDs.
function activeBuilds(daemon, workers) {
  const rows = Array.isArray(daemon?.active_builds) ? daemon.active_builds : [];
  const reported = daemon?.active_builds_total;
  const total = Number.isSafeInteger(reported) ? Math.max(rows.length, reported) : rows.length;
  const inventory = new Set(workers.map((w) => w.id));
  const counts = new Map();
  const details = [];
  const limit = 40;
  const compare = (a, b) => a.rank - b.rank || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
  const text = (value, limit) => typeof value === "string" ? value.slice(0, limit) : null;
  const flag = (value) => typeof value === "boolean" ? value : null;
  let observed = 0, dead = 0, stalled = 0, unattributed = 0;
  let complete = Array.isArray(daemon?.active_builds) &&
    (daemon.active_builds_truncated === undefined || daemon.active_builds_truncated === false) &&
    (reported === undefined || reported === rows.length);
  for (const b of rows) {
    if (!b || typeof b !== "object" || Array.isArray(b)) continue;
    const confidence = num(b.detector_confidence);
    const detector = {
      hook_alive: flag(b.detector_hook_alive),
      heartbeat_stale: flag(b.detector_heartbeat_stale),
      progress_stale: flag(b.detector_progress_stale),
      confidence: confidence !== null && confidence >= 0 && confidence <= 1 ? confidence : null,
      build_age_secs: validCount(b.detector_build_age_secs) ? b.detector_build_age_secs : null,
    };
    const rank = isHookDead(detector) ? 0 : isStalledBuild(detector) ? 1 : 2;
    if (detector.hook_alive === null || (rank === 2 && possibleStall(detector))) complete = false;
    observed++;
    if (rank === 0) dead++;
    if (rank === 1) stalled++;
    // Never truncate an identity to a different valid worker or build ID.
    const worker = typeof b.worker_id === "string" && b.worker_id.length <= 256 && b.worker_id
      ? b.worker_id : null;
    if (worker && inventory.has(worker)) {
      const count = counts.get(worker) ?? [worker, 0, 0, 0];
      count[1]++;
      if (rank < 2) count[rank + 2]++;
      counts.set(worker, count);
    } else {
      unattributed++;
    }

    // ActiveBuildTuple. Only the displayed sample carries command text.
    const wrapper = canonicalWrapper(b.local_wrapper_id);
    const owned = num(b.detector_slots_owned);
    const tuple = [
      activeId(b),
      text(b.project_id, 240), worker, text(b.command, 120), text(b.started_at, 64),
      num(b.heartbeat_age_secs), num(b.progress_age_secs), text(b.heartbeat_phase, 64),
      detector.hook_alive, detector.heartbeat_stale, detector.progress_stale,
      // Keep the two counts independent when checking journal ownership.
      detector.confidence, num(b.slots) ?? (wrapper ? null : owned), detector.build_age_secs,
    ];
    if (wrapper) tuple.push(wrapper, owned);
    const item = { rank, key: JSON.stringify(tuple), tuple };
    if (details.length < limit) {
      details.push(item);
      continue;
    }
    // Preserve the wire order for small snapshots. Once over the cap the
    // selection and tie-break must be independent of the order of arrival.
    if (observed === limit + 1) details.sort(compare);
    if (compare(item, details[limit - 1]) < 0) {
      details.splice(details.findIndex((entry) => compare(item, entry) < 0), 0, item);
      details.pop();
    }
  }
  markOrphans(daemon?.admission, rows, details);
  return {
    active_builds: total,
    active: details.map((item) => item.tuple),
    active_summary: {
      observed, hook_dead: dead, stalled, unattributed,
      complete: complete && observed === total,
      by_worker: [...counts.values()].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0),
    },
  };
}

// A duplicate cannot identify which record belongs to the status probe.
// Keep a null entry so a third copy cannot become authoritative either.
function uniqueWorkerRows(rows) {
  const index = new Map();
  for (const row of Array.isArray(rows) ? rows : []) {
    if (row?.id) index.set(row.id, index.has(row.id) ? null : row);
  }
  return index;
}

/**
 * Build a dispatcher record from an already-collected probe.
 *
 * Separate from the ssh call for one reason: this is where per-section failure
 * isolation lives, and isolation you cannot test is isolation you do not have.
 * `tests/snapshot.mjs` hands this function hand-framed probe output — one
 * section failing, the rest healthy — and asserts the surviving sections still
 * populate, which is the property the four-processes-to-one collapse had to
 * keep.
 */
export function dispatcherFromProbe(host, probe) {
  // `rch status` carries runtime state but NOT the static config fields
  // (tags, priority, enabled) — those only exist in `workers list`. All four
  // still run concurrently; they now do it on the far side of ONE connection
  // instead of four. See PROBE_SECTIONS.
  const statusRes = parseRchJson("status", sectionResult(probe, "s"));
  const capsRes = parseRchJson("workers capabilities", sectionResult(probe, "c"));
  const listRes = parseRchJson("workers list", sectionResult(probe, "l"));
  const metrics = parseMetrics(sectionResult(probe, "m"));
  const doctorRes = parseRchJson("doctor", sectionResult(probe, "d"));
  const shimRes = parseRchJson("shim status", sectionResult(probe, "h"));
  const hookRes = parseRchJson("hook status", sectionResult(probe, "k"));
  // A full SSH probe carries the ledger in status. Its parse error is listed already.
  const commandsRes = probe.sections.has("n")
    ? commandSection(probe.sections.get("n"))
    : statusRes.error ? { counts: null } : commandCounts(statusRes, probe.sections.get("s")?.rc);

  const status = statusRes.data;
  const caps = capsRes.data;
  const list = listRes.data;

  // Every failure reason, kept rather than collapsed into a bare `false`. SSH
  // auth failure, a missing `rch` binary and a dead daemon used to be
  // indistinguishable on screen. The three dev-machine probes are listed too:
  // an `rch` too old to know `shim status` must show up as "shim state
  // unknown", never as "shim fine".
  const collectionErrors = [
    statusRes.error,
    capsRes.error,
    listRes.error,
    metrics.error,
    doctorRes.error,
    shimRes.error,
    hookRes.error,
    commandsRes.error,
  ].filter(Boolean);
  const reachable = Boolean(status);
  // `workers list` failing silently blanks every tag and priority; say so
  // instead of rendering an untagged fleet as though that were the config.
  const configDegraded = Boolean(listRes.error);
  const d = status?.daemon?.daemon ?? null;
  const statusWorkers = status?.daemon?.workers ?? [];
  const capsById = uniqueWorkerRows(caps?.workers);
  const cfgById = uniqueWorkerRows(list?.workers);
  const growthCaps = Object.create(null);
  const seenIds = new Set();

  const workers = statusWorkers.map((w) => {
    // Status and capabilities are separate requests. A config reload can
    // reassign an ID between them. Older responses only identify the ID.
    const observation = capsById.get(w.id);
    const sameEndpoint = observation &&
      (observation.host == null || observation.host === w.host) &&
      (observation.user == null || observation.user === w.user);
    const c = sameEndpoint ? observation.capabilities ?? {} : {};
    const inventory = cfgById.get(w.id);
    const cfg = inventory && (inventory.host == null || inventory.host === w.host) &&
      (inventory.user == null || inventory.user === w.user) ? inventory : {};
    // Old inventory responses can provide ID-only display tags. A limit
    // needs a typed value and two complete, matching endpoint identities.
    if (seenIds.has(w.id)) {
      delete growthCaps[w.id];
    } else if (typeof w.id === "string" && w.id && typeof cfg.host === "string" && cfg.host &&
        typeof cfg.user === "string" && cfg.user && validGrowthCap(cfg.max_build_growth_gib)) {
      growthCaps[w.id] = {
        host: cfg.host, user: cfg.user, max_build_growth_gib: cfg.max_build_growth_gib,
        source: probe.configSource ?? "workers.toml",
      };
    }
    seenIds.add(w.id);
    // Match rchd's capacity_disk(): use the build sample as one pair, never
    // pair its free space with a different filesystem's total. Legacy pressure
    // telemetry names the tightest mount, which is not necessarily /tmp.
    const buildFree = num(w.pressure_build_disk_free_gb);
    const buildDisk = buildFree !== null;
    const tightestFree = num(w.pressure_disk_free_gb);
    const tightestTotal = num(w.pressure_disk_total_gb);
    const hasTightest = tightestFree !== null || tightestTotal !== null;
    return {
      id: w.id,
      host: w.host ?? null,
      user: w.user ?? null,
      status: w.status ?? null,
      circuit_state: w.circuit_state ?? null,
      used_slots: num(w.used_slots),
      total_slots: num(w.total_slots),
      speed: num(w.speed_score),
      last_error: w.last_error ?? null,
      consecutive_failures: num(w.consecutive_failures) ?? 0,
      // Seconds until the circuit breaker retries this worker — the answer to
      // "when will it come back on its own" that an open circuit otherwise hides.
      recovery_in_secs: num(w.recovery_in_secs),
      // rch's own admission-bypass record: a stable `RCH-Innn` reason for why
      // this worker is being skipped, when the daemon has one.
      bypass:
        w.bypass && typeof w.bypass === "object"
          ? [w.bypass.reason_code ?? w.bypass.failure_class ?? null, w.bypass.host ?? null]
              .filter(Boolean)
              .join(" ") || null
          : null,
      // failure_history is oldest-first booleans; keep it for the sparkline.
      failure_history: Array.isArray(w.failure_history) ? w.failure_history.slice(-20) : [],
      pressure: {
        state: w.pressure_state ?? null,
        reason: w.pressure_reason_code ?? null,
        // How sure the daemon is, and which policy rule fired. A "critical"
        // reached at LOW confidence from stale telemetry is a different fact
        // from one measured a second ago, and the fix differs (refresh
        // telemetry vs reclaim disk).
        confidence: w.pressure_confidence ?? null,
        policy_rule: w.pressure_policy_rule ?? null,
        mounts_v1: pressureMounts(w.pressure_mounts_v1),
        disk_source: buildDisk ? "build" : hasTightest ? "tightest" : undefined,
        disk_free_gb: buildDisk ? buildFree : tightestFree,
        disk_total_gb: buildDisk ? num(w.pressure_build_disk_total_gb) : tightestTotal,
        tightest_disk_free_gb: tightestFree,
        tightest_disk_total_gb: tightestTotal,
        disk_io_util_pct: num(w.pressure_disk_io_util_pct),
        memory_pressure: num(w.pressure_memory_pressure),
        telemetry_age_secs: num(w.pressure_telemetry_age_secs),
        telemetry_fresh: w.pressure_telemetry_fresh ?? null,
      },
      latency_ms: num(metrics.latency?.[w.id]),
      last_seen_unix: lastSuccessfulProbe(w, metrics),
      caps: {
        num_cpus: num(c.num_cpus),
        load_avg_1: num(c.load_avg_1),
        load_avg_5: num(c.load_avg_5),
        load_avg_15: num(c.load_avg_15),
        cpu_microarch_level: num(c.cpu_microarch_level),
        rustc_version: c.rustc_version ?? null,
        bun_version: c.bun_version ?? null,
        node_version: c.node_version ?? null,
        go_version: c.go_version ?? null,
        zig_version: c.zig_version ?? null,
        projects_root_ok: c.projects_root_ok ?? null,
        tmp_disk_free_gb: num(c.tmp_disk_free_gb),
        tmp_disk_total_gb: num(c.tmp_disk_total_gb),
        tmp_disk_mount: diskMount(c.disk_mounts_v1?.tmp) ?? undefined,
      },
      tags: workerTags(cfg.tags),
      priority: num(cfg.priority),
    };
  });

  const stats = status?.daemon?.stats ?? null;
  const str = (v, max = 240) => (typeof v === "string" ? v.slice(0, max) : null);
  // Only real records: an older daemon (and one test fixture) puts bare
  // numbers in these arrays, and a row of fourteen nulls is not an alert.
  const objs = (arr, max) =>
    (Array.isArray(arr) ? arr : []).filter((x) => x && typeof x === "object").slice(0, max);
  // Positional, not named — see `builds` in the returned object below. Field
  // order is the contract: project, command, location, worker, duration,
  // exit code, completed_at, optional timing and completion evidence.
  // rchd sends newest first. Even a damaged row occupies a place in this
  // window, so keep its location unknown rather than promoting an older row.
  const rows = status?.daemon?.recent_builds;
  const recent = (Array.isArray(rows) ? rows : []).slice(0, 25).map((b) => {
    const row = [
      b?.project_id ?? null,
      str(b?.command, 120),
      typeof b?.location === "string" ? b.location : null,
      b?.worker_id ?? null,
      num(b?.duration_ms),
      num(b?.exit_code),
      typeof b?.completed_at === "string" ? b.completed_at : null,
    ];
    const timing = packBuildTiming(b?.timing);
    const completion = packBuildCompletion(b);
    if (timing || completion) row.push(timing);
    if (completion) row.push(completion);
    return row;
  });

  // Hints are capped for the wire, so the cap must keep the WORST ones. A
  // plain `.slice(0, 12)` kept the first twelve in daemon order, which on a box
  // with many warnings could cut every critical hint.
  const HINT_RANK = { critical: 0, error: 0, warning: 1, warn: 1, info: 2 };
  const hintRank = (h) => HINT_RANK[String(h?.severity ?? "").toLowerCase()] ?? 3;
  const seenHints = new Set();
  const hints = [
    ...(Array.isArray(status?.remediation_hints) ? status.remediation_hints : []),
    ...hintsFromWorkerAdmission(statusWorkers),
    ...hintsFromRemediation(status?.daemon?.remediation),
  ]
    .filter((hint) => {
      if (!hint || typeof hint !== "object") return false;
      const key = JSON.stringify([hint.worker_id ?? null, hint.reason_code ?? null, hint.message ?? null]);
      if (seenHints.has(key)) return false;
      seenHints.add(key);
      return true;
    })
    .sort((a, b) => hintRank(a) - hintRank(b))
    .slice(0, 12)
    .map((h) => [
      h.worker_id ?? null,
      h.severity ?? null,
      str(h.message),
      str(h.suggested_action),
      h.reason_code ?? null,
    ]);

  // `daemon.alerts[]`: rch's own alert lifecycle — kind, when it FIRST fired,
  // whether it is still active. This is what lets a worker problem say
  // "offline since 18:39" instead of just "offline". Tuples:
  //   [kind, severity, worker_id, message, first_seen, last_seen, state]
  const alerts = objs(status?.daemon?.alerts, 20).map((a) => [
    a.kind ?? null,
    a.severity ?? null,
    a.worker_id ?? null,
    str(a.message, 200),
    a.first_seen ?? a.created_at ?? null,
    a.last_seen ?? null,
    a.state ?? null,
  ]);

  // `daemon.issues[]`: the daemon's own diagnosis WITH the command it wants run
  // (`remediation`). The fourth slot preserves typed worker scope.
  const issues = objs(status?.daemon?.issues, 20).map((i) => [
    i.severity ?? null,
    str(i.summary, 200),
    str(i.remediation, 200),
    issueWorkerId(i),
  ]);

  // QueuedBuildTuple. Only the waiter's own row can identify its journal.
  const queued = objs(status?.daemon?.queued_builds, 40).map((q) => {
    const tuple = [
      // Queue IDs use the upper u64 namespace. Preserve the daemon's decimal
      // string; an older server's rounded JSON number is not a usable cancel ID.
      q.id_text != null ? exactBuildId(q.id_text, true) : exactBuildId(q.id),
      q.project_id ?? null,
      str(q.command, 120),
      num(q.position),
      num(q.slots_needed),
      str(q.wait_time, 40),
    ];
    const wrapper = canonicalWrapper(q.local_wrapper_id);
    const blockers = queueBlockers(q.blocked_by);
    // Keep slot 6 reserved even when only the selection round is known.
    if (wrapper || blockers.length) tuple.push(wrapper);
    if (blockers.length) tuple.push(blockers);
    return tuple;
  });

  // Repo convergence: which workers are missing repos this box's builds need.
  const conv = status?.convergence ?? null;
  const convergence = conv
    ? {
        status: conv.status ?? null,
        ready: num(conv.summary?.ready) ?? 0,
        drifting: num(conv.summary?.drifting) ?? 0,
        converging: num(conv.summary?.converging) ?? 0,
        failed: num(conv.summary?.failed) ?? 0,
        stale: num(conv.summary?.stale) ?? 0,
        // Only the workers that are NOT ready: [worker_id, drift_state, missing_repo_count]
        workers: (conv.workers ?? [])
          .filter((w) => w && String(w.drift_state ?? "").toLowerCase() !== "ready")
          .slice(0, 20)
          .map((w) => [w.worker_id ?? null, w.drift_state ?? null, (w.missing_repos ?? []).length]),
      }
    : null;

  // Dev-machine self-checks. `null` means the probe did not answer (old rch,
  // command missing) — every consumer must treat null as "unknown", never as
  // "fine".
  const doc = doctorRes.data;
  const doctor = doc
    ? {
        total: num(doc.summary?.total) ?? 0,
        passed: num(doc.summary?.passed) ?? 0,
        warnings: num(doc.summary?.warnings) ?? 0,
        failed: num(doc.summary?.failed) ?? 0,
        // Only the checks that did not pass: [name, status, message, fixable]
        failing: (doc.checks ?? [])
          .filter((c) => c && String(c.status ?? "").toLowerCase() !== "pass")
          .slice(0, 20)
          .map((c) => [c.name ?? null, c.status ?? null, str(c.message, 200), c.fixable === true]),
      }
    : null;

  const sh = shimRes.data;
  const survey = compilerSurvey({
    reachable,
    compiler_survey: {
      ...sh?.compiler_survey,
      refresh: !sh || probe.sections.get("h")?.rc !== 0
        ? "failed" : probe.selfChecks?.refresh ?? "fresh",
      raw_count: sh?.compiler_survey ? null : sh?.local_builds_running,
      last_success: probe.selfChecks?.last_success,
    },
  });
  const shim = sh
    ? {
        installed: typeof sh.installed === "boolean" ? sh.installed : null,
        up_to_date: typeof sh.up_to_date === "boolean" ? sh.up_to_date : null,
        on_path: typeof sh.on_path_ahead_of_cargo === "boolean" ? sh.on_path_ahead_of_cargo : null,
        interception: sh.interception ?? null,
        local_builds_running: survey.count,
        toolchains_wrapped: num(sh.toolchains_wrapped),
        toolchains_total: num(sh.toolchains_total),
      }
    : null;

  const hk = hookRes.data;
  const hookAgents = Array.isArray(hk?.agents) ? hk.agents : null;
  const hook = hookAgents
    ? {
        // The one that matters for transparent offload: Claude Code's
        // PreToolUse hook. `true`/`false`/`null` (agent not listed).
        claude_code: (() => {
          // "ClaudeCode" today; tolerate "Claude Code" / "claude-code" if the
          // label ever changes, since a miss here reads as "unknown", not "fine".
          const a = hookAgents.find(
            (x) =>
              String(x.agent ?? "")
                .toLowerCase()
                .replace(/[^a-z]/g, "") === "claudecode",
          );
          return a ? /^installed$/i.test(String(a.status ?? "")) : null;
        })(),
        // Every agent rch knows about: [agent, installed]
        agents: hookAgents.map((a) => [
          a.agent ?? null,
          /^installed$/i.test(String(a.status ?? "")),
        ]),
      }
    : null;

  const full = status?.daemon;
  const [posture, description] = full?.daemon?.workers_total != null || full?.admission || full?.readiness
    ? postureFromDaemonStatus(full)
    : [status?.posture ?? null, status?.posture_description ?? null];
  return {
    id: dispatcherId(host),
    reachable,
    /** Why collection failed, when it did. Empty on a clean run. */
    collection_errors: collectionErrors,
    /** True when `workers list` failed, so tags/priority are missing rather than genuinely unset. */
    config_degraded: configDegraded,
    ...(Object.keys(growthCaps).length ? { pool_growth_caps_v1: growthCaps } : {}),
    compiler_survey: survey,
    readiness: poolObservation(full, posture),
    // The headline dev-machine question: can this box offload at all?
    posture,
    posture_description: description,
    daemon: d
      ? {
          version: d.version ?? null,
          uptime_secs: num(d.uptime_secs),
          pid: num(d.pid),
          workers_total: num(d.workers_total),
          workers_healthy: num(d.workers_healthy),
          slots_total: num(d.slots_total),
          slots_available: num(d.slots_available),
        }
      : null,
    // Retained records can cover a different period on every dispatcher.
    build_stats: stats
      ? {
          total: validCount(stats.total_builds) ? stats.total_builds : 0,
          remote: validCount(stats.remote_count) ? stats.remote_count : 0,
          local: validCount(stats.local_count) ? stats.local_count : 0,
          ...([stats.total_builds, stats.remote_count, stats.local_count]
            .every(validCount) ? {} : { locations_complete: false }),
          success: num(stats.success_count) ?? 0,
          failure: num(stats.failure_count) ?? 0,
          avg_duration_ms: num(stats.avg_duration_ms),
        }
      : null,
    saved_time_ms: num(status?.daemon?.saved_time?.time_saved_ms),
    ...activeBuilds(status?.daemon, workers),
    queued_builds: (status?.daemon?.queued_builds ?? []).length,
    /**
     * Recent builds as `[project, command, location, worker_id, duration_ms,
     * exit_code, completed_at, timing?, completion?]` tuples.
     *
     * Every one of the seven base values is consumed — the drawer renders six of
     * them and uses `command` as the row tooltip, and both classifiers count
     * `location` to decide whether this box is offloading — so nothing can be
     * dropped. What CAN go is the key names: 121 records on a 10-machine fleet
     * repeat the same 84 characters of `"project":"command":"location":…`
     * 121 times, 10.2KB of a 92.3KB payload, for zero information.
     *
     * Named `builds`, not `recent_builds`, deliberately. A browser tab holding
     * the previous bundle would read these arrays through the object accessors
     * and get `undefined` for `location` on every row — which reads as "0% of
     * builds went remote" and paints every dev machine red `local-only`. Under
     * a new key the old bundle simply sees no builds and falls back to the
     * retained counters, which is wrong-but-quiet rather than a fleet-wide
     * false alarm.
     */
    builds: recent,
    /**
     * Remediation hints as `[worker_id, severity, message, suggested_action,
     * reason_code]` tuples, same reasoning as `builds` (66 chars of key names
     * × 99 records = 6.5KB). All five are consumed: the drawer renders four and
     * folds `reason_code` into each row's React key.
     */
    hints,
    /**
     * `daemon.alerts[]` and `daemon.issues[]`, previously dropped as unread
     * bytes. They now have consumers: `src/problems.js` folds an alert's
     * `first_seen` into the matching worker problem as `since`, and an issue's
     * `remediation` becomes that problem's `action` when no hint carries one.
     * Both tuples are small (≤20 rows) and gzip folds the cross-dispatcher
     * repetition, so the wire cost is a few hundred bytes.
     */
    alerts,
    issues,
    // Older collectors String()-converted already-rounded JSON numbers.
    // Readers require this marker before making a large active ID actionable.
    active_ids_exact: true,
    queued,
    convergence,
    /** Dev-machine self-checks: null = probe did not answer, never "fine". */
    doctor,
    shim,
    hook,
    tests: testCommandStats(full?.test_stats),
    commands: commandsRes.counts,
    workers,
  };
}

// -------------------------------------------------------- merge + aggregation

/**
 * Union the per-dispatcher worker views into ONE fleet-wide worker list.
 *
 * A worker is shared only when its observers agree on the SSH host and user.
 * A disputed ID stays local to each dispatcher in projectDispatchers().
 * Otherwise a worker is known if any dev machine has it, and runtime facts come from
 * whichever machine actually reported them, so one unreachable dispatcher
 * cannot blank the fleet. Slot counts are per-observer (rchd derates
 * independently), so keep the MAX observed capacity here; WHICH observer saw
 * what is `projectDispatchers()`'s job, not this one's.
 *
 * Pure, and exported, so `tools/scaling.mjs` can drive it at fleet sizes that
 * do not exist yet and `tests/snapshot.mjs` can assert the worst-wins rules
 * directly. `main()` below is the only production caller.
 *
 * Complexity: one Map probe per (dispatcher, worker) OBSERVATION plus one sort
 * of the distinct workers — linear in the input records, and the input records
 * are what grow quadratically when both counts scale together.
 */
export function mergeWorkers(dispatchers) {
  const merged = new Map();
  for (const d of dispatchers) {
    for (const w of d.workers) {
      const record = merged.get(w.id);
      // Remember the conflict even if the next observer matches the first.
      if (record === null) continue;
      if (!record) {
        // Copy the nested objects. A shallow spread aliases `caps`, `pressure`,
        // `tags` and `failure_history` to the FIRST dispatcher's own records,
        // and the merge below then mutates them in place — silently rewriting
        // that dispatcher's private per-worker view with values observed
        // elsewhere.
        const worker = {
          ...w,
          caps: { ...w.caps },
          pressure: { ...w.pressure },
          tags: [...(w.tags ?? [])],
          failure_history: [...(w.failure_history ?? [])],
        };
        merged.set(w.id, { worker, pressureSource: d.id, tmpSource: d.id });
        continue;
      }
      const prev = record.worker;
      // Two legacy ID-only reports can still agree. A partial identity cannot
      // establish that a fully identified peer measured the same machine.
      if ((prev.host ?? null) !== (w.host ?? null) || (prev.user ?? null) !== (w.user ?? null)) {
        merged.set(w.id, null);
        continue;
      }
      if ((w.total_slots ?? 0) > (prev.total_slots ?? 0)) prev.total_slots = w.total_slots;
      if ((w.used_slots ?? 0) > (prev.used_slots ?? 0)) prev.used_slots = w.used_slots;

      // WORST-WINS for anything that signals trouble. Dev machines observe the
      // pool independently and can disagree; taking whichever answered first
      // would let a benign reading mask an alarming one and hide the exact
      // thing this dashboard exists to surface.
      if (statusRank(w.status) > statusRank(prev.status)) prev.status = w.status;
      if (circuitRank(w.circuit_state) > circuitRank(prev.circuit_state)) {
        prev.circuit_state = w.circuit_state;
      }
      if ((w.consecutive_failures ?? 0) > (prev.consecutive_failures ?? 0)) {
        prev.consecutive_failures = w.consecutive_failures;
      }
      // Seen by ANY dispatcher recently means it is not stale, so keep the most
      // recent sighting rather than the first one reported.
      if ((w.last_seen_unix ?? 0) > (prev.last_seen_unix ?? 0))
        prev.last_seen_unix = w.last_seen_unix;

      for (const k of ["speed", "latency_ms", "last_error", "priority", "bypass"]) {
        if (prev[k] == null && w[k] != null) prev[k] = w[k];
      }
      // Longest wait wins: "comes back in 4 minutes" is the pessimistic answer.
      if ((w.recovery_in_secs ?? -1) > (prev.recovery_in_secs ?? -1))
        prev.recovery_in_secs = w.recovery_in_secs;
      if ((prev.tags?.length ?? 0) === 0 && w.tags?.length) prev.tags = [...w.tags];
      for (const k of Object.keys(w.caps)) {
        if (k === "tmp_disk_free_gb" || k === "tmp_disk_total_gb" || k === "tmp_disk_mount") continue;
        if (prev.caps[k] == null && w.caps[k] != null) prev.caps[k] = w.caps[k];
      }
      // The /tmp capability probe has its own observer, independent of pressure.
      if (preferDisk(tmpDisk(w.caps), tmpDisk(prev.caps), d.id, record.tmpSource)) {
        prev.caps.tmp_disk_free_gb = w.caps.tmp_disk_free_gb ?? null;
        prev.caps.tmp_disk_total_gb = w.caps.tmp_disk_total_gb ?? null;
        prev.caps.tmp_disk_mount = w.caps.tmp_disk_mount;
        record.tmpSource = d.id;
      }

      // Take the pressure block WHOLE from the winning observer. Never pair
      // one dispatcher's free space or mount with another's pressure verdict.
      if (pressureIsBetter(w.pressure, prev.pressure, d.id, record.pressureSource)) {
        prev.pressure = { ...w.pressure };
        record.pressureSource = d.id;
      }

      if (!prev.failure_history.length && w.failure_history.length)
        prev.failure_history = [...w.failure_history];
    }
  }
  const workers = [];
  for (const record of merged.values()) {
    if (record) workers.push(record.worker);
  }
  return workers.sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Fleet-wide aggregates, from the merged workers and the raw dispatchers.
 *
 * Pure and exported for the same reason as `mergeWorkers()`. Every KPI on the
 * overview is one of these numbers, so the arithmetic is worth being able to
 * test and to profile on its own.
 */
export function computeTotals(workers, dispatchers) {
  const reachable = dispatchers.filter((d) => d.reachable);

  // Only count a worker's disk when BOTH halves are present. Summing them
  // independently let a worker with a total but no free reading add to the
  // denominator and nothing to the numerator, inflating fleet "disk used %"
  // with a number no single worker ever reported.
  const diskWorkers = workers.filter((w) => diskUsagePct(w.pressure) != null);

  return {
    workers: workers.length,
    slots: workers.reduce((n, w) => n + (w.total_slots ?? 0), 0),
    // Per-observer occupancy (each rchd derates and reserves independently), so
    // this is the worst single observation, never more than capacity.
    slots_used: workers.reduce(
      (n, w) => n + Math.min(w.used_slots ?? 0, w.total_slots ?? Infinity),
      0,
    ),
    cores: workers.reduce((n, w) => n + (w.caps.num_cpus ?? 0), 0),
    disk_free_gb: diskWorkers.reduce((n, w) => n + w.pressure.disk_free_gb, 0),
    disk_total_gb: diskWorkers.reduce((n, w) => n + w.pressure.disk_total_gb, 0),
    /** How many workers actually reported usable disk telemetry, so the UI can say "of N" honestly. */
    disk_reporting_workers: diskWorkers.length,
    dispatchers_total: dispatchers.length,
    dispatchers_reachable: reachable.length,
    dispatchers_remote_ready: reachable.filter((d) => d.posture === "remote_ready").length,
    builds_remote: reachable.reduce((n, d) => n + (d.build_stats?.remote ?? 0), 0),
    builds_local: reachable.reduce((n, d) => n + (d.build_stats?.local ?? 0), 0),
    active_builds: reachable.reduce((n, d) => n + d.active_builds, 0),
    ...compilerTotals(dispatchers),
    // Dev machines whose Claude Code hook is known to be MISSING (null = unknown, not counted).
    dispatchers_hook_missing: reachable.filter((d) => d.hook?.claude_code === false).length,
  };
}

// Keep the v2 numeric sum for older readers. The count distinguishes an
// empty sum from measured zero. Rounding here also used to erase sub-GiB space.
export function historyPoint(t, totals) {
  return {
    t,
    slots_total: totals.slots,
    slots_used: totals.slots_used,
    workers: totals.workers,
    disk_free_gb: totals.disk_free_gb,
    disk_reporting_workers: totals.disk_reporting_workers,
    builds_remote: totals.builds_remote,
    builds_local: totals.builds_local,
    dispatchers_remote_ready: totals.dispatchers_remote_ready,
  };
}

/**
 * Project the per-dispatcher worker arrays down before they reach the wire.
 *
 * Every dispatcher used to ship a FULL copy of every worker it can see: on a
 * 10-machine fleet that is 142 records, 121.5KB of a 222.8KB payload (54.6%),
 * re-downloaded whole on every 5-minute refresh. All of it was redundant:
 * every descriptive field (host, user, caps, pressure, tags, latency,
 * failure_history, ...) is already in the merged `workers[]`, folded worst-wins
 * across observers. Keep each dispatcher's slot readings and its sparse set
 * of administrative holds. Two dispatchers can report the same slots while
 * only one requires a pin for the worker.
 *
 * THE (DISPATCHER x WORKER) MATRIX, AND WHY IT IS EMITTED EXACTLY ONCE
 *
 * "Every dev machine has its own derated reading of every shared worker" is a
 * d x w matrix — the only structure in this snapshot whose size is the PRODUCT
 * of both fleet counts rather than a sum, so it is the term that decides how
 * this payload behaves as the fleet grows. `tools/scaling.mjs` measured it
 * fitting n^2.00, and measured the payload carrying THREE separate copies of
 * it, in three layouts:
 *
 *   workers[].slots_by_dispatcher   {"dev-x":{"used":3,"total":14}}  ~31 B/cell
 *   workers[].seen_by               "dev-x",                         ~11 B/cell
 *   dispatchers[].worker_slots      [3,14],                           ~8 B/cell
 *
 * `seen_by` is exactly `Object.keys(slots_by_dispatcher)` and `worker_slots` is
 * exactly the same readings transposed, so ~50 bytes per cell were spent
 * carrying ~8 bytes of information. On a 10-machine fleet that is 6.5KB of a
 * 59.8KB payload and nobody notices; at 100 dispatchers it is 639KB of 1,001KB
 * (64%) and at 500 it is 15.7MB of 17.3MB (91%). The quadratic was always
 * there — the fleet was just too small to feel it.
 *
 * So the matrix is emitted ONCE, dispatcher-major, as a row per dev machine
 * ALIGNED TO `snapshot.workers[]` (which is sorted by id, so the alignment is a
 * pure function of the snapshot):
 *
 *   pool_slots[i] = [used, total]   this machine's reading of workers[i]
 *   pool_slots[i] = null            this machine does not have workers[i]
 *
 * `src/derive.ts` reads a dispatcher's own row directly (`expandPoolSlots`),
 * and rebuilds each worker's `seen_by` / `slots_by_dispatcher` column-wise in
 * `classifyAll()`, which is handed the whole snapshot and so can see both axes.
 * Trailing nulls are trimmed — a short row simply means "nothing after this" —
 * and every reader indexes defensively, so a ragged row can never be read as a
 * zero-slot reading.
 *
 * NAMED `pool_slots`, NOT `worker_slots`, deliberately, and for the same reason
 * `builds` is not `recent_builds`: a browser tab still holding the previous
 * bundle indexes `worker_slots` POSITIONALLY against that dispatcher's own
 * worker order, and would read this fleet-aligned row as that machine's pool —
 * counting every `null` as a worker derated to zero slots and reporting a
 * dev-machine-wide alarm that is not happening. Under a new key the old bundle
 * sees no pool view at all and renders "0 workers seen", which is
 * wrong-but-quiet rather than a false alarm.
 *
 * @param workers the MERGED, id-sorted worker list — the row index space.
 */
export function projectDispatchers(dispatchers, workers) {
  const indexOfWorker = new Map(workers.map((w, i) => [w.id, i]));
  return dispatchers.map(({ workers: seen, ...rest }) => {
    const row = new Array(workers.length).fill(null);
    const holds = Object.create(null);
    const disputed = [];
    const expected = rest.daemon?.workers_total;
    let known = rest.reachable && (expected == null ? seen.length > 0 : seen.length === expected);
    for (const w of seen) {
      const i = indexOfWorker.get(w.id);
      // `undefined`, not a falsy check: index 0 is a real worker.
      if (typeof w.id !== "string" || !w.id ||
          typeof w.status !== "string" || !w.status) known = false;
      if (i === undefined) {
        // Only disputed IDs have no fleet column. Keep their observations on
        // this machine, including the mount that caused a pressure refusal.
        disputed.push(w);
      } else {
        if (row[i] !== null) known = false;
        row[i] = [w.used_slots, w.total_slots];
      }
      const hold = placementHold(w.status);
      if (hold) holds[w.id] = hold;
    }
    // Two rows for the same ID on one dispatcher cannot establish its local
    // occupancy or policy either. Count neither and identify the bad inventory.
    const conflicts = [];
    const errors = [];
    for (const [id, worker] of uniqueWorkerRows(disputed)) {
      if (worker) conflicts.push(worker);
      else {
        known = false;
        errors.push(`status reported multiple endpoints for worker ${id}`);
      }
    }
    // Trailing nulls carry nothing. A dispatcher that only has the first few
    // workers of a large fleet would otherwise pay 5 bytes per absent worker
    // for the privilege of saying nothing about it.
    let end = row.length;
    while (end > 0 && row[end - 1] === null) end--;
    return {
      ...rest,
      pool_slots: end === row.length ? row : row.slice(0, end),
      pool_holds_v1: known ? holds : undefined,
      ...(conflicts.length && { pool_conflicts_v1: conflicts }),
      ...(errors.length && { collection_errors: [...(rest.collection_errors ?? []), ...errors] }),
    };
  });
}

// ------------------------------------------------------------ string interning

/**
 * Which tuple slots carry an INTERNED string, by position.
 *
 * These four lists are the whole schema of the string table. `src/derive.ts`
 * (`internedStr`/`rehydrateStrings`) and the mirror in `tools/llm-view.mjs`
 * resolve exactly these positions; `tests/parity.mjs` compares the two and
 * `tests/snapshot.mjs` pins this table's shape.
 *
 * The exclusions are the interesting part — each one is deliberate and was
 * measured on a live 10-machine snapshot (137 builds, 113 hints, 77,095B):
 *
 *   builds[2] `location`   NEVER intern. It is the only tuple slot read
 *       POSITIONALLY off the raw wire, by `classifyDev()` in tools/llm-view.mjs,
 *       and four consumers call `.toLowerCase()` on it (derive.ts
 *       classifyDispatcher, llm-view classifyDev, DevMachineCard,
 *       DevMachineDrawer). An integer there is a TypeError, not a wrong pixel —
 *       and a browser tab still holding the previous bundle would take it.
 *       Worth ~959B; not worth a crash.
 *   builds[6] `completed_at`  Interning it COSTS bytes: 137 distinct values in
 *       137 slots, so the table (5,098B) is larger than the inline strings
 *       (4,961B) before a single index is written. Timestamps do not repeat.
 *   hints[1]  `severity`   The one candidate whose value is read as an ALARM
 *       LEVEL (`h.severity === "critical"` picks the pill colour). Under an old
 *       bundle an index would silently downgrade a critical hint to a warn
 *       pill, and under-reporting an alarm is the failure this dashboard exists
 *       to prevent. Costs ~940B of the ~24.4KB saved — cheap insurance.
 *
 * Everything else in the two tuples repeats heavily across dispatchers (the
 * same hint text for the same worker on all 10 boxes) and is display-only or
 * key material, so an old bundle reading a new snapshot renders a small integer
 * for at most one refresh interval and every VERDICT stays correct.
 */
const INTERNED_BUILD_SLOTS = [0, 1, 3]; // project, command, worker_id
const INTERNED_HINT_SLOTS = [0, 2, 3, 4]; // worker_id, message, suggested_action, reason_code

/**
 * Replace repeated tuple strings with indices into ONE snapshot-level table.
 *
 * Applied at SERIALIZATION time only — the dispatcher records keep their full
 * strings all the way through collection and merging, exactly as the worker and
 * build projections in passes 2-3 do, so nothing upstream has to know about the
 * table.
 *
 * GLOBAL, not per-array, and the choice was measured rather than assumed. Eight
 * per-field tables came to 51,447B against 51,784B for one global table: 337B
 * better, which is 0.44% of the payload and 1.3% of the change. It buys that
 * with eight independent index spaces for `src/derive.ts` and
 * `tools/llm-view.mjs` to keep in lockstep — the exact drift `tests/parity.mjs`
 * exists to catch. One table, one index space, 337B. Per-DISPATCHER tables were
 * never in the running: they save only 1,810B (-2.3%), because the duplication
 * is almost entirely ACROSS dispatchers — every box reports the same hint for
 * the same shared worker — and barely exists within one.
 *
 * Encoding, and the reason a missing value can never be read as entry 0:
 *   number  -> index into `strings`
 *   string  -> a literal that was not interned (an empty string stays "")
 *   null    -> genuinely absent
 * Only NON-EMPTY strings are ever interned, so no table index is the
 * representation of "absent" or "empty", and entry 0 is always a real value.
 */
export function internSnapshotStrings(dispatchers) {
  const count = new Map();
  const firstAt = new Map();
  let seq = 0;
  const scan = (v) => {
    if (typeof v !== "string" || v === "") return;
    count.set(v, (count.get(v) ?? 0) + 1);
    if (!firstAt.has(v)) firstAt.set(v, seq++);
  };
  for (const d of dispatchers) {
    for (const b of d.builds ?? []) for (const i of INTERNED_BUILD_SLOTS) scan(b[i]);
    for (const h of d.hints ?? []) for (const i of INTERNED_HINT_SLOTS) scan(h[i]);
  }

  // Hottest string first. The index is written once per OCCURRENCE and the
  // string once, so putting the most repeated values at the low indices buys a
  // digit on every occurrence — worth 303B on the live fleet for zero risk.
  // Ties break on first appearance, so the table is a pure function of the
  // input and two runs over the same data produce byte-identical output.
  const strings = [...count.keys()].sort(
    (a, b) => count.get(b) - count.get(a) || firstAt.get(a) - firstAt.get(b),
  );
  const index = new Map(strings.map((s, i) => [s, i]));

  const put = (v) => (typeof v === "string" && v !== "" ? index.get(v) : (v ?? null));
  const project = (row, slots) => row.map((v, i) => (slots.includes(i) ? put(v) : v));

  return {
    strings,
    dispatchers: dispatchers.map((d) => ({
      ...d,
      builds: (d.builds ?? []).map((b) => project(b, INTERNED_BUILD_SLOTS)),
      hints: (d.hints ?? []).map((h) => project(h, INTERNED_HINT_SLOTS)),
    })),
  };
}

// ----------------------------------------------------------------- encryption

/**
 * Read the salt out of an existing envelope so it can be reused.
 *
 * The browser's "stay unlocked for 60 days" stores the DERIVED KEY, not the
 * passphrase (the passphrase is never persisted anywhere). A key derived under
 * salt A cannot decrypt a payload encrypted under salt B, so minting a fresh
 * salt on every collection invalidated the saved session on every run — a
 * wall-mounted tab logged itself out on each cron tick, which is precisely the
 * case the feature exists for.
 *
 * Reusing the salt across snapshots of the SAME deployment is sound: a salt
 * defeats precomputation across *different* secrets, and this passphrase is a
 * single high-entropy random string. The IV is still fresh per encryption,
 * which is the part AES-GCM actually requires to be unique.
 */
export async function existingSalt(outPath) {
  try {
    const prev = JSON.parse(await readFile(outPath, "utf8"));
    const b64 = prev?.kdf?.salt;
    if (typeof b64 !== "string") return null;
    const salt = new Uint8Array(Buffer.from(b64, "base64"));
    // Only reuse a salt that matches the KDF we are about to use, so changing
    // iterations or hash still rotates cleanly.
    if (salt.length !== 16) return null;
    if (prev?.kdf?.iterations !== PBKDF2_ITERATIONS) return null;
    if (prev?.kdf?.hash !== "SHA-256") return null;
    return salt;
  } catch {
    return null;
  }
}

/**
 * Keys `encrypt()` has already derived, so `verifyRoundTrip()` need not spend a
 * SECOND 600k-iteration PBKDF2 producing one it can simply be handed.
 *
 * Measured at 54ms of CPU per collection (51–57ms over nine A/B pairs) — 6% of
 * the collector's entire CPU budget, and after six optimization passes the
 * largest removable cost left anywhere in this dashboard. It never showed up in a
 * V8 CPU profile, which reports this process as 94.9% idle, because
 * `crypto.subtle.deriveKey` runs on the libuv threadpool and not on the JS
 * thread; it has to be measured with `process.cpuUsage()` deltas.
 *
 * A WeakMap keyed by the envelope OBJECT rather than an extra return value or an
 * extra parameter, because `encrypt()` is exported and used elsewhere: its
 * contract stays exactly "plaintext + passphrase -> envelope". An envelope this
 * map has never seen — one read back from disk, one built by hand in a test —
 * falls straight through to a full derivation, so a missing entry can only ever
 * make verification slower, never weaker. Entries die with the envelope.
 *
 * The passphrase is held beside the key so that verifying under a DIFFERENT
 * passphrase than the one that encrypted still fails, exactly as an independent
 * re-derivation made it fail. That is no new exposure: the collector already
 * holds the same string in `process.env` and in `main()`'s own const for the
 * whole life of the process, and this entry is unreachable outside this module.
 */
const derivedEncryptionKeys = new WeakMap();

/**
 * Compress, then encrypt.
 *
 * The order is the only one that does anything: ciphertext is incompressible, so
 * compressing after encryption — or leaving it to the CDN, which only ever sees
 * ciphertext — buys nothing. See tools/envelope.mjs for the codec comparison and
 * for why CRIME/BREACH does not reach this pipeline.
 *
 * `compression` is written into the envelope so the format describes itself. A
 * reader that finds no such field must treat the plaintext as uncompressed —
 * that is exactly what every envelope written before this change is.
 */
export async function encrypt(plaintext, passphrase, reusableSalt = null) {
  const enc = new TextEncoder();
  const salt = reusableSalt ?? crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, [
    "deriveKey",
  ]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    // `decrypt` as well as `encrypt`, so verifyRoundTrip() can reuse this exact
    // key instead of spending 51ms deriving an identical one. A usage mask is
    // WebCrypto bookkeeping, not key material — the same passphrase, salt,
    // iteration count and hash produce the same 256 bits either way, which
    // tests/snapshot.mjs proves by encrypting under both masks with a fixed IV
    // and comparing ciphertexts. The key stays non-extractable and never leaves
    // this module.
    ["encrypt", "decrypt"],
  );
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    compressPlaintext(plaintext),
  );
  const b64 = (u8) => Buffer.from(u8).toString("base64");
  const envelope = {
    format: "rch.dashboard.enc.v1",
    kdf: { name: "PBKDF2", hash: "SHA-256", iterations: PBKDF2_ITERATIONS, salt: b64(salt) },
    cipher: { name: "AES-GCM", iv: b64(iv) },
    compression: SNAPSHOT_COMPRESSION,
    ciphertext: b64(new Uint8Array(ct)),
  };
  derivedEncryptionKeys.set(envelope, {
    key,
    passphrase,
    salt,
    iterations: PBKDF2_ITERATIONS,
    hash: "SHA-256",
  });
  return envelope;
}

/**
 * The key to verify `envelope` with: the one `encrypt()` just derived when this
 * is the envelope it produced under this passphrase, and a fresh derivation
 * otherwise.
 *
 * Reusing the key would drop one thing the old unconditional re-derivation
 * proved implicitly — that the KDF parameters WRITTEN INTO the envelope are the
 * ones the key actually came from. That is a real bug class and not a
 * theoretical one: the browser and `api/fleet.mjs` derive from those written
 * parameters and nothing else, so a salt that failed to round-trip through
 * base64 would publish a snapshot only this process could open. Re-deriving
 * caught it by producing a different key and failing the decrypt.
 *
 * So it is checked directly instead. A byte comparison costs microseconds rather
 * than 51ms and it NAMES the mismatch, where the old form surfaced as an
 * unexplained `OperationError` from AES-GCM.
 */
async function roundTripKey(envelope, passphrase, b) {
  const memo = derivedEncryptionKeys.get(envelope);
  if (memo && memo.passphrase === passphrase) {
    const written = b(envelope.kdf.salt);
    if (written.length !== memo.salt.length || !written.every((v, i) => v === memo.salt[i])) {
      throw new Error("envelope kdf.salt does not match the salt its key was derived from");
    }
    if (envelope.kdf.iterations !== memo.iterations) {
      throw new Error(
        `envelope kdf.iterations ${envelope.kdf.iterations} does not match the ${memo.iterations} its key was derived with`,
      );
    }
    if (envelope.kdf.hash !== memo.hash) {
      throw new Error(
        `envelope kdf.hash ${envelope.kdf.hash} does not match the ${memo.hash} its key was derived with`,
      );
    }
    return memo.key;
  }
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: b(envelope.kdf.salt),
      iterations: envelope.kdf.iterations,
      hash: envelope.kdf.hash,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}

/**
 * Decrypt what we just encrypted and confirm it round-trips to the same size.
 * Cheap insurance against publishing a payload the passphrase cannot open — and,
 * since the plaintext is now gzip'd before encryption, against publishing one
 * that decrypts but does not INFLATE. A compression bug would otherwise reach
 * the browser as an indistinguishable "wrong passphrase".
 *
 * Exported so tests can prove, case by case, that every fault this used to
 * reject it still rejects — see roundTripKey() for the one guarantee that moved
 * from being implied by a re-derivation to being asserted outright.
 */
export async function verifyRoundTrip(envelope, passphrase, expectedLength) {
  const b = (s) => new Uint8Array(Buffer.from(s, "base64"));
  const key = await roundTripKey(envelope, passphrase, b);
  const out = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b(envelope.cipher.iv) },
    key,
    b(envelope.ciphertext),
  );
  const text = decompressPlaintext(Buffer.from(out), envelope.compression);
  if (text.length !== expectedLength) {
    throw new Error(`round-trip length mismatch: ${text.length} != ${expectedLength}`);
  }
  JSON.parse(text);
}

/** Write via a temp file in the same directory, then rename — readers never see a partial file. */
async function writeFileAtomic(path, contents) {
  const tmp = `${path}.tmp-${process.pid}`;
  await writeFile(tmp, contents);
  await rename(tmp, path);
}

// ----------------------------------------------------------------------- main

async function main() {
  const args = parseArgs(process.argv);
  // Trimmed, because every reader trims. `/api/fleet` has always trimmed all
  // three of its credential channels, so a passphrase carrying a trailing
  // newline — which is what you get from `read`, a heredoc, or pasting out of a
  // password manager into .env — encrypted the snapshot under a string NO
  // reader could reproduce. The failure would land in the browser as "wrong
  // passphrase" against a passphrase that was, in every meaningful sense,
  // right. Trimming here makes the effective passphrase identical everywhere.
  const rawPassphrase = process.env.RCH_DASH_PASSPHRASE;
  const passphrase = rawPassphrase?.trim();
  if (!passphrase) {
    console.error(
      rawPassphrase
        ? "RCH_DASH_PASSPHRASE is only whitespace. Refusing to write an unencrypted snapshot."
        : "RCH_DASH_PASSPHRASE is not set. Refusing to write an unencrypted snapshot.",
    );
    console.error(
      "This repository is PUBLIC — fleet hosts and IPs must never be committed in clear text.",
    );
    process.exit(2);
  }
  if (passphrase !== rawPassphrase) {
    // Say so rather than fixing it silently: if someone believes the surrounding
    // whitespace is part of the secret, they need to know it is not.
    console.error(
      `note: trimmed whitespace from RCH_DASH_PASSPHRASE (${rawPassphrase.length} -> ${passphrase.length} chars); ` +
        "every reader trims, so this is the passphrase that must be typed into the dashboard.",
    );
  }
  if (passphrase.length < 16) {
    console.error(`RCH_DASH_PASSPHRASE is only ${passphrase.length} chars; use at least 16.`);
    process.exit(2);
  }

  // De-duplicate first: `local`, `localhost` and this box's own hostname all
  // name the same machine, and listing two of them used to double-count
  // dispatchers, builds and active jobs in the totals.
  const seenHosts = new Map();
  for (const spec of args.dispatchers) {
    const id = dispatcherId(parseDispatcherSpec(spec).host);
    if (!seenHosts.has(id)) seenHosts.set(id, spec);
    else
      console.error(
        `  note: "${spec}" is the same machine as "${seenHosts.get(id)}" — collecting once`,
      );
  }
  const targets = [...seenHosts.values()];

  // The self-check cache is a private sidecar keyed by dispatcher, outside
  // public/. API probes cache the SELFCHECK_KEYS sections. Full SSH probes
  // keep only the compiler count and timestamp.
  const opts = {
    apiToken: args.apiToken?.trim() || process.env.RCH_DASH_API_TOKEN?.trim() || null,
    selfcheckMaxAge: args.selfcheckMaxAge,
    cache: {},
  };
  try {
    const prev = JSON.parse(await readFile(args.selfcheckCache, "utf8"));
    if (prev && typeof prev === "object" && !Array.isArray(prev)) opts.cache = prev;
  } catch {
    opts.cache = {};
  }
  const viaApi = targets.filter((t) => parseDispatcherSpec(t).api).length;
  if (viaApi > 0 && !opts.apiToken) {
    console.error(
      "  note: dispatchers name an rchd API but no token is set (--api-token / RCH_DASH_API_TOKEN); expect 401s and ssh fallback unless [api] no_token is on",
    );
  }

  console.error(
    `collecting from ${targets.length} dev machine(s) (${viaApi} via rchd API, ${targets.length - viaApi} via ssh): ` +
      targets.map((t) => parseDispatcherSpec(t).host).join(", "),
  );
  // Settled, not all: this fan-out is the whole snapshot. One dispatcher
  // returning a shape that throws inside the mapper must not abort collection
  // for every other machine — that is the opposite of the resilience the merge
  // below is written for.
  const settled = await allSettledBounded(targets, args.maxParallel, async (spec) => {
    const host = parseDispatcherSpec(spec).host;
    const d = await collectDispatcher(spec, opts);
    console.error(
      `  ${String(host).padEnd(14)} ${d.reachable ? `ok  ${d.transport.padEnd(3)} posture=${d.posture ?? "?"}  workers=${d.workers.length}` : `UNREACHABLE  ${d.collection_errors[0] ?? ""}`}`,
    );
    return d;
  });

  const dispatchers = settled.map((r, i) => {
    if (r.status === "fulfilled") return r.value;
    const host = parseDispatcherSpec(targets[i]).host;
    const reason = String(r.reason?.message || r.reason || "collector threw");
    console.error(`  ${String(host).padEnd(14)} FAILED  ${reason}`);
    // Represent the failure as a real, unreachable dispatcher rather than
    // dropping it, so a box that stops responding cannot quietly vanish from
    // the fleet count.
    return {
      id: dispatcherId(host),
      reachable: false,
      collection_errors: [reason],
      config_degraded: true,
      transport: parseDispatcherSpec(targets[i]).api ? "api" : "ssh",
      posture: null,
      posture_description: null,
      daemon: null,
      build_stats: null,
      saved_time_ms: null,
      active_builds: 0,
      queued_builds: 0,
      builds: [],
      hints: [],
      alerts: [],
      issues: [],
      active: [],
      queued: [],
      convergence: null,
      doctor: null,
      shim: null,
      hook: null,
      tests: null,
      workers: [],
    };
  });

  // Persist the self-check cache whatever happens below: a probe that ran is
  // worth keeping even if this snapshot is refused.
  if (viaApi > 0 || targets.some((t) => opts.cache[parseDispatcherSpec(t).host]?.last_success)) {
    try {
      await mkdir(dirname(args.selfcheckCache), { recursive: true });
      await writeFileAtomic(args.selfcheckCache, JSON.stringify(opts.cache));
    } catch (e) {
      console.error(`  note: could not write ${args.selfcheckCache}: ${e?.message ?? e}`);
    }
  }

  if (!dispatchers.some((d) => d.reachable)) {
    console.error(
      "no dispatcher responded — refusing to publish an all-zero snapshot over good data",
    );
    process.exit(1);
  }

  // Union the worker view, then aggregate it. Both steps live above as pure
  // exported functions so they can be tested and profiled without a fleet.
  const workers = mergeWorkers(dispatchers);
  const totals = computeTotals(workers, dispatchers);

  const generated_at = new Date().toISOString();

  // Rolling history. A PLAINTEXT sidecar is what lets successive runs append,
  // but it must live OUTSIDE `public/` — Vite copies `public/` verbatim into
  // `dist/`, so a history file kept there would be published unencrypted next
  // to the ciphertext. It holds only aggregate counters, no hosts or IPs, but
  // publishing fleet telemetry in the clear defeats the point of encrypting the
  // snapshot at all. It is embedded INTO the encrypted payload for the UI.
  let history = [];
  try {
    const prev = JSON.parse(await readFile(args.historyFile, "utf8"));
    if (Array.isArray(prev)) history = prev;
  } catch {
    history = [];
  }
  history.push(historyPoint(generated_at, totals));
  history = history.slice(-args.historyMax);

  // Project the per-dispatcher worker arrays down before they reach the wire —
  // see projectDispatchers() for what survives, and for why the (dispatcher x
  // worker) slot matrix is emitted exactly once instead of three times.
  const emittedDispatchers = projectDispatchers(dispatchers, workers);

  // Fold the repeated build/hint strings into one snapshot-level table. Hints
  // and commands duplicate massively across dispatchers — 113 hints on a
  // 10-machine fleet carry 30 distinct messages and 20 distinct suggested
  // actions, and every box reports the same advice for the same shared worker.
  // See internSnapshotStrings() for the field set and why `location`,
  // `severity` and `completed_at` are excluded from it.
  const { dispatchers: internedDispatchers, strings } = internSnapshotStrings(emittedDispatchers);

  const snapshot = {
    schema: SCHEMA,
    label: args.label,
    generated_at,
    totals,
    dispatchers: internedDispatchers,
    workers,
    strings,
    history,
  };

  const plain = JSON.stringify(snapshot);
  await mkdir(dirname(args.out), { recursive: true });

  // Reuse the previous salt so a browser session that saved its derived key
  // stays valid across snapshots. See existingSalt().
  const reusedSalt = await existingSalt(args.out);
  const envelope = await encrypt(plain, passphrase, reusedSalt);

  // Prove the payload decrypts under the passphrase we just used, BEFORE
  // replacing the live file. A typo'd passphrase otherwise publishes a snapshot
  // nobody can open, and it is only discovered in the browser as an
  // indistinguishable "wrong passphrase".
  await verifyRoundTrip(envelope, passphrase, plain.length);

  // Atomic publish: `public/data/fleet.enc.json` is served while it is being
  // rewritten, and a plain writeFile hands a browser mid-write truncation.
  await writeFileAtomic(args.out, JSON.stringify(envelope, null, 2));
  await mkdir(dirname(args.historyFile), { recursive: true });
  await writeFileAtomic(args.historyFile, JSON.stringify(history));

  console.error(
    `\nwrote ${args.out}${reusedSalt ? " (salt reused — saved browser sessions stay valid)" : " (new salt)"}\n` +
      `  ${workers.length} workers · ${totals.slots} slots (${totals.slots_used} used) · ${totals.cores} cores\n` +
      `  ${totals.dispatchers_remote_ready}/${totals.dispatchers_reachable} dev machines remote-ready · ` +
      `builds remote ${totals.builds_remote} / local ${totals.builds_local}\n` +
      `  ${(Buffer.byteLength(plain) / 1024).toFixed(1)}KB plaintext -> ` +
      `${(JSON.stringify(envelope).length / 1024).toFixed(1)}KB envelope ` +
      `(${envelope.compression} ${(Buffer.byteLength(plain) / (envelope.ciphertext.length * 0.75)).toFixed(1)}x)` +
      `  ·  string table ${strings.length} entries`,
  );
}

// Only collect when run as a program. Without this guard, importing any helper
// for a test would ssh the whole fleet and overwrite the live snapshot.
const invokedDirectly =
  process.argv[1] != null && import.meta.url === pathToFileURL(process.argv[1]).href;

if (invokedDirectly) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
