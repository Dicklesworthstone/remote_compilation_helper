/**
 * The captured output of chapter 06 (src/data/captured.ts), drawn for reading: `rch --json diagnose` as a decision
 * trace (classify, decide, pick a worker, place) with every worker's outcome and reason codes, and
 * `rch capabilities --json` as the exit-code table an agent reads. Both are drawn from the captured text itself, so
 * the drawing and the raw JSON beside it can't disagree; `check` holds the capture to RCH's source.
 * Rendered at build time; the page needs no script for it.
 */

/** A list cut for the page, marked "…" in the capture. */
export const CUT = "…";
/** The captured text as JSON: each "…" becomes an array element that says the list goes on. */
export function parse<T>(text: string): T {
  return JSON.parse(text.replace(/\[…\]/g, `["${CUT}"]`).replace(/,(\s*)…(?=\s*[\]}])/g, `,$1"${CUT}"`));
}

export interface Entry {
  worker_id: string;
  outcome: "selected" | "eligible" | "fallback_candidate" | "excluded";
  reason: string;
  reason_codes?: string[];
}
export interface Diagnose {
  api_version: string;
  command: string;
  success: boolean;
  data: {
    classification: { is_compilation: boolean; confidence: number; kind: string | null; reason: string };
    decision: { would_intercept: boolean; reason: string };
    worker_selection: { estimated_cores: number; worker: { id?: string } | null; reason: string; inventory: (Entry | typeof CUT)[] };
    placement: { strict_remote_policy: string; queue_policy: string; target_dir_policy: string };
  };
}
export interface Capabilities {
  data: Record<string, unknown> & { exit_codes: ({ code: number; meaning: string; agent_action: string } | typeof CUT)[] };
}

const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
/** Captured prose with its `backticked` commands set as code. */
const inline = (s: string) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");
const entries = (d: Diagnose) => d.data.worker_selection.inventory.filter((e): e is Entry => e !== CUT);

/** The numbers inside the decision's own reason: `confidence 0.95 >= threshold 0.85`. */
export function threshold(d: Diagnose) {
  const m = d.data.decision.reason.match(/confidence ([\d.]+) >= threshold ([\d.]+)/);
  if (!m) throw new Error(`trace: the decision's reason no longer names a threshold: ${d.data.decision.reason}`);
  return { confidence: Number(m[1]), threshold: Number(m[2]) };
}

/** What a worker's reason measures, read from the reason rchd wrote. */
export type Gauge = { kind: "disk"; free: number; need: number } | { kind: "slots"; free: number; need: number } | { kind: "status"; value: string } | { kind: "os"; value: string } | null;
export function gauge(e: Entry): Gauge {
  const disk = e.reason.match(/requires (\d+) GiB .*reported (\d+) GiB free/);
  if (disk) return { kind: "disk", need: Number(disk[1]), free: Number(disk[2]) };
  const slots = e.reason.match(/^available slots (\d+) < (\d+)$/);
  if (slots) return { kind: "slots", free: Number(slots[1]), need: Number(slots[2]) };
  const status = e.reason.match(/^worker status is (\w+)$/);
  if (status) return { kind: "status", value: status[1]! };
  const os = e.reason.match(/^worker declares os=(\w+)/);
  if (os) return { kind: "os", value: `os=${os[1]}` };
  return null;
}
function drawGauge(g: Gauge) {
  if (!g) return "";
  if (g.kind === "disk")
    return `<span class="dt-g" role="img" aria-label="${g.free} GiB free, ${g.need} GiB needed"><span class="dt-bar"><i style="width:${((g.free / g.need) * 100).toFixed(1)}%"></i></span><small><b class="num">${g.free}</b> of ${g.need} GiB free</small></span>`;
  if (g.kind === "slots")
    return `<span class="dt-g" role="img" aria-label="${g.free} slots free, ${g.need} needed"><span class="dt-pips">${Array.from({ length: g.need }, (_, i) => `<i${i < g.free ? ' class="on"' : ""}></i>`).join("")}</span><small><b class="num">${g.free}</b> of ${g.need} slots free</small></span>`;
  return `<span class="dt-g"><span class="dt-chip">${esc(g.value)}</span></span>`;
}

/** What each queue policy does, from the QueuePolicy docs in rch-common/src/placement.rs. */
export const QUEUE: Record<string, string> = {
  queue_when_busy: "waits for a worker to free up",
  no_queue: "falls back to local at once when workers are busy",
};

/** `rch --json diagnose`: four steps, then every worker's answer. */
export function diagnose(d: Diagnose) {
  const { classification: c, decision, worker_selection: ws, placement: p } = d.data;
  const t = threshold(d);
  const shown = entries(d);
  const cut = ws.inventory.includes(CUT);
  const fits = shown.filter((e) => e.outcome !== "excluded").length;
  const step = (n: number, name: string, cls: string, mark: string, big: string, rest: string) =>
    `<li class="dt-st ${cls}"><p class="dt-n"><span class="num">${n}</span>${name}<span class="dt-mk" aria-hidden="true">${mark}</span></p><p class="dt-big">${big}</p>${rest}</li>`;
  const pct = (x: number) => `${(x * 100).toFixed(1)}%`;
  const flow = [
    step(
      1,
      "Classify",
      "ok",
      "✓",
      `<code>${esc(c.kind ?? "none")}</code>`,
      `<div class="dt-meter" role="img" aria-label="Confidence ${c.confidence}, threshold ${t.threshold}"><i style="width:${pct(c.confidence)}"></i><span style="left:${pct(t.threshold)}"></span></div><p class="dt-sm">confidence <b class="num">${c.confidence}</b> · threshold <b class="num">${t.threshold}</b></p>`,
    ),
    step(
      2,
      "Decide",
      decision.would_intercept ? "ok" : "",
      decision.would_intercept ? "✓" : "·",
      decision.would_intercept ? "Intercept" : "Run here",
      `<p class="dt-sm"><code>would_intercept: ${decision.would_intercept}</code></p><q>${esc(decision.reason)}</q>`,
    ),
    step(
      3,
      "Pick a worker",
      ws.worker ? "ok" : "warn",
      ws.worker ? "✓" : "✕",
      ws.worker ? esc(ws.worker.id ?? "picked") : "None fit",
      `<p class="dt-sm"><code>worker: ${ws.worker ? "…" : "null"}</code><code>${esc(ws.reason)}</code></p><p class="dt-sm">needs <b class="num">${ws.estimated_cores}</b> cores · <b class="num">${fits}</b> of ${shown.length} shown fit</p>`,
    ),
    step(
      4,
      "Place",
      "next",
      "→",
      p.queue_policy === "queue_when_busy" ? "Wait for a slot" : "Run here",
      `<p class="dt-sm"><code>${esc(p.queue_policy)}</code> ${esc(QUEUE[p.queue_policy] ?? "")}</p><p class="dt-sm"><code>strict_remote_policy: ${esc(p.strict_remote_policy)}</code><code>target_dir_policy: ${esc(p.target_dir_policy)}</code></p>`,
    ),
  ].join("");
  const rows = shown
    .map(
      (e) =>
        `<li class="dt-w ${e.outcome}"><span class="dt-x" aria-hidden="true">${e.outcome === "excluded" ? "✕" : "✓"}</span><p class="dt-who"><b>${esc(e.worker_id)}</b><span>${e.outcome}</span></p><p class="dt-codes">${(e.reason_codes ?? []).map((r) => `<code>${esc(r)}</code>`).join("")}</p>${drawGauge(gauge(e))}<p class="dt-reason">${esc(e.reason)}</p></li>`,
    )
    .join("");
  return `<div class="dt"><ol class="dt-flow" aria-label="The decision, in four steps">${flow}</ol>
<div class="dt-inv"><p class="micro">worker_selection.inventory · every worker’s answer, with rchd’s reason codes</p><ul>${rows}${cut ? `<li class="dt-more"><span aria-hidden="true">…</span>The list goes on in the full output</li>` : ""}</ul></div></div>`;
}

/** `rch capabilities --json`: the exit codes, and what else the answer holds. */
export function capabilities(d: Capabilities) {
  const rows = d.data.exit_codes.map((x) =>
    x === CUT
      ? `<li class="cx-more"><span aria-hidden="true">…</span>More codes in the full output</li>`
      : `<li class="${x.code === 0 ? "ok" : x.code < 100 ? "gen" : "rch"}"><b class="cx-n num">${x.code}</b><p class="cx-m">${esc(x.meaning)}</p><p class="cx-a">${inline(x.agent_action)}</p></li>`,
  );
  const more = Object.keys(d.data).filter((k) => k !== "exit_codes");
  return `<div class="cx"><p class="micro">data.exit_codes · what each one tells an agent to do next</p><ul class="cx-codes">${rows.join("")}</ul><p class="cx-also"><span class="micro">Also in <code>data</code></span>${more.map((k) => `<code>${esc(k)}</code>`).join("")}</p></div>`;
}

/**
 * Holds the captures to RCH's source: every reason code, selection reason and placement token they show must still
 * be one rchd or rch-common writes, and every exit code's text must still be what `rch capabilities` prints.
 * `read` gives a repository file's text. Returns the problems found, or none.
 */
export function check(diag: Diagnose, caps: Capabilities, read: (path: string) => string) {
  const problems: string[] = [];
  const rchd = read("rchd/src/selection.rs") + read("rchd/src/disk_pressure.rs");
  for (const e of entries(diag)) for (const r of e.reason_codes ?? []) if (!rchd.includes(`"${r}"`)) problems.push(`rchd no longer writes the reason code ${r}`);
  const reasons: [RegExp, string][] = [
    [/^build disk headroom requires \d+ GiB including active reservations and the reserve floor; worker reported \d+ GiB free$/, "build disk headroom requires {required_gib} GiB including active reservations and the reserve floor; worker reported {free_gib} GiB free"],
    [/^available slots \d+ < \d+$/, "available slots {available_slots} < {}"],
    [/^worker status is \w+$/, "worker status is {status:?}"],
    [/^worker declares os=\w+, so it takes only commands targeting that OS$/, "worker declares os={declared}, so it takes only commands \\"],
  ];
  for (const e of entries(diag)) {
    const known = reasons.find(([re]) => re.test(e.reason));
    if (!known) problems.push(`no known rchd reason for ${e.worker_id}: ${e.reason}`);
    else if (!rchd.includes(known[1])) problems.push(`rchd no longer writes "${known[1]}"`);
  }
  const types = read("rch-common/src/types.rs");
  const variant = diag.data.worker_selection.reason.replace(/(^|_)(\w)/g, (_, __, ch: string) => ch.toUpperCase());
  if (!new RegExp(`\\n\\s*${variant},`).test(types) || !types.includes(`"\\"${diag.data.worker_selection.reason}\\""`)) problems.push(`SelectionReason has no ${variant} serialized as ${diag.data.worker_selection.reason}`);
  const placement = read("rch-common/src/placement.rs");
  for (const token of Object.values(diag.data.placement)) if (!placement.includes(`=> "${token}"`)) problems.push(`placement.rs has no policy token ${token}`);
  if (!/\/\/\/ Wait for a worker to free up \(default\)\.\s*#\[default\]\s*QueueWhenBusy,/.test(placement) || !/\/\/\/ Never queue; fall back to local immediately when workers are busy\.\s*NoQueue,/.test(placement))
    problems.push("placement.rs no longer documents the queue policies as the trace words them");
  if (!/^Compilation command with confidence [\d.]+ >= threshold [\d.]+$/.test(diag.data.decision.reason) || !read("rch/src/commands/status.rs").includes('"Compilation command with confidence {:.2} >= threshold {:.2}"'))
    problems.push("rch diagnose no longer words its decision this way");
  // The same status can be a program exit, a refusal or a delivery failure.
  const hook = read("rch/src/hook.rs");
  if (!hook.includes("const EXIT_ARTIFACT_TRANSFER_FAILED: i32 = 102;") || !hook.includes("const EXIT_REMOTE_REQUIRED_REFUSED: i32 = 103;") || !hook.includes("const EXIT_RESOURCE_REFUSED: i32 = 120;"))
    problems.push("rch/src/hook.rs changed the delivery or refusal exit codes");
  const windows = read("rch/src/hook_windows.rs");
  // The table `rch capabilities` prints is `exit_code_capabilities()` in rch/src/main.rs: one `ExitCodeCapability` per
  // code, the code a number or one of hook.rs's EXIT_* constants, each string a literal however rustfmt wraps it.
  const main = read("rch/src/main.rs");
  const start = main.indexOf("fn exit_code_capabilities() -> Vec<ExitCodeCapability> {");
  const table = new Map<number, { meaning: string; action: string }>();
  if (start < 0) problems.push("rch/src/main.rs no longer has exit_code_capabilities()");
  else {
    const literal = (block: string, field: string) => block.match(new RegExp(`${field}:\\s*"((?:[^"\\\\]|\\\\.)*)"`))?.[1]?.replace(/\\(.)/g, "$1");
    for (const block of main.slice(start, main.indexOf("\n}\n", start)).split("ExitCodeCapability {").slice(1)) {
      const expr = block.match(/code:\s*([^,]+),/)?.[1]?.trim() ?? "";
      const code = /^\d+$/.test(expr) ? Number(expr) : Number(hook.match(new RegExp(`const ${expr.replace(/^hook::/, "")}: i32 = (\\d+);`))?.[1]);
      const meaning = literal(block, "meaning");
      const action = literal(block, "agent_action");
      if (Number.isNaN(code) || meaning === undefined || action === undefined) problems.push(`can't read rch capabilities' entry for ${expr || "an exit code"}`);
      else {
        if (table.has(code)) problems.push(`rch capabilities lists exit ${code} twice`);
        if (expr.startsWith("hook::") && !windows.includes(`const ${expr.slice(6)}: i32 = ${code};`))
          problems.push(`rch/src/hook_windows.rs disagrees with ${expr} for exit ${code}`);
        table.set(code, { meaning, action });
      }
    }
  }
  const seen = new Set<number>();
  for (const x of caps.data.exit_codes) {
    if (x === CUT) continue;
    if (seen.has(x.code)) problems.push(`the capture lists exit ${x.code} twice`);
    seen.add(x.code);
    const real = table.get(x.code);
    if (real?.meaning !== x.meaning) problems.push(`rch capabilities no longer means "${x.meaning}" by exit ${x.code}`);
    else if (real.action !== x.agent_action) problems.push(`rch capabilities no longer tells an agent "${x.agent_action}" for exit ${x.code}`);
  }
  // A capture that shows the whole table must show all of it.
  if (!caps.data.exit_codes.includes(CUT))
    for (const code of table.keys()) if (!caps.data.exit_codes.some((x) => x !== CUT && x.code === code)) problems.push(`rch capabilities now also lists exit ${code}`);
  return problems;
}
