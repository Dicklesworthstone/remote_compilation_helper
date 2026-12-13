/**
 * The hook's classifier, running in the page: rch-common/src/patterns.rs compiled to WebAssembly (site/engine).
 * `hook` is `classify_command`, which the hook acts on; `details` is `classify_command_detailed`, the trace
 * `rch diagnose` prints.
 */
import init, { classify } from "../../engine/pkg/classifier.js";

interface Classification {
  is_compilation: boolean;
  confidence: number;
  kind: string | null;
  reason: string;
  command_prefix: string | null;
  extracted_command: string | null;
}
export interface Answer {
  hook: Classification;
  details: {
    normalized: string;
    tiers: { tier: number; name: string; decision: "pass" | "reject"; reason: string }[];
    classification: Classification;
  };
}

const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

export const TIER: Record<string, string> = {
  instant_reject: "Empty command",
  structure_analysis: "Shell structure",
  keyword_filter: "Build keyword",
  never_intercept: "Never-intercept list",
  full_classification: "Full classification",
};

/** Default rewrite, null for a plain allow, undefined when the browser lacks the installed policy. */
export function rewrite(cmd: string, h: Classification, threshold: number) {
  // The installed hook checks strict assignments segment by segment. The classifier
  // alone cannot establish that a local segment will be allowed.
  if (cmd.includes("RCH_REQUIRE_REMOTE")) return undefined;
  if (!h.is_compilation || h.confidence < threshold) return null;
  return h.command_prefix !== null && h.extracted_command !== null
    ? `${h.command_prefix}rch exec -- ${h.extracted_command}`
    : `rch exec -- ${cmd}`;
}

const timing = (micros: string, runs: string, unit = "µs") => `Decided in <b class="num">${micros} ${unit}</b> in your browser, the mean of ${runs} runs, JSON included.`;
/** A mean time given in µs, as at most three digits and a unit, so it is never wider than the "000 µs" held for it. */
const took = (us: number): [string, string] =>
  us < 9.95 ? [us.toFixed(1), "µs"] : us < 999.5 ? [String(Math.round(us)), "µs"] : [(us / 1000).toFixed(us < 9950 ? 1 : 0), "ms"];

/** The verdict panel, as HTML. */
export function render(cmd: string, a: Answer, threshold: number, micros?: number, runs = 1) {
  const h = a.hook;
  const to = rewrite(cmd, h, threshold);
  const low = h.is_compilation && h.confidence < threshold;
  const verdict = to === undefined
    ? `<p class="verdict local">Strict policy needs the installed hook</p>`
    : to
      ? `<p class="verdict sent">Delegated to rch exec</p>`
      : `<p class="verdict local">Runs locally${low ? ", confidence too low" : ""}</p>`;
  const facts = h.is_compilation
    ? `<p class="facts"><span class="chip">${esc(h.kind ?? "")}</span><span>confidence <b class="num">${h.confidence.toFixed(2)}</b> ${h.confidence >= threshold ? "≥" : "<"} ${threshold}</span></p>`
    : `<p class="facts"><span>${esc(h.reason)}</span></p>`;
  const tiers = a.details.tiers
    .map(
      (t) =>
        `<li class="${t.decision}"><span class="mark" aria-hidden="true">${t.decision === "pass" ? "✓" : "✕"}</span><b>${t.tier}</b><span class="name">${TIER[t.name] ?? esc(t.name)}</span><span class="why">${esc(t.reason)}</span><span class="sr">${t.decision === "pass" ? "passed" : "rejected"}</span></li>`,
    )
    .join("");
  const ran = to === undefined
    ? `<div class="ran"><p class="micro">RCH_REQUIRE_REMOTE</p><p>A strict build can be refused if a segment must run locally.</p></div>`
    : `<div class="ran"><p class="micro">With default settings</p><pre><code>${esc(to ?? (cmd || " "))}</code></pre></div>`;
  // The timing line is written once the classifier runs in the page. Its room is there from the first paint: the same
  // words with the widest numbers it prints (three digits and a unit, in monospace; 4 is Inter's widest digit for the
  // count) lie under it, invisible, so the page doesn't move when the figure starts.
  const [value, unit] = micros === undefined ? ["", ""] : took(micros);
  const time = `<p class="timing" data-needs-js><span class="hold" aria-hidden="true">${timing("000", "4,444")}</span><span>${
    micros === undefined ? "" : timing(value, runs.toLocaleString("en-US"), unit)
  }</span></p>`;
  return `${verdict}${facts}<ol class="tiers" aria-label="Classifier tiers">${tiers}</ol>${ran}${time}`;
}

export default async function mount(root: HTMLElement) {
  const facts = JSON.parse(document.getElementById("facts")!.textContent!);
  const threshold: number = facts.confidenceThreshold;
  await init({ module_or_path: facts.engine.wasm });
  const input = root.querySelector<HTMLInputElement>("input")!;
  const out = root.querySelector<HTMLElement>("[data-out]")!;
  let queued = 0;
  const run = () => {
    queued = 0;
    const cmd = input.value;
    // Browsers round performance.now() to tens of microseconds or more, so time a batch of calls for a few
    // milliseconds and report the mean.
    let json = "";
    let n = 0;
    const t0 = performance.now();
    let elapsed = 0;
    do {
      json = classify(cmd);
      n++;
      elapsed = performance.now() - t0;
    } while (elapsed < 4 && n < 5000);
    const answer = JSON.parse(json) as Answer;
    out.innerHTML = render(cmd, answer, threshold, (elapsed * 1000) / n, n);
    for (const b of root.querySelectorAll<HTMLButtonElement>("[data-cmd]")) b.setAttribute("aria-pressed", String(b.dataset.cmd === cmd));
    // One short sentence for screen readers, once typing pauses, rather than the whole panel on every key.
    clearTimeout(said);
    said = setTimeout(() => {
      const to = rewrite(cmd, answer.hook, threshold);
      status.textContent = to === undefined
        ? "Strict policy needs the installed hook."
        : to ? `Delegated to rch exec as ${answer.hook.kind}.` : `Runs locally. ${answer.hook.reason}.`;
    }, 600);
  };
  const status = root.querySelector<HTMLElement>("[data-status]")!;
  let said: ReturnType<typeof setTimeout> | undefined;
  input.addEventListener("input", () => (queued ||= requestAnimationFrame(run)));
  root.addEventListener("click", (e) => {
    // The link to the exchange below hands it this command; the link itself still scrolls there.
    if ((e.target as HTMLElement).closest("[data-to-exchange]")) {
      const exchange = document.getElementById("fig-exchange");
      if (exchange) {
        exchange.dataset.command = input.value;
        exchange.dispatchEvent(new CustomEvent("rch:command"));
      }
      return;
    }
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-cmd]");
    if (!b) return;
    input.value = b.dataset.cmd!;
    run();
  });
  input.disabled = false;
  root.dataset.live = "";
  run();
}
