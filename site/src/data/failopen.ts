/**
 * What happens to a build when something goes wrong, in the default mode and with RCH_REQUIRE_REMOTE=1.
 * The `[RCH]` lines are what rch prints on the live code paths (rch/src/hook.rs, rch-common SelectionReason);
 * worker names are examples. `{queue}` and `{attempts}` are filled in from the source when the site is built.
 */
export type Outcome = "local" | "remote" | "refused" | "held";
export interface Side {
  outcome: Outcome;
  /** The stderr line, if rch prints one. */
  line?: string;
  exit: string;
  text: string;
}
export interface Scenario {
  id: string;
  label: string;
  example: string;
  normal: Side;
  strict: Side;
}

export const OUTCOME: Record<Outcome, string> = {
  local: "Runs locally",
  remote: "Runs remotely",
  refused: "Refused",
  held: "Kept for recovery",
};

const refusal = (reason: string) =>
  `[RCH] remote required; refusing local fallback (${reason}) — retryable only if the owner confirms every attempt was released without starting, policy allows it and retry budget remains`;

export const scenarios: Scenario[] = [
  {
    id: "notbuild",
    label: "It isn’t a build",
    example: "git status",
    normal: {
      outcome: "local",
      exit: "the command’s own",
      text: "The hook answers on its fast path, before argument parsing or logging start, and Claude Code runs the command unchanged.",
    },
    strict: {
      outcome: "local",
      exit: "the command’s own",
      text: "Strict mode governs builds only. The hook leaves other commands alone in either mode.",
    },
  },
  {
    id: "daemon",
    label: "rchd isn’t running",
    example: "cargo build --release",
    normal: {
      outcome: "local",
      line: "[RCH] local (daemon unavailable)",
      exit: "the build’s own",
      text: "rch records incident RCH-I010, starts the daemon and asks once more. If the daemon answers, the build goes remote as usual. If it doesn’t, the build runs here.",
    },
    strict: {
      outcome: "refused",
      line: refusal("daemon unavailable"),
      exit: "103",
      text: "If the restart fails before launch, strict mode refuses the request. Check the receipt and every earlier attempt before retrying. A program can also exit 103.",
    },
  },
  {
    id: "busy",
    label: "Every worker is busy",
    example: "cargo test --workspace",
    normal: {
      outcome: "local",
      line: "[RCH] local (selection error: queue_timeout; blocked when the queue wait ended: slots.insufficient (bolt))",
      exit: "the build’s own",
      text: "The build waits in the daemon’s queue for up to {queue}. If a slot frees up, it runs there. Only when the wait runs out does it run here.",
    },
    strict: {
      outcome: "refused",
      line: refusal("selection error: queue_timeout; blocked when the queue wait ended: slots.insufficient (bolt)"),
      exit: "103",
      text: "Same queue and wait. When the wait runs out, rch refuses instead of using your cores, and names what blocked each worker.",
    },
  },
  {
    id: "toolchain",
    label: "The worker lacks the toolchain",
    example: "cargo +nightly-2026-08-31 build",
    normal: {
      outcome: "local",
      line: "[RCH] local (toolchain missing on bolt; remote retries exhausted)",
      exit: "the build’s own",
      text: "A missing toolchain is a fault of the worker, so rch tries other workers first, up to {attempts} attempts in all, and runs the build here only when they all fail. A missing system library or an out-of-memory kill gets the same retries, then exits with the worker’s status and a remediation line.",
    },
    strict: {
      outcome: "refused",
      line: refusal("toolchain missing on bolt; remote retries exhausted"),
      exit: "103",
      text: "The same retries on other workers. If they all fail, rch refuses instead of running locally. Run in the project, `rch workers sync-toolchain --all` installs its Rust toolchain on every worker.",
    },
  },
  {
    id: "drop",
    label: "The connection drops mid-build",
    example: "cargo test -p api",
    normal: {
      outcome: "held",
      line: "[RCH] remote bolt completion unconfirmed; ownership retained for recovery (no local fallback)",
      exit: "1",
      text: "Once a build may have started, running it again here could do the work twice. Check `rch jobs show <wrapper-id>` and use `rch jobs recover <wrapper-id>` for pending delivery. Verify the files afterward.",
    },
    strict: {
      outcome: "held",
      line: "[RCH] remote bolt completion unconfirmed; ownership retained for recovery (no local fallback)",
      exit: "1",
      text: "Identical in both modes. Recovery never reruns the command.",
    },
  },
  {
    id: "panic",
    label: "The hook crashes",
    example: "cargo check",
    normal: {
      outcome: "local",
      line: "[rch] hook panicked; falling open. (set RUST_BACKTRACE=1 to see)",
      exit: "the build’s own",
      text: "In hook mode a panic handler writes that line to stderr and exits 0 with nothing on stdout. Claude Code reads that as no objection and runs the original command.",
    },
    strict: {
      outcome: "local",
      line: "[rch] hook panicked; falling open. (set RUST_BACKTRACE=1 to see)",
      exit: "the build’s own",
      text: "The crash path runs the command as typed in either mode, so a panic in the hook never blocks the agent.",
    },
  },
];
