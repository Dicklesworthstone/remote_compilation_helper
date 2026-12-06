/** One `cargo test -p api` from the agent's tool call to its exit code. A worked example: names and output are illustrative. */
export interface Step {
  id: string;
  where: "here" | "link" | "there";
  title: string;
  text: string;
  /** What the step looks like on the wire or in a terminal. */
  shown: string;
  lang?: string;
  label: string;
}

export const WHERE: Record<Step["where"], string> = { here: "Your machine", link: "Over SSH", there: "The worker" };

export const steps: Step[] = [
  {
    id: "ask",
    where: "here",
    title: "The agent runs a test",
    text: "Claude Code is about to run a Bash command and asks the PreToolUse hook first. rch classifies it as `cargo_test` with confidence {conf}, at or above the {threshold} threshold, and answers with a rewritten command.",
    label: "Hook input → hook output, abridged",
    lang: "json",
    shown: `{"tool_name":"Bash","tool_input":{"command":"cargo test -p api"}}

{"hookSpecificOutput":{"hookEventName":"PreToolUse",
  "permissionDecision":"allow",
  "updatedInput":{"command":"rch exec -- cargo test -p api"}}}`,
  },
  {
    id: "pick",
    where: "here",
    title: "rchd picks a worker",
    text: "`rch exec` writes a job lease, then asks the local daemon over a Unix socket for a worker with 4 free slots. The daemon reserves them on `bolt`, which built this project twenty minutes ago.",
    label: "Unix socket, abridged",
    shown: `GET /select-worker?project=acme-api&cores=4
→ worker: bolt   reason: success   slots: 4 of 32 reserved`,
  },
  {
    id: "up",
    where: "link",
    title: "The source goes up",
    text: "rsync sends only what changed since the last build, compressed with zstd. By default `target/`, `.git/`, `node_modules/` and {secrets} credential-file patterns stay behind. The mirror lands at the same path on the worker.",
    label: "rsync, abridged",
    lang: "bash",
    shown: `rsync -az --partial-dir=.rch-partial --compress-choice=zstd \\
  --exclude target/ --exclude .git/ --exclude .env … \\
  /data/projects/acme-api/ bolt:/data/projects/acme-api/`,
  },
  {
    id: "run",
    where: "there",
    title: "The worker builds and tests",
    text: "The command runs in a pooled target directory that persists between builds of this project, toolchain and profile, so cargo reuses what it compiled last time. Output streams back line by line as it is printed.",
    label: "Streamed to the agent’s terminal",
    shown: `   Compiling api v0.3.0 (/data/projects/acme-api/api)
    Finished \`test\` profile [unoptimized + debuginfo] target(s) in 9.84s
     Running unittests src/lib.rs (target/debug/deps/api-3f1c9a)
running 42 tests
test routes::tests::rejects_expired_token ... FAILED
test result: FAILED. 41 passed; 1 failed; 0 ignored`,
  },
  {
    id: "down",
    where: "link",
    title: "Results come back",
    text: "For a test run the result is the output, which already streamed, and the exit status. The test binaries stay in the worker’s warm target for next time; rch doesn’t copy them home. A `cargo build` is different: its outputs come back into your local `target/`, without the incremental and fingerprint caches.",
    label: "What comes back",
    shown: `cargo test -p api        the output and the exit status
cargo build --release    target/release/, without the caches
cargo build --bin api    only the api binary`,
  },
  {
    id: "exit",
    where: "here",
    title: "Exit 101, as cargo would",
    text: "`rch exec` exits with the worker’s status. `cargo test` exits 101 when a test fails, so the agent sees 101, reads the failure and fixes the token check, as it would after a local run.",
    label: "What the agent sees",
    shown: `failures:
    routes::tests::rejects_expired_token

error: test failed, to rerun pass \`-p api --lib\`
exit status 101`,
  },
];
