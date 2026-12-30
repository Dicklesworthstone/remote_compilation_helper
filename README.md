# rch — Remote Compilation Helper

<div align="center">
  <img src="rch_illustration.webp" alt="rch - Remote Compilation Helper for AI coding agents">
</div>

<div align="center">
<h3>Quick Install</h3>

```bash
curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/remote_compilation_helper/main/install.sh?$(date +%s)" | bash -s -- --easy-mode
```

<p><em>Installs `rch` + `rchd`, bootstraps config, and can install/start the background daemon. If remote execution cannot proceed, RCH fails open to local execution.</em></p>
</div>

<div align="center">
  <img src="rch_diagram.webp" alt="rch architecture diagram">
</div>

<div align="center">

**Transparent remote compilation for multi-agent development**

[![License: MIT + OpenAI/Anthropic Rider](https://img.shields.io/badge/License-MIT%20%2B%20OpenAI%2FAnthropic%20Rider-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-nightly%202024-orange.svg)](https://www.rust-lang.org/)
[![codecov](https://codecov.io/gh/Dicklesworthstone/remote_compilation_helper/graph/badge.svg)](https://codecov.io/gh/Dicklesworthstone/remote_compilation_helper)

</div>

---

## TL;DR

**Problem**: Many concurrent AI agents can saturate local CPU and make your workstation unusable.

**Solution**: RCH runs as a Claude Code PreToolUse hook, classifies build-like commands in milliseconds, executes them on remote workers, and returns artifacts/output as if they ran locally.

The default below applies to ordinary hook traffic while the command is still
safe to start locally. A request can also require remote execution, and a
command that may already have started needs a different recovery path.

**Design constraint**: RCH is fail-open. If remote execution is not safe/possible, commands run locally.

### Try the decision before running a build

From a Cargo workspace, start with two read-only questions. The first asks
how RCH understands the command. The second asks how the fleet would handle
it right now. Neither reserves a worker or starts the build.

```bash
rch diagnose "cargo check --workspace"
rch --json admit -- cargo check --workspace
```

Look at `data.recommendation` in the second response. An `offload` recommendation
can become a queue wait if another agent takes the last slot. To run the check
only where it can be offloaded, use a separate invocation.

```bash
rch exec --require-remote -- cargo check --workspace
```

| What you want to understand | Where to start |
|---|---|
| Why a command stays on your machine | [How RCH reads a shell command](#how-rch-reads-a-shell-command) |
| Why two builds land on different workers | [How the daemon chooses a worker](#how-the-daemon-chooses-a-worker) |
| What survives a disconnected terminal | [Same-identity job recovery](#same-identity-job-recovery) |
| Did my program fail, or did the output go missing? | [Interpret the receipt](#did-the-command-fail-or-did-its-output-fail-to-arrive) and [check the original job](#reading-a-terminal-job-report) |
| Did this job publish the report on disk? | [Save the digest](#saving-a-report-digest), [look it up by job](#looking-up-a-published-digest) or [check the current file](#checking-a-single-delivered-job-result) |
| When a warm worker can skip a compiler invocation | [Worker-local Rust dependency caching](#worker-local-rust-dependency-caching) |
| What a cache cleanup would actually touch | [Inspecting a RABS store](#inspecting-a-rabs-store) |
| How to save and verify the coordinator's publication history | [Backing up the RABS index](#backing-up-the-rabs-index) |
| How to test a small edit in a busy checkout | [Clean Git overlays for shared working trees](#clean-git-overlays-for-shared-working-trees) |

### Companion skill

The [rch skill](https://jeffreys-skills.md/skills/rch?utm_source=github&utm_campaign=remote_compilation_helper) on Jeffrey's Skills.md teaches Claude Code, Codex and other coding
agents to offload builds with rch and fix them when a worker, sync or the hook fails.
It needs a paid subscription; rch works without it.

---

## What RCH Intercepts

RCH currently recognizes and can offload:

| Ecosystem | Intercepted Commands |
|---|---|
| Rust | `cargo build`, `cargo check`, `cargo clippy`, `cargo doc`, `cargo test`, `cargo run`, `cargo nextest run`, `cargo bench`, `cargo zigbuild`, `rustc` |
| Bun/TypeScript | `bun test`, `bun typecheck` |
| TypeScript | `tsc --noEmit`, `npx tsc --noEmit` |
| Go | `go build`, `go build -o <file>`, ordinary `go test`, `go test -c`, `go test -c -o <file>`, `go test -coverprofile <file>`, `go vet` |
| C/C++ | `gcc`, `g++`, `clang`, `clang++` |
| Build Systems | `make`, `cmake --build`, `ninja`, `meson compile` |
| Nix | `nix build`, `nix-build`, `nix flake check`, `nix develop -c <cmd>`, `nix shell -c <cmd>` |

`cargo run` also starts the program on the worker. If your program needs this
machine's terminal, ports or files, set `cargo_run_local = true` under
`[compilation]` ([details](docs/guides/configuration.md#compilation)).

Nix builds only route to workers that advertise a `nix` capability (a usable `nix`
binary plus a populated `/nix/store`); on a fleet with no such worker they fall
back to local execution (or are refused under `RCH_REQUIRE_REMOTE=1`, exactly as
with Bun/Node). Nix outputs stay in the worker's `/nix/store` behind a `result`
symlink, so these run as streaming, exit-status-only commands (no artifacts are
copied back — the flake source is synced out, the build runs, the result stays
remote).

Go builds support an explicit, project-relative **file** output, for example
`go build -o bin/app ./cmd/app` or `go build -o 'products/app [dev]*?' main.go`.
The output is returned to that exact path, including when `CARGO_TARGET_DIR` is
set. Common build flags such as `-p`, `-tags`, `-trimpath`, and `-race` are
supported, as are linker stripping flags (`-ldflags '-s -w'`) and `-X` variable
definitions. Builds require the durable Unix execution path and a local Go
installation. Both endpoints must report empty effective `GOFLAGS`. Executable
outputs require the dispatcher's native `GOOS`/`GOARCH`. The caller's selected Go version, CGO
configuration, experiments, and architecture tuning settings are captured
before upload and must match the worker exactly before compilation starts.
Ordinary builds with CGO enabled remain supported when those settings match.

The worker compiles into a fresh private file outside the source root, preserving
wildcard `go:embed` inputs. Only after successful compilation produces a regular
file does it create output parents and an adjacent stage for atomic replacement
of the previous worker file. Retrieval then stages and validates that file before
replacing the local output. A missing download cannot be satisfied by an old
local binary, and durable recovery resumes collection without rerunning Go.
Directory outputs, symlinks or symlinked output parents, cross compilation,
native-library modes such as `c-shared`/`c-archive`, and low-level flags that can
create extra files are outside this output contract. Implicit forms such as
`go build`, `go build .`, and `go build ./...` use Go's own package query to
select their output behavior before execution. One main package binds its
exact executable name and uses the file delivery path above.

Library builds and builds selecting multiple packages also run remotely within
an admitted module or workspace, including ordinary `go build ./...` gates.
They preserve Go's original arguments and produce no project output file. Both
endpoints must observe the same package names and import paths before the build
starts; a worker selecting a different package or an unexpected executable is
refused. Compilation uses the worker's managed caches, and the original exit
status and diagnostics are returned. The durable job records the explicit
no-file result contract, so interrupted recovery can complete without inventing
an executable or rerunning compilation. A pattern matching no packages follows
Go's own warning and exit behavior.

Compile-only tests also return an exact binary: for example, `go test -c ./package`
or `go test -c -o bin/package.test ./package`. Without `-o`, both endpoints bind
Go's default test-binary name to the selected package and effective module mode,
including versioned module paths and named `.go` inputs. Both endpoints verify
that the same single package has test sources; packages without tests and
selections spanning multiple packages stay local. Compilation never runs the
test binary. The binary uses the same fresh-file publication and collection-only
recovery as `go build`, and its caches and temporary files stay outside the
selected source tree.

Coverage tests also run remotely: for example,
`go test -coverprofile=reports/coverage.out -race ./...`. The report must be a
project-relative file with an existing parent directory on the caller.
Both separated and equals flag spellings are supported, including common test
controls and multiple packages. RCH returns only the fresh report from that
invocation, including when tests fail, while preserving Go's exit status and
diagnostics. If Go exits before producing a report, the caller's previous file
remains unchanged. If RCH confirms the test exit but cannot read or save
the coverage evidence, it reports pending delivery. A passing test then
returns 102 and a failing test keeps its own exit code. Use
`rch jobs recover WRAPPER_ID` to resume collection without rerunning Go.

Package discovery for implicit builds and compile-only tests requires Go 1.18
or newer. Go modules and workspaces preserve the invocation directory while
uploading the complete admitted source root. RCH asks the caller's Go executable
for the selected `GOMOD` and `GOWORK`, then reads Go's parsed `use` and `replace`
declarations. Workspace members and effective relative local replacements may
be siblings of the selected workfile directory inside its owning Git repository.
For example, `ci/check.work` can select `../app` and `../library`. RCH expands
the transfer root to that repository and checks membership before reading sibling
module manifests. A standalone module can use the same layout for replacements.
Nested package
invocations, including `go build`, `go test -c`, ordinary `go test`, and `go vet`,
retain their original command and output paths.

Go's selected control files must be included by the actual source transfer;
`.rchignore` cannot leave a stale worker manifest in place. Before execution the
native worker verifies their exact bytes, absent sum files, and selected module.
The selected module or workfile also determines the vendor directory. RCH checks
its presence and the contents or absence of its `modules.txt` on the worker.
Both package discovery and workspace execution use a private workspace copy
outside the sources, with member paths relocated by Go itself. This preserves
explicit `GOWORK` selection and keeps generated workspace sums and runtime
caches out of the source tree. Ordinary tests support common controls such as
`-run`, `-count`, `-timeout`, `-race`, and `-vet`; source closure requires empty
`GOFLAGS` and the durable Unix worker path.

Absolute local declarations, symlinked or escaping source paths, alternate
module/overlay files, and unbounded command forms remain unsupported. Workspace
vendoring is supported when it does not combine with local replacements:
Go records those replacement spellings in `vendor/modules.txt`, so that
combination is refused rather than changing its resolution. Test profiling, fuzz corpora, and
output-producing test execution (`-cpuprofile`, `-trace`, `-fuzz`,
`-o` without `-c`, and related `-test.*` forms)
stay local. Strict remote mode refuses unsupported forms instead of executing
them locally.

RCH explicitly does **not** intercept local-mutating or interactive patterns (examples):

- Package management: `cargo install`, `cargo clean`, `bun install`, `bun add`, `bun remove`
- Bun runners/dev: `bun run`, `bun build`, `bun dev`, `bun x` / `bunx`
- Nix interactive/mutating: bare `nix develop` / `nix shell`, `nix run`, `nix repl`,
  `nix profile`, `nix flake update`, `nix store gc`, `nix-env`, `nix-shell`
- Watch modes, and pipelines, redirects or background jobs that offloading could change.
  Simple forms such as `cargo build > log.txt`, `cargo build | tee log.txt` and
  `cargo build &` are offloaded; the redirect, pipe or `&` stays on your machine. So are
  the builds in a list such as `cd app; cargo test || echo failed`.

### How RCH reads a shell command

Most commands passing through an agent hook have nothing to do with a build.
The [classifier](rch-common/src/patterns.rs) rejects empty input early, checks
shell structure, then looks at the normalized command word. A fast keyword
filter and exclusions such as `cargo clean` come before the detailed rules
for each tool. Those rules produce a command kind, a confidence score and a
reason. The hook can make this decision without probing every worker.

| Shell input | What matters |
|---|---|
| `printf '%s' 'cargo check'` | The executable is `printf`. Quoted build text is data. |
| `RUST_BACKTRACE=1 cargo test --lib` | The leading assignment leaves `cargo test` as the command to classify. |
| `cargo clean` | The caller wants to modify the local target directory. |
| `cargo check --lib 2>&1 \| head -n 20` | The hook can keep this output filter on the caller and offload the build. |
| `cat input \| cargo test` | Moving just the test would separate it from its input stream. |
| `cd app; cargo test \|\| echo failed` | Only `cargo test` goes to a worker. Your shell runs the rest and sees the test's exit status. |

The hook reads a whole list of commands joined by `;`, `&&`, `||`, `&` or line
breaks. It puts `rch exec -- ` in front of each build that can go to a worker and
changes nothing else in the line. Four kinds of lines run as they are:

- Lines with a heredoc, a subshell or group, `$(…)`, backquotes, a loop, `if`,
  `case` or a function. The hook does not follow those.
- Lines that replace `PATH` before the build, since your shell might then not find `rch`.
- Lists that export a variable before the build which RCH does not send along, for
  example `export RUSTFLAGS=-Dwarnings; cargo build`. Write it in front of the build
  instead (`RUSTFLAGS=-Dwarnings cargo build`), and it goes with it. RCH takes care of
  `CARGO_TARGET_DIR`, `TMPDIR`, `RUSTUP_TOOLCHAIN`, Cargo's profile settings and its
  own `RCH_*` variables.
- Lines that set `RCH_SHIM_LOCAL_IDE=1`, which keeps a build on this machine.

This distinction matters when diagnosing a surprising decision. For example,
the following prints the classifier's answer alongside the hook's decision.
The confidence score describes the command match. It says nothing about spare
capacity or the chance of a cache hit.

```bash
rch --json diagnose "cargo test --lib" |
  jq '.data | {classification, threshold, decision, required_runtime}'
```

Quote the whole line to ask about one with a pipe or a redirect, for example
`rch diagnose "cargo check --lib 2>&1 | head -n 20"`. `rch diagnose` and
`rch admit` then answer for the line as the hook reads it, and `hook_runs` in the
JSON of `diagnose` shows what the hook puts in its place. `rch exec` starts one
program and no shell, so it refuses such a quoted line with `RCH-E301`.

### Yarn Berry / Plug'n'Play preparation

Linux workers can prepare Yarn Berry projects using the standard project-local
PnP layout. Set `enableGlobalCache: false` in `.yarnrc.yml`, keep the default
cache, unplugged, virtual and install-state paths, and declare TypeScript as a
dependency of the workspace that runs the check. The worker's Yarn version
must match an authored `packageManager: "yarn@VERSION"` declaration.
Berry configuration probes require Linux descendant supervision, including
when Berry uses the `node-modules` linker; Yarn Classic keeps its existing
preparation path.

```bash
rch exec -- tsc --noEmit --incremental false --composite false
```

This PnP launch accepts literal bare `tsc` arguments with explicit non-emitting,
non-incremental, non-composite settings. Disabling both incremental and
composite output prevents inherited `tsconfig.json` settings from writing
build-info files, including when the compiler exits with an error. It uses
Yarn's dependency binary resolver, so a
package script or global `tsc` cannot replace the prepared compiler. Shell
wrappers, `npx`, Bun, watch/build modes, and emitting overrides are outside this
PnP launch contract.

Qualified workspace checks run from the workspace root or a selected member's
package directory. Member-local Yarn configuration and environment-file
overrides that would change resolution from the prepared root are refused.
Live `portal:` / `link:` dependencies and `pnpIgnorePatterns` are also outside
this initial contract: dependency resolution must stay within the prepared
package graph.

Preparation runs an immutable install. Source-qualified clean-overlay runs
bind workspace preparation to the selected workspace root, record exact
generated loaders, local cache/unplugged files and installation state, and
rehash them before skipping a later install. Ordinary preparation reruns
Yarn's cached immutable install. Committed zero-install loaders and cache files
remain source; `.yarn/releases`, plugins and patches are never admitted as
generated dependency outputs. Global or custom PnP output paths require a
separate ownership contract and are refused.

---

## Why It Works Well

- Transparent hook behavior: agents see normal command semantics.
- 5-tier classification pipeline optimized for very fast non-compilation rejection.
- Daemon-owned worker state and slot accounting.
- Cache-aware worker selection and project affinity.
- Queue + cancellation primitives for overloaded scenarios.
- Deterministic reliability subsystems for convergence, pressure handling, and remediation.
- Unified status surface with posture and remediation hints.

---

## Current Architecture

```text
Agent Shell / Claude Code
        |
        v
PreToolUse Hook -> rch-hook (classify + rewrite) -> rch exec
        |
        v
      rchd (daemon)
      - worker selection
      - queueing and cancellation metadata
      - health, alerts, telemetry, history
      - reliability subsystems (convergence, pressure, triage)
        |
        v
Remote workers (rch-wkr)
      - execute build/test commands
      - manage worker cache
      - report capabilities/health/telemetry
```

The [workspace](Cargo.toml) contains six RCH crates and twelve crates for
the optional RABS compiler sidecar.

| Responsibility | Crates |
|---|---|
| Read hook events, rewrite eligible commands and run the transfer pipeline | [`rch-hook`](rch-hook/src/main.rs), [`rch`](rch/src/main.rs) |
| Schedule builds and execute them on workers | `rchd`, `rch-wkr` |
| Share protocol types, classification rules and telemetry | `rch-common`, `rch-telemetry` |
| Capture compiler actions and derive keys | `rabs-protocol`, `rabs-action`, `rabs-key` |
| Store objects and publication records, isolate execution | [`rabs-cas`](rabs-cas/src/metadata_store.rs), `rabs-sandbox` |
| Wrap compiler invocations and provide native Cargo clients | [`rabs-wrap`](rabs-wrap/src/main.rs), [`rabs-cli`](rabs-cli/src/cargo_subcommand.rs) |
| Schedule actions, replay traces and integrate the runtime | `rabs-scheduler`, `rabs-replay`, `rabs-asupersync` |
| Coordinate compiler reuse and run sidecar operations on workers | [`rabsd`](rabsd/src/coord/live.rs), `rabs-wkr` |

### Following one Cargo command

Suppose two agents run `cargo test --lib` in the same project a minute apart.
Several different mechanisms can save work on the second invocation.

1. **The shell keeps its job.** For a supported Bash hook event the frontend
   returns a rewritten command using `rch exec`. It copies the other tool input
   fields, including the caller's timeout. The shell still owns the supported
   output redirection and the caller sees the command's exit status.
2. **The daemon places the work.** `rchd` can prefer the worker that just ran
   the first test. If its slots are occupied, the second build can queue or
   use another eligible worker according to the request.
3. **The transfer reuses files.** On the ordinary Unix path, rsync updates a
   worker mirror. A sibling crate referenced by a path dependency may be part
   of the upload even though the command started in just one repository.
4. **Cargo decides what is fresh.** A reusable worker target directory lets
   Cargo check its existing fingerprints. If Cargo does invoke `rustc`, an
   opt-in RABS wrapper can separately check for an eligible dependency result.
5. **The caller gets the result for this invocation.** The command's artifact
   policy determines what comes back. The test process can still fail after
   every dependency was reused. An old binary on the caller cannot prove
   that a requested output arrived. C and C++ builds return whole folders such
   as `bin/` and `out/`. A file there that you edit during the build keeps
   your edit, unless the build changed that file too.

These decisions have different scopes. A warm source mirror saves transfer
work. A warm Cargo target can avoid invoking a compiler. A served RABS result
can save a compiler invocation even with a fresh target. None of those
observations establishes that a test passed.

Operators manage the lifetime of ordinary worker source mirrors. A project
can remain on a worker after its target cache expires or its dispatcher
checkout disappears. See [Source mirror retention](docs/guides/configuration.md#source-mirror-retention)
for the separate staging policy and read-only inventory commands.

### How the daemon chooses a worker

The [selector](rchd/src/selection.rs) checks eligibility before it scores
workers. For example, a worker outside a requested set, one lacking a
required tool, or one without the necessary slots cannot win by having a
fast CPU. An eligible project affinity pin can settle the choice before the
general ranking step.

The default `balanced` strategy combines speed, available slots, health,
estimated cache warmth, network quality and configured priority. For a
worker with nonzero effective capacity, the slot component before weighting is

```text
u = min(used slots / effective total slots, 1)
slot contribution = (1 - u) × (1 - u / 2)
```

An idle eight-slot worker contributes `1` on this dimension. With four slots
busy it contributes `0.375`. With six busy it contributes `0.15625`. A
four-slot request would already have excluded that last worker. The score
helps distribute smaller requests among the remaining choices. The selector
also applies penalties for conditions such as a recovering circuit or
admission pressure, then adds a weighted disk-headroom term.

Cache warmth is an estimate based on recent activity for a **worker and
project pair**. A build gets full recency credit for the first hour. Credit
falls linearly to 0.5 at six hours and 0.2 at 24 hours, then decays
exponentially. For tests, the tracker takes the larger of recent test
warmth and 40% of build warmth. Balanced scoring multiplies that estimate by
1.5 and caps it at 1. This gives a worker that has already compiled the test
harness an advantage over one that has only built the library.

To investigate a particular choice, inspect the simulated candidates. Start
with exclusions before adjusting the ranking weights.

```bash
rch --json diagnose "cargo test --lib" |
  jq '.data.worker_selection.inventory[]? | {worker_id, outcome, reason_codes, reason}'
```

Use the [placement controls](#placement-controls) to repeat a measurement on
the same worker. A worker selection preview cannot reserve capacity for a
later command.

---

## Reliability Model (Operational)

RCH now includes a deterministic reliability stack for multi-repo and multi-worker stability:

- **Path-dependency closure planning**: builds can include required repository closure rather than a single root.
- **Canonical topology enforcement**: worker/project roots are normalized around `/data/projects` and `/dp` conventions.
- **Repo convergence service**: tracks worker drift vs required repos and can repair drift.
- **Disk pressure resilience**: pressure scoring, admission control, safe reclaim with active-build protection.
- **Process triage/remediation**: bounded TERM/KILL escalation with audit trail.
- **Cancellation orchestration**: deterministic cancellation metadata and worker health integration.
- **Unified posture/reporting**: status output includes posture, convergence state, pressure, and actionable remediation hints.

### Why a worker with free space can decline a build

The daemon chooses a worker using the information available at selection
time. On a supervised build the worker also checks resources just before
launch. Two dispatchers can see the same free space. If both spent it,
one build could fill the disk while the other was linking.

The [worker reservation ledger](rch-wkr/src/disk_supervisor/ledger.rs)
serializes admission. For each filesystem involved, the worker adds the
requested growth budget to the budgets already reserved on that device.
It then adds the largest applicable free-space floor once. Every device
must have at least that much available, and CPU admission must pass too.

For example, suppose a worker has 54 GiB free on one filesystem. A running
build has reserved 22 GiB there, the next request needs 25 GiB and the
larger of their two floors is 8 GiB. The worker needs 55 GiB available to
admit both. A different filesystem with room to spare cannot cover the
shortfall. Waiting for the first reservation to end can be enough.

On Unix, a current worker can report these reservations to the daemon before
source upload. The daemon can then choose a different worker or queue the
request. New reservations can arrive during upload, so the worker checks
again at launch. Older workers still support the daemon's local accounting.

`RCH-E330` can describe either an admission refusal or a limit reached
during execution. To consider another worker after a disk refusal, RCH
requires evidence that the command never started and that disk growth was
zero. It also checks ownership and release of the first attempt. The error
number alone is insufficient grounds to resubmit.

### When a retry is safe

The important question after an interruption is whether the original command
could have started. Consider a test that writes a report or updates a fixture.
Losing the connection after launch tells you nothing about those side effects.

| What the caller observes | What to do |
|---|---|
| An ordinary best-effort hook cannot offload before launch | Allow the local command when policy permits it. |
| A strict request reports a transient prelaunch refusal | Back off. Check the full attempt history and the retry budget before resubmitting. |
| RCH rejects the command form (`RCH-E301`) | Check the original arguments with `rch diagnose`. Use direct Cargo arguments for a build. |
| Cargo ran and returned `101` | Inspect the compilation or test diagnostics. The remote failure is the command's result. |
| Required outputs could not be collected (exit `102`) | Check the delivery error and the recorded job. A successful compiler exit alone cannot establish delivery. |
| A durable job loses contact after launch | Use `rch jobs` and the original wrapper ID to [attach or recover](#same-identity-job-recovery) before considering a new submission. |

For automation, start with the `rch --json exec` receipt. With outcome
`completed`, keep the program's result even for 102, 103 or 120. With
`collection_error`, preserve `payload_exit_code` and check for pending
delivery on the original job. A `synced` receipt covers source transfer
only. After a deadline, cancellation, or missing or conflicting evidence,
inspect the same wrapper. A null start flag leaves execution uncertain.

Run `rch --schema exec` for the receipt and invocation-error formats. For
example, `rch --json --quiet exec --require-remote -- printf hello` exits 1
without running `printf`. Its stdout contains a single receipt.

```json
{
  "api_version": "1.0",
  "command": "printf hello",
  "outcome": "refused",
  "location": "local",
  "fallback_reason": "non-compilation command",
  "error_code": "RCH-E301",
  "refusal": {
    "schema_version": 1,
    "source": "classification",
    "disposition": "permanent",
    "incident_code": null,
    "local_wrapper_id": null,
    "command_started": false,
    "evidence_conflict": false,
    "attempts": []
  }
}
```

JSON and TOON use the same fields. Here `local` identifies where RCH
refused fallback. No worker was reserved. The optional `refusal` object
describes the cause as `permanent`, `transient` or `unknown`. Older
receipts may omit the entire object. Treat missing evidence, an unfamiliar
version or `evidence_conflict: true` as uncertainty.

Retry a refusal only if the owner confirms the history is complete,
every attempt was released without starting, the cause was transient,
the original policy allows another attempt and budget remains. A disk
refusal also needs proof of zero growth. A free slot or an absent journal
cannot establish any of these facts.

---

## Installation

### Recommended: Installer

```bash
curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/remote_compilation_helper/main/install.sh?$(date +%s)" | bash -s -- --easy-mode
```

The installer also refreshes the `rch` agent skill in `~/.claude/skills/rch`
and `~/.codex/skills/rch`. It leaves both directories untouched when `jsm`
reports that it manages an installed `rch` skill, or when you pass
`--skip-skill` (or set `RCH_SKIP_SKILL=1`, which suits unattended updaters).
Skipping the skill never affects the binaries, the hook or the daemon.

On a dispatcher with configured workers, online `--easy-mode` also deploys
`rch-wkr` and verifies the fleet. If either step fails, the installer runs
diagnostics and exits 1. The local binaries remain installed. Set
`RCH_SKIP_FLEET_SYNC=1` to manage worker upgrades separately. Offline
installation skips both fleet sync and the online doctor check.

Choose the installation by the job each host performs.

| Host | Installer option | What to check |
|---|---|---|
| Dispatcher | `--local` (default) | `rch` and `rchd` are on the intended path. The hook prefers an executable sibling `rch-hook`. |
| SSH worker | `--worker` | The SSH account can find `rch-wkr`, the selected toolchain and rsync in its non-interactive environment. |
| Host using the optional RABS tools | `--with-rabs` alongside the appropriate mode | The complete matching toolset is available for that Linux GNU target. Installing it alone leaves cache use opt-in. |

Use `bash install.sh --help` from a checkout to see the modes supported by
that installer. `--require-signature` requires Minisign verification for
downloaded release archives. See the [security model](#security-model) for
the distinction between the installer script and the packages it downloads.

#### Check what the shell and hook will run

On the dispatcher, compare the version and build identity of the installed
programs. A shell may find an executable in a different directory from the
one configured in an agent's hook.

```bash
command -v rch rch-hook rchd
rch --version
rch-hook --version
rchd --version
```

On the worker, check `command -v rch-wkr` and `rch-wkr --version` from the
SSH account. A dispatcher install normally includes `rch-wkr` for fleet
deployment too. That copy tells you what the dispatcher can deploy. The
worker's version tells you what it can execute.

The installer checks the selected core files before replacing binaries.
Each must be a nonempty, readable, executable regular file. An archive
without `rch-hook` cannot leave an installed frontend paired with a
different CLI. A worker-only install checks `rch-wkr` independently.
The optional Linux GNU toolset uses `rabs-install` to probe a staged
generation before activating it. `RCH_RABS_INSTALL_DIR` lets the worker
account keep that generation in a separate bin directory.

#### Check which daemon is serving builds

The shell resolves `rchd --version` from disk. A running process can still
serve the previous version over the socket. Compare the client, the binary
on disk and the process that answered the status request.

```bash
rch --version
rchd --version
rch status --json | jq -e 'select(.success) | .data.daemon |
  {version: .daemon.version, pid: .daemon.pid, admission_closed: .admission.admission_closed}'
```

An `admission_closed` value of `null` leaves admission unknown. For example,
a 2.1.43 client can read a 2.1.34 daemon's version and PID but cannot prove
ownership of its restart barrier. On a user-managed dispatcher, the local
easy-mode installer stages the incoming daemon and keeps the existing
client available to drain the running one. The incoming client then checks
that the replacement accepts work. See the [restart runbook](docs/runbooks/daemon-restart.md#after-rch-upgrade)
for the order of operations and how to handle a timeout.

If `rch status --json` fails, check `error.context.socket_path` and
`error.context.socket_state`. A missing socket (`RCH-E502`) and a refused
connection (`RCH-E500`) both warrant checking `rch daemon logs`. Confirm
the socket path and use `rch daemon start` if the daemon has stopped.

### From Source

For a dispatcher and its workers, build from the workspace root with the
toolchain in [`rust-toolchain.toml`](rust-toolchain.toml). The three commands
below mirror the profile split in the [core packaging recipe](packaging/dsr-split-profile.toml).
Run the worker build on a host targeting the worker's OS and architecture.

```bash
cargo build --locked --profile wrapper-release -p rch --bin rch
cargo build --locked --profile hook-release -p rch-hook --bin rch-hook
cargo build --locked --profile daemon-release -p rchd -p rch-wkr --bin rchd --bin rch-wkr
```

With Cargo's default target directory, look for `rch` under
`target/wrapper-release/`, `rch-hook` under `target/hook-release/` and the daemon and worker under
`target/daemon-release/`. Put the dispatcher frontends side by side. Separate
Cargo invocations keep the full CLI's UI dependencies out of the synchronous
frontend. The wrapper profile favors small binaries and allows panic
unwinding for containment. The daemon profile favors sustained throughput
and retains symbols for diagnosing failures.

The generic `--release` profile aborts on panic. Use the split profiles
above for deployment so the frontend can contain failures.

### Source Build Note

If a binary download falls back to a source build and Cargo or rustc is
missing, the installer uses an existing Rustup to install nightly. Without
Rustup, it downloads the [native Rustup installer](https://rust-lang.github.io/rustup/installation/other.html)
and checks its SHA-256 against the platform digest pinned in `install.sh`.
Failed verification or toolchain installation stops the fallback before
cloning. Explicit `--from-source` builds require an existing toolchain.

**Workspace sources.** Cargo needs registry access and the pinned Git
revision of Asupersync unless those inputs are already cached. The
`[patch.crates-io]` entries in [`Cargo.toml`](Cargo.toml) keep the runtime,
kernel, evidence and decision crates on one source identity. `--locked`
checks the dependency resolution against `Cargo.lock`. It still permits
Cargo to fetch missing sources.

**Terminal UI and output libraries.**

FrankenTUI (`ftui-*`), `rich_rust` and TOON (`tru`) resolve from crates.io.
Cargo fetches the pinned runtime sources separately from Git. A clean
checkout needs no sibling repositories.

### rsync Requirement (macOS note)

RCH moves source and artifacts with `rsync` over SSH and works best with
**rsync 3.2 or newer** (`--info=progress2` progress, zstd compression,
`--append-verify` resumes). On Linux the distro rsync qualifies.

On **macOS**, the stock `/usr/bin/rsync` is *openrsync* (macOS 15+) or Apple's
rsync 2.6.9 (older releases); neither accepts rsync 3.x flags. RCH handles this
automatically: it probes `rsync --version`, prefers a Homebrew/MacPorts rsync
(`/opt/homebrew/bin/rsync`, `/usr/local/bin/rsync`, `/opt/local/bin/rsync`)
even when it is not first on `PATH`, and otherwise drives the stock binary with
a compatible flag set (`--progress --stats -vv`, zlib instead of zstd, and the
zero-build-output detector fails open). For full-speed transfers:

```bash
brew install rsync
```

`rch doctor` reports which binary and flavour RCH resolved. To pin one
explicitly, set `[transfer] rsync_bin = "/path/to/rsync"` or export
`RCH_RSYNC_BIN`.

---

## First-Time Setup

### Fastest Path

```bash
rch init
```

`rch init` can guide:

1. Worker discovery from SSH config/aliases
2. Worker probing and selection
3. `rch-wkr` deployment
4. Toolchain synchronization
5. Daemon startup
6. Hook installation
7. Validation build

Run `rch workers discover` to review hosts from SSH config and shell aliases.
`rch workers discover --add` asks about each host. Add `--probe` to check
the selected hosts over SSH and set their slots from the detected CPU count.
The batch is saved only after all selected probes succeed. A nonstandard
SSH port cannot be stored in a worker entry.

```bash
# Import all discovered hosts after reviewing the list.
rch workers discover --add --yes

# Or probe and add one host with the current username and default SSH key.
RCH_INIT_HOST=builder.example rch workers init --yes
```

Imports preserve existing worker IDs and hosts, including disabled entries.
`rch init --yes` uses only the configured fleet. On a new installation,
add an enabled worker before running unattended setup.

### Manual Path

```bash
# 1) configure workers
mkdir -p ~/.config/rch
cat > ~/.config/rch/workers.toml << 'TOML'
[[workers]]
id = "css"
host = "203.0.113.20"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 32
priority = 100
TOML

# 2) start daemon
rch daemon start

# 3) verify workers
rch workers probe --all

# 4) install hook
rch hook install

# 5) check posture
rch check
rch status --workers --jobs
```

Installations that include `rch-hook` use that small synchronous executable for
PreToolUse. It shares the CLI's classifier, project configuration, configured
job rules, and strict remote policy. To inspect a decision without running
the build, pipe a Bash event to `rch-hook` or to `rch` without arguments.

```bash
printf '%s\n' '{"tool_name":"Bash","tool_input":{"command":"cargo build","timeout":600000}}' | rch-hook
```

With default settings, `hookSpecificOutput.updatedInput` contains
`"command":"rch exec -- cargo build"` and the original timeout. Empty stdout
leaves the command unchanged. Use `rch hook test` for the built-in sample.

Running `rch hook install` upgrades ordinary legacy `rch` hook entries while
preserving custom arguments and other tools' hooks. An installation without an
executable sibling `rch-hook` continues to use `rch`.

Use `rch hook install --dry-run` to preview a Claude Code edit. On a fresh
account, `rch hook install` can create the settings directory. The agent
command `rch agents install-hook claude-code` skips a missing `~/.claude`
directory. It exits 0 with a warning in that case. In JSON and TOON,
`data.result` starts with `NotApplicable`. Use `rch hook status` to
confirm which executable is registered.

The installer and daemon preserve other handlers and permissions. Inspect
malformed files, duplicate keys and multiple RCH registrations before
retrying. If the installed CLI lacks the preview command, the installer
skips the hook step with a warning. Run `rch hook install` after upgrading.
Use `RCH_NO_HOOK=1` to skip this installer step.

For Codex CLI, run `rch agents install-hook codex --dry-run`, then
`rch agents install-hook codex`. RCH reads both `config.toml` and `hooks.json`
under an absolute `CODEX_HOME` or the default `~/.codex`. It registers a Bash
`PreToolUse` command, migrates an unambiguous old `pre_tool_use` entry and
leaves project and managed settings alone. Codex CLI 0.179.0 and 0.180.0
ignore the scalar form. `rch agents status codex` checks user settings only.
**Configured (trust unverified)** means you still need to check the command,
its source, and its enablement in [Codex `/hooks`](https://learn.chatgpt.com/docs/hooks)
from the intended project. RCH never approves the hook on your behalf.

If Claude Code, Codex or Gemini settings contain duplicate RCH commands,
installation and removal stop with `RCH-E004`. Review the registrations and
keep one before retrying. Dry runs use the same checks. Invalid Codex TOML
returns `RCH-E003`. These errors omit the file contents.

Run `rch agents status codex --verify` in that project to ask Codex CLI
0.179.0 or 0.180.0 which user hooks it sees. This starts one local
[app-server](https://learn.chatgpt.com/docs/app-server) session with a
two-second budget and a 256 KiB reply limit. RCH does not run or approve
the hook. Codex may initialize its own local state and logs at startup.
With `--json` or `--format=toon`, `data.verification.client_version` identifies
the client that answered. `data.verification.matched_count` is zero
when the client found no matching command and null when discovery is unknown,
including on timeout or an unsupported version. Each match reports its
source, scope, enablement and authorization separately. Even an enabled,
trusted hook has unknown execution until you observe it run.

Omit `--verify` to skip the client check. Ordinary status and `agents list`
look for executables and settings without launching agents, so the version
can be null. Before editing hooks, check `rch --json agents list --all`.
Each entry in `data.agents` reports `can_install_hook`. RCH can detect
Cursor, Windsurf, Aider and Cline, but cannot edit their hooks. Requests
to install or remove hooks for these agents return `RCH-E004`.

For Gemini CLI, preview with `rch agents install-hook gemini --dry-run`,
then run `rch agents install-hook gemini`. RCH uses the Gemini CLI 0.49.0
[`BeforeTool` format](https://geminicli.com/docs/hooks/reference/#beforetool)
for `run_shell_command` in `~/.gemini/settings.json`. An absolute
`GEMINI_CLI_HOME` replaces `~`. An unambiguous old RCH `pre_tool_use`
entry can be migrated. Check the command and its enablement in Gemini
`/hooks` before relying on it. `rch agents status gemini` reports local
settings. RCH cannot verify Gemini discovery or execution.

Dispatcher source installs build `rch` with `wrapper-release` and `rch-hook`
with `hook-release`. Both allow panic unwinding. Separate Cargo invocations
keep the CLI's UI features out of the lean frontend. The core DSR archive recipe is
[`packaging/dsr-split-profile.toml`](packaging/dsr-split-profile.toml); it packages
`rch`, `rch-hook`, `rchd`, and `rch-wkr` from their respective profiles.

An older `rch update` executable only installs the three binaries it already
knows. To adopt `rch-hook` from such an installation, use the current installer
or install the separately built sibling once, then run `rch hook install`.
The updated updater includes the frontend in installation, backup, rollback,
and version checks; daemon hook self-healing also upgrades ordinary legacy
registrations when the sibling frontend is present.

---

## Command Surface

Global flags:

```bash
-v, --verbose
-q, --quiet
-j, --json
-F, --format json|toon
--color auto|always|never
--no-color
--schema
--help-json
--robot-triage
```

### Core Operations

```bash
rch daemon start|stop|restart|status|logs|reload
rch workers list|capabilities|probe|benchmark|compare|drain|enable|disable
rch workers init|discover|setup|deploy-binary|sync-toolchain
rch status [--workers] [--jobs]
rch check
rch queue [--watch|--follow]
rch cancel <id> | --all
rch footprints show|forget <PROJECT> [--command COMMAND]
rch gc [--root DIR]... [--workers <id>...]      # PREVIEW stale rch runtime dirs
rch gc --apply [--root DIR]...                  # ...and actually collect them
rch gc --scratch [--apply]                      # include idle build temp folders (.rch-tmp)
rch cache warm|status [--workers <id>...]       # remote source/target caches
rch cache clean [--older 24h] [--base DIR]... [--execute]  # preview local staging cleanup by default
rch rabs gc plan|run|history [--cas-root DIR] [--mode normal|emergency]
rch rabs backup create|status|verify|inspect --dir DIR
rch rabs worker|doctor|inventory
rch rabs worker reconcile <WORKER>
```

`rch cache clean` always includes `transfer.remote_base`. Each `--base` adds
another directory. If configuration loading fails, both the preview and
`--execute` stop before scanning any directory.

The `Commands` line of `rch status` says how many of this machine's `rch exec`
commands from the last 24 hours got their result from a worker, and what became
of the others. Unlike `Builds`, which counts every attempt on a worker, it
counts each command once, also when it never got a worker or its client was
killed. Commands that were cancelled, or stopped while they waited for a worker,
are listed but do not lower the percentage. A command whose worker had a full
disk, lacked a tool or library, or killed the compiler ended without a result,
whatever its exit code. `rch status --json` has the same counts under
`data.commands`. While the daemon does not answer, the line itself is in
`error.context.commands_24h`. Commands that run here because of the
configuration are not counted.

`rch status --json` reports test command outcomes under `data.daemon.test_stats`.
Check `scope` for the reporting window. When failures are present, new daemons
group nonzero exits in `failures_by_reason` using evidence from the worker or
test harness. The counts sum to `failed_runs`. A generic failure is `failed`,
while a row with missing or inconsistent evidence is `unknown`. Older daemons
omit the breakdown.

For test commands that returned a worker refusal, `worker_refusals_by_code`
breaks down the `worker_refused` count by RCH code. Missing or unrecognized
codes count as `unknown`. Older daemons and reports without worker refusals
omit this field. `rch status` shows up to three of the most common codes.
To see all counts, run

```bash
rch status --json | jq '.data.daemon.test_stats.worker_refusals_by_code'
```

RCH reports the confirmed command exit before collecting
artifacts. A successful test command can therefore have a passing row even
when `rch exec` later exits 102 because delivery failed. A telemetry error
produces a warning and leaves the command result intact. Admission refusals
before execution have no test row.
Use `rch --json status --remediation` to investigate those incidents.

For maintenance, `rch workers drain <id>` refuses every new job, including
jobs that name the worker. To reserve a worker for a measurement, use
`rch workers drain <id> --allow-pinned`. Wait for existing jobs to finish,
then use `rch exec --worker <id> -- cargo test`. The flag overrides inherited
worker preferences. With `RCH_WORKER=<id>`, the combined environment and
project preferences must name just that worker.
Automatic placement and multi-worker lists skip that worker, even when a
retry has only one candidate left. The usual health, slot and disk checks
still apply. Use an up-to-date `rch` client for measurements. Older clients
can send the same pin twice, which the daemon treats as a list.

Use `rch self-test --load --worker <id> --dry-run --json` to check the plan.
A worker reserved with `--allow-pinned` counts as one diagnostic target when
you name it. A full drain leaves zero targets for that pin. Omit `--dry-run`
to probe scheduling and slot release with `rustc --version`. A pinned run
cannot measure how the scheduler distributes work across the fleet. Use
`rch self-test --load --all` for that check. It skips reserved workers.

`rch status --workers`, `rch -v queue` and the TUI label reserved workers
`pinned only` (`pinned_only` in worker status JSON). In `rch queue --json`,
`workers_pinned_only` counts the reserved workers included in
`workers_blocked`. Their idle slots are unavailable for automatic placement.
An entirely reserved fleet shows `local_only` in `rch status`. To check a
specific command, run `RCH_WORKER=<id> rch diagnose --dry-run "cargo test"`.
A successful preview for that single worker can show `remote_ready` even
when the automatic pool has no slots.
The restriction survives daemon restarts. Run `rch workers enable <id>`
to restore automatic placement. Clear all pinned-only drains before
downgrading the daemon. While any are active the administrative state uses
schema v2, which older daemons refuse to load.

`rch fleet deploy --drain-first` stops before draining any targets if one
reports `pinned_only`. To take that worker down for maintenance, use a full
drain first. The deploy leaves already drained or disabled workers on hold.
For scripted maintenance, check that `rch fleet drain --json` reports
`data.idle_confirmed` as true. A drain acknowledgement alone can arrive
while jobs are still running.

For `rch rabs gc`, `--mode` applies to `plan` and `run`. Use `history --limit N`
to read the latest N receipts across both modes (default 50, maximum 1,000).
The [store inspection guide](#inspecting-a-rabs-store) shows how to select
the right store and interpret the counts.

Use a dedicated staging directory outside the shared RCH cache. Cleanup
preserves `~/.cache/rch`, `~/Library/Caches/rch`, the configured XDG cache
for RCH and RABS state. The latter includes the CAS and prepared operations.
Use `rch gc` to preview managed build targets before applying a fleet cleanup.

On Linux, check each worker's `gates.open_descriptors` in the JSON preview.
If it is false, RCH could not verify which files are open. Use
`rch gc --dry-run --verbose` or `gates.open_descriptor_blockers` in JSON
to see which PIDs and process names the worker could report. A successful
`lsof` listing can omit other users' builds. Check the worker's
[process reader](docs/runbooks/worker-recovery.md#abandoned-gc-claims-on-non-root-linux-workers)
before retrying. Scheduled and manual GC keep per-job, per-PID, legacy,
pooled and Cargo cache directories when either liveness check is unavailable.
The process reader also protects local staging and upload scratch.

Builds keep their temporary files in `.rch-tmp` inside the worker's copy of the
project. An upload clears idle entries there. For projects that are no longer
built, the daemon's [worker target sweep](docs/guides/configuration.md#remediationpooled_target--worker-target-sweep)
does it, if you turn it on: for at most two minutes per worker and cycle, and at
most once an hour for each folder. `rch gc --scratch`
lists what is idle on updated Linux workers, and `rch gc --scratch --apply`
removes it at once, together with everything else the preview shows. An entry
stays if anything in it changed within 24 hours, if a process uses it, or if it
holds a `.git` or a keep marker. A `.sbh-protect` on the project or above it
keeps the whole folder.

A test can leave something mounted in its build's folder. On a Linux worker no
cleanup goes into such a mount: it keeps the folder and names the mount, until
the worker reboots or someone unmounts it. `rch gc` lists such a target as `left
out`, with the mount point after `mounted:`. For targets behind a mount it prints
one line per mount, with `behind:`. That one can also be a disk of the worker's
own, which should stay and belongs in `gc_extra_roots`.

**macOS has no such protection.** RCH cannot see mounts there, so deleting a
build's folder can also empty a disk image or network share that a test left
mounted in it.

The folder of an isolated build is RCH's own. On Linux, when RCH deletes that one
after the build, it unmounts what the build left there first. If it cannot, it
deletes nothing, and the message names the mount and says what to do: end what
still uses it, or reboot the worker. Then run `rch jobs recover JOB`. Where RCH
does not log in as root, it can unmount only its own FUSE mounts. If a worker
shows the same disk at two paths, a mount can remain at the other path. Deleting
then stops with `Device or resource busy`, and the worker needs a reboot too.

Do not simply run `umount` on what a test left. Below a shared mount, which is
the default with systemd, the kernel repeats an unmount on the worker's own
mounts. After a test's `mount --rbind /dev`, that takes away the worker's
`/dev/mqueue`. Run `mount --make-rprivate` on the outermost mount in the folder
first, then `umount -R` on the same path. Repeat both for any other mount in the
folder. If the worker's `/proc/self/mountinfo` lists one of these paths twice,
reboot the worker instead.

On an updated Unix worker, `rch-wkr cleanup [--max-age-hours 168] PATH...`
collects the named absolute target or Cargo cache directories immediately
after checking age, active use, retention and ownership. Each per-job target
needs at least one idle hour. Shared targets and Cargo caches need at least
24 hours. An invalid path or shorter window rejects the batch. Retire any
scheduled bare `rch-wkr cleanup` calls before upgrading. Older workers can
sweep unrelated user state there, and updated workers require explicit paths.

On macOS, daemon autostarts defer to a registered `com.rch.daemon` launchd
service without restarting its running process. The managed daemon waits if
another daemon still owns its socket. A private daemon bypasses this service
discovery when given both a nondefault socket and an explicit workers
configuration; a custom socket alone cannot be delegated to the shared service.

Fleet GC reports progress on stderr as workers finish. Each worker has a
15-minute budget shared across connections, scanned roots, and collection
batches; set `rch gc --worker-timeout=120` for a shorter budget. A timeout makes
the command exit nonzero while preserving completed workers' results. JSON/TOON
output contains one final response with those results and the error.

On timeout, GC terminates its foreground SSH process and allows two additional
seconds to reap it; cleanup failures are reported. This does not confirm whether
a remote collection batch finished: an interrupted `--apply` batch is reported
as having an unknown outcome, alongside confirmed earlier batches. The default
invocation remains a preview.

`rch cache status` also scans workers concurrently, with one 15-minute deadline
and a 10 MiB output budget per worker across all roots. Set
`rch cache status --worker-timeout=120` to shorten the deadline. Completed
workers and roots remain in the report if another scan fails; a timeout exits
nonzero, with one final JSON/TOON error response retaining those results.

#### Measuring state left in project mirrors

When a project starts excluding a directory from sync, an older copy can
remain on the worker. To inspect common cases on Linux, run
`rch workers stale-mirror-state builder-1` or
`rch workers stale-mirror-state --all --json`. The command is read-only.
Each worker needs an `rch-wkr` that supports `cache-inventory mirror-state`.
An unsupported worker, failed scan or timeout exits nonzero and keeps the
other workers' results. The default SSH deadline is 150 seconds per worker.
Use `--worker-timeout=60` for a shorter wait.

The report lists `.ntm`, `.beads-recovery` and `.mtdt` immediately inside
each project under the configured canonical root, largest first per worker.
An off-root project uses its mapped worker staging root. Sizes count
allocated blocks, counting hard links once within each tree. The scan skips
symlink targets and retained job siblings. Age in days uses the newest
content or metadata change in the tree and the worker's clock. JSON and TOON
include both Unix timestamps.

The markers show `.git` at the project and `.sbh-protect` at the scan root,
project or measured directory. A directory can contain active work or saved
outputs even when both markers are absent. Check the project's current sync
rules and ownership before interpreting a size as reclaimable space.

Windows cache status and GC inspect the same `C:/rch` base as the tar transport,
plus the worker's resolved Cargo cache root. Every Windows directory remains
kept until native process/handle ownership checks are available; `--apply`
reports an explicit refusal. See [Windows cache inventory](docs/runbooks/worker-recovery.md#inspecting-windows-build-and-cargo-caches)
for additional roots and incomplete-scan behavior.

#### Reading a partial Windows inventory

Suppose a worker stores builds under `C:/rch` and has a second cache on
`D:/extra`. Each root gets its own read-only scan. The first scan also
measures the worker's temporary Cargo caches. If the second scan fails,
`rch gc` and `rch cache status` keep the first scan's measurements and
discard any rows the interrupted scan printed. A directory can grow while
the helper is walking it, so even a complete measurement describes one
observation of the tree.

Look at the per-worker fields together. `scanned_roots` records what the
helper examined, including any skipped roots. `failed_root` identifies
where enumeration stopped. `partial` on the fleet report warns that some
results are missing. A worker can have `ok: false` and still report useful
directories. When no scan completed, an empty list tells you nothing
about free space.

With `--json`, `rch gc` sends progress to stderr as each worker finishes.
It writes one fleet report to stdout after collecting the worker results.
If the progress log fills up, the command can still deliver that report
through a separate pipe. A failure to write the report itself returns a
nonzero exit. Keep stderr separate from the JSON stream and check both the
exit status and the worker results before using a partial inventory.

This Bash example keeps the command's exit status and prints the evidence
needed to decide whether to retry the scan or check the worker installation.

```bash
set -o pipefail
rch --json gc --dry-run --workers wsurf --root 'D:/extra' |
  jq -e '.data.workers[] |
    {id, ok, timed_out, failed_root, inventory_upgrade_required,
     scanned_roots, measured: [.dirs[]? | {path, kb, verdict}]}'
```

If `inventory_upgrade_required` is true, the dispatcher reached the Windows
shell but could not verify the native inventory helper. Check the binary
used by the worker login with `rch-wkr cache-inventory probe`. The expected
reply is `rch-wkr cache-inventory v1`. A timeout still takes precedence in
the fleet error, so check the individual worker reports even when the
command returns `RCH-E104`. If every selected worker is Windows and
enumeration succeeds, `--apply` reports `RCH-E215`. The measurements remain
available, and every directory stays in place.

#### Measuring rustup toolchains on workers

Workers never remove a rustup toolchain, so old ones accumulate.
`rch workers toolchains builder-1` or `rch workers toolchains --all --json`
lists each Linux worker's toolchains with their size, and marks each one
`keep` or `prunable` with a reason. The command is read-only and has no way
to remove anything. It needs no `rch-wkr` support.

A toolchain is kept when any of these hold:

- it is a floating channel (`stable`, `beta`, `nightly`);
- it is the worker's rustup default, or a rustup directory override names it;
- it is this dispatcher's exact release of a floating channel;
- a `rust-toolchain` or `rust-toolchain.toml` file pins it, under this
  dispatcher's canonical root or in the worker's project mirror;
- it is linked, or not built for the worker's host;
- a build used it in the last 14 days. Use `--used-within-days` to change
  the window.

A build's last use is when it last read the toolchain's `libstd` or
`libcore`. Running `rustc` does not count, because the capability probe runs
every toolchain's `rustc -vV`. A volume mounted `noatime`, unknown mount
options or an incomplete pin search keep every toolchain. Other dispatchers'
releases are protected only through recent use.

#### Capability refreshes

Capability refreshes skip duplicate requests for a worker while its probe is
running. Workers reuse verified Rustup inventory across requests and invalidate
entries when installed toolchains or component metadata change. Inventory runs
in bounded batches; unfinished or failed entries appear in `probe_warnings`,
and their component capabilities remain unavailable until verified. Disk, load,
and project-topology observations are collected again for each request.

### Hook + Agent Integration

```bash
rch hook install|uninstall|status|test
rch shim install|status|uninstall      # cargo shim: offload builds started by scripts/Makefiles, not just hooked tool calls
rch agents list|status|install-hook|uninstall-hook
rch diagnose "cargo build --release"
rch admit "cargo build --release"      # read-only preflight: offload / local / queue / defer verdict
rch admit --job --require-tool clang -- ./run_shards.sh   # same, for a job-mode admission
rch why miss|refusal                   # RABS: explain a cache-key miss diff or an index refusal code
rch exec -- cargo build --release
rch --robot-triage --json
rch capabilities --json
rch robot-docs guide
```

RABS offers an experimental, opt-in worker-local dependency cache through
`cargo rabs --rabs-remote check`. See the [setup and measured validation
boundaries](docs/rabs-rch-worker-cache.md) before enabling it. Correct cache
serving has passed real Cargo/SSH tests. Four native Linux scenarios also passed
real compiler execution, replay, delivered binaries, and persistent worker/SDK
reuse over authenticated loopback TLS. Practical acceleration remains under
qualification; the measured whole-project warm run was slower than ordinary RCH.

A configured shared canonical coordinator is also available through
`cargo rabs --rabs-canonical-remote PROFILE.json -- build --workspace`.
This explicit route uploads captured inputs over pinned mutual TLS, runs Cargo
at the coordinator, shares eligible dependency compilations across clients and
returns verified build artifacts to a fresh private destination. Reusable
profiles support Rustup toolchain selection and a separate output root. See
[remote Cargo profiles and command support](docs/rabs-canonical-cargo.md#submit-through-cargo-with-a-reusable-remote-profile)
for setup, supported commands and the current qualification limits.

The `rabs-cli` crate provides a native Rust `cargo-rabs` executable for Cargo's
standard `cargo rabs` subcommand. It supports local cache preparation, strict
or attach-only daemon setup, RCH dispatch, canonical profiles and retained-result
recovery through the existing native owners. See the [native Cargo subcommand
installation and usage](docs/rabs-canonical-cargo.md#native-cargo-subcommand).

The `cargo rabs` examples below assume that Cargo finds the **native**
`cargo-rabs` on `PATH`, as installed by `install.sh --with-rabs`.
Check `command -v cargo-rabs` on the submitting
machine when a flag is missing. The worker has its own executable search
path and does not inherit the dispatcher's installation.

The native Rust `rabs-cargo` entry point accepts local and shared-coordinator
profiles, including `run` and executing `bench` with closed or captured file
input. For example:

```bash
rabs-cargo --remote PROFILE.json --rabsd /absolute/path/to/rabsd \
  --stdin-file fixtures/request.json -- run --bin application -- --mode batch
```

It uses an explicit captured toolchain, retains one private operation profile,
and hands off once to the native driver. See the [native command's build and
usage instructions](docs/rabs-canonical-cargo.md#native-canonical-cargo-entry-point).

### What a repeated Cargo command can reuse

Suppose two agents check the same Rust library in separate checkouts. A
third agent changes one line and runs the check again. Which work can the
three share? The answer depends on what stayed identical.

| What stayed the same | Where to look | What can be skipped |
|---|---|---|
| An existing target directory still has fresh units | Cargo fingerprints and the `fresh` field of Cargo's JSON artifact messages | Cargo can skip those compiler invocations before a wrapper sees them. |
| A dependency has the same inputs in a different target directory | The worker's RABS dependency decisions | A verified, eligible result can supply the dependency outputs. Cargo still builds the rest of the graph. |
| A canonical command can safely restore a private target | `private_target_state` in `canonical-compilation-started` | Cargo can check freshness against a restored copy. Programs and test bodies still run when requested. |
| A closed check or library build has the same complete inputs | `whole_command_cache` in the same event | A verified hit replays the compilation transcript and delivers the requested library outputs. The driver still captures inputs and asks Cargo to plan the graph. |

#### Try the same check in two checkouts

Start with a [local canonical profile](docs/rabs-canonical-cargo.md#create-and-run-the-local-profile)
on Linux. Enable [bounded whole-command caching](docs/rabs-canonical-cargo.md#cache-closed-checks-and-library-only-builds)
in that profile. Keep the profile outside the captured sources. Use the same
state directory or persistent service, toolchain, wrapper and runtime epoch
for both copies. These two forms use the same local policy.

```bash
rabs-cargo --local LOCAL.json -- check --lib
cargo rabs --rabs-canonical-local LOCAL.json -- check --lib
```

For the second invocation, point `source_root` at the other checkout. On
an empty store, a cacheable first check reports `miss`. Look for
`canonical-whole-command-cache-published` before expecting a hit. On replay,
compare the action key and manifest object with the publication record.
`cargo_executed: false` describes the compilation step. Cargo's planning
query still establishes which units and build scripts the command selects.
A selected build script or procedural macro makes the command execution-only.
With a shared remote coordinator, the operator controls this policy.

An edit anywhere in the captured source tree changes the whole-command
key, even if the edited file never appears in Rust dep-info. For example,
assembly can include a binary payload directly. The third agent's check
must account for that edit. Unaffected dependencies may still be reusable.
An admitted whole-command miss starts with an empty target so its result
contains only outputs from that invocation.

#### How the store handles a large target tree

Cargo writes many small fingerprint and dependency files alongside its
archives. RABS records one manifest entry per path, including the file
mode and length. Identical contents share a logical object. Each path
still counts toward the output limit and receives its own file on delivery.
Read-only and executable copies of the same bytes can coexist.

The [pack writer](rabs-cas/src/pack.rs) sorts members by digest and records
their offsets and lengths. It publishes the pack before registering the
member locations in one database transaction. A reader checks that the
index covers the payload exactly, with no gaps or overlaps. On Linux and
macOS it can then seek to one member, read just that range and verify the
logical digest. A changed file or an over-budget read cannot supply a hit.
An invalid index or digest in a stable copy can quarantine that location.

#### When the compiler installation dominates the first build

A tiny crate can still require a large transfer. In the canonical worker
path, the coordinator can supply a complete compiler installation, including
the sysroot and tools used by the build. Even if the worker has a compiler
with the same version string, RABS needs evidence that its files match.
The [toolchain identity](docs/rabs-worker-delivery.md#send-the-selected-toolchain-with-a-prepared-build)
covers the directory layout, file contents, executable bits and contained
symlink targets. Two installations can report the same Rust version and
have different components.

On a Linux worker with an approved local copy of that SDK, an operator
can populate the durable toolchain cache before starting `rabs-wkr`.
Use an absolute, private cache directory with no active worker holding
its lock. This example budgets 4 GiB for retained toolchains. Allow space
for staging and build outputs separately.

```bash
export RABS_WORKER_TOOLCHAIN_CACHE_DIR=/absolute/private/rabs-toolchains
export RABS_WORKER_TOOLCHAIN_CACHE_BYTES=4294967296
rabs-wkr --warm-toolchain /absolute/path/to/installed/toolchain
```

Keep both settings in the worker's service environment. Compare the
`sha256`, `files` and `bytes` fields of the `worker-toolchain-prewarmed`
receipt with the prepared request's `toolchain_identity`. With negotiated
reuse and a verified match, the worker can acknowledge a sealed dataset
at the initial offer. The coordinator can then skip the SDK payload.
Compilation, output verification and delivery still have their own costs.

| What the worker retains | When it helps | What to measure |
|---|---|---|
| A verified complete SDK | Many builds select the same toolchain across worker restarts | Time to populate the pool, then time and bytes per subsequent request |
| Verified files and partial prefixes | A cold upload is interrupted or two installations share files | Bytes actually resent, verification cost and space consumed by the separate file cache |
| Published action results | A compiler unit repeats with identical verified inputs | Compiler starts, delivered bytes and end-to-end time |

The [file and prefix cache](docs/rabs-worker-delivery.md#recover-sdk-files-and-partial-prefixes-after-an-interrupted-upload)
has its own budget. A resumed upload must still pass the complete dataset
seal. When comparing a worker pool to ordinary RCH, report the first build
on an empty worker and the cost of prewarming alongside warm results.
For example, saving two seconds a build after a one-minute setup pays
back the setup on the thirtieth build, assuming the same SDK stays
resident and the savings hold.

#### How to tell whether caching helps

Time the command from submission through usable output. Record the exit,
diagnostics and artifact digests alongside elapsed time. Keep fresh targets,
warm targets, source edits and branch switches separate. Alternate the order
of ordinary RCH and RABS runs on the same worker and repeat ordinary RCH
against itself to see how much the host varies. Count setup, queueing,
input capture, verification, transfer and delivery in both arms. A compiler
hit saves time only when the work skipped costs more than the extra work
needed to serve it.

The [measured worker-cache example](docs/rabs-rch-worker-cache.md) shows
why this matters. All eight eligible dependencies hit, yet the warm command
took 27.98 seconds against ordinary RCH at 22.75 and 22.80 seconds. That
experiment used fresh Cargo targets. It leaves the speed of a warm edit
loop and the separate canonical whole-command path open to measurement.

#### Reading a paired run

`rabs-replay pair` alternates which command runs first and gives each
invocation its own Cargo target. That makes it useful for studying how
much work a second checkout can reuse. For a developer editing files in
one checkout, also time a loop that retains the target. Cargo can satisfy
an unchanged check there without starting a compiler.

Use `--aa-check` or `--arm-kind aa` to run both commands with the wrapper
disabled. A stock or incumbent comparison requires a nonempty
`--rabs-wrap`. The incumbent label describes the baseline you supply.
It does not launch RCH or establish that a remote build ran. Check the
corresponding build receipt before drawing that conclusion.

Relative `--rabs-socket` paths resolve from the directory where you launch
replay, even if `--workdir` points elsewhere. Set `RCH_TARGET_BASE` to place
the private per-run Cargo targets on a volume with enough space. Replay
places intermediate files and final artifacts in the same private tree for
each arm. Direct Cargo commands reject `--target-dir` and `--build-dir` and
pin `build.build-dir` after any command-line `--config` settings. Arguments
after Cargo's `--` pass through. If you benchmark a script or another launcher,
make sure it preserves the supplied Cargo directory variables.

The report counts the processes it launches separately from the work
those processes request. For example, two candidate invocations can
produce two entries in `tool_seconds.candidate_executed_invocations` and
eight compiler skips in `nested_action_disposition.compiler_skips_proven`.
The former counts command launches. The latter counts terminal decisions
that authorized skipping a compiler after successful delivery.

Use an isolated daemon for this comparison. The
[telemetry window](docs/rabs-rch-worker-cache.md#reading-a-warm-run)
includes every client of that daemon. A missing event can hide a refusal
and overstate the hit rate. The reader checks that the two event lists
together cover the requested sequence interval exactly once. If a probe
fails, a record is malformed, the daemon restarts or the window loses
events, treat the elapsed time as an observation without reliable cache
attribution.

The terminal report shows the ratio of baseline to candidate median time.
In an A/A comparison, that ratio measures noise. In JSON, `arm_kind`
identifies the baseline. The v1 order token `stock-first` means the
baseline ran first, including when you supplied an incumbent.

With `--rabs-socket`, the report also counts speculative actions that
completed or were cancelled during the candidate runs. The count covers
the whole daemon. A refused request adds nothing, and activity between
runs stays out of the total. If the daemon predates
`speculation_provenance_v1` or a sample is incomplete, the report shows
the count as unavailable. A measured zero requires complete observations.

### Worker-local Rust dependency caching

RABS is the optional Asupersync-native Accelerated Build Sidecar. It is
useful when several builds reach the same Linux worker but use separate Cargo
target directories. For example, two branches may use identical versions of
a dependency with the same compiler flags. Sharing an eligible dependency
result can avoid repeating that work while each build keeps its own target
directory, project sources and final outputs.

#### Pick where Cargo should run

| Invocation | Where Cargo runs | What it requests |
|---|---|---|
| `rch exec --require-remote -- cargo check` | An admitted RCH worker | Ordinary remote execution with the caller's configured cache settings |
| `RCH_RABS_WORKER_CACHE=1 rch exec --require-remote -- cargo check` | An admitted RCH worker | Add dependency-cache preparation for a literal Cargo command on Linux |
| `cargo rabs --rabs-remote check` or `rabs-cargo --rch check` | An admitted RCH worker | Require remote placement, request a source-content receipt and enable worker-local preparation |
| `cargo rabs --rabs-no-start --rabs-require-daemon check` | The local Linux machine | Attach to a suitable running daemon or refuse before Cargo starts |
| `cargo rabs --rabs-canonical-remote PROFILE.json -- check` | The coordinator in the profile | Submit captured inputs and collect verified outputs over the canonical transport |

The local daemon controls go before the Cargo arguments. The native frontend
rejects them in combination with `--rabs-remote`. On the RCH path, the
dispatcher reads `RCH_RABS_WORKER_CACHE`. Only the exact value `1` enables
the adapter. The worker resolves its own daemon, wrapper, configuration and
state paths. Pointing a dispatcher variable at a local executable cannot
install that executable on a worker.

Use matching builds of `rch-wkr`, `rabsd` and `rabs-wrap` on the worker.
The [worker setup guide](docs/rabs-rch-worker-cache.md) covers executable
discovery, toolchain selection, opt-outs and preparation timeouts. Separate
workers keep separate stores. Choosing a different worker can turn a likely
hit into a cold build.

For authenticated RABS dependency builds that produce Rust archives
(`rlib`), the worker must offer `durable-result-v1` alongside its measured
archive mode. The coordinator checks the offer during placement and the
selection before uploading inputs. Upgrade workers missing this capability
before routing archives to them. After a disconnect, a worker can deliver
a sealed result for the original request even if it can no longer build
that archive.

The [public action API](rabs-protocol/src/action_contract.rs) checks the
advertised platform and isolation profile when admitting a worker. Request
new admission after a policy change, reconnect or expired snapshot. The
[RABS object stream](rabs-asupersync/src/worker_transport/object_mux.rs)
uses its own `rabs-object-atp/1` protocol. An ATP file-transfer client
needs explicit support for that protocol to exchange RABS objects.

#### What the worker checks before starting Cargo

The [native preparer](rch-wkr/src/worker_cache/prepare.rs) asks the selected
`rabsd` binary what it would start. It then checks the process actually
listening at the configured Unix socket. These are separate observations.
An executable on disk can have the right build identity while a process
started from a different build still owns the socket.

Run these checks **as the worker account**, with the same configuration and
environment as the build. The first command reads configuration. The second
contacts an existing daemon and will fail if none is listening.

```bash
RABS_LIVE_DEPENDENCY=1 rabsd --check-config |
  jq '{v, socket_path, build_identity, live_dependency, release_authorization}'
rabsd --coord-status |
  jq '{v, build_identity, live_dependency, available, authority_held,
       authority_term, cas_mounted, cas_mount_v1, release_mode, release_standing}'
stat -Lc 'dev=%d ino=%i' "${RABS_STATE_DIR-$HOME/.cache/rch/rabs-state}/cas"
```

For startup and reuse, the worker checks the socket owner and peer
credentials, negotiates version 1 for both transport and application, and
compares the build identity exactly. The coordinator must be available,
serve live dependencies, hold authority and have the requested store mounted.
On Linux, the two numbers from `stat` must match `dev` and `ino` in
`cas_mount_v1`. A missing or null identity prevents attachment. Check the
running daemon's version and the store's mount lock before retrying. If you
specified a dependency pool, it must match too. The worker applies the
release policy shown below.

| Requested policy | Running daemon | Admission condition |
|---|---|---|
| `advisory` (default) | `advisory` | The verdict is reported. An absent or expired verdict alone does not block preparation. |
| `advisory` | `required` | The running daemon must report `authorized`. |
| `required` | `advisory` | Refused even when the daemon has a positive verdict. It would enforce the wrong policy on later requests. |
| `required` | `required` | The running daemon must report `authorized`. |

Set `RABS_RELEASE_AUTHORIZATION` in the worker environment to select the
policy. A required verdict covers a particular build, needs a nonzero replay
count and must still satisfy its validity and clock checks. The coordinator
checks authorization again when serving. Give concurrently running builds
with different daemon policies separate `RABS_STATE_DIR` and
`RABS_SOCKET_PATH` values.

Run `rabsd --check-config` in the daemon's environment to check the effective
policy before startup. `RABS_CONFIG` selects a file in place of
`$HOME/.config/rch/config.toml`. A missing file uses the defaults, including
advisory authorization. An empty override, a dangling file symlink or an
unreadable or invalid file stops startup. Check that the reported
`release_authorization` matches the policy you intended.

`rch doctor --fleet` looks for the same local coordinator as `rabsd`. The
`RABS_SOCKET_PATH` environment variable takes priority over `socket_path`
in the `[rabs]` table. The usual default is `$HOME/.cache/rch/rabsd.sock`.
Use `--fleet-manifest` to probe explicitly named endpoints instead.

**A socket pathname can outlive a process.** After setup the worker checks
the socket again and passes the peer PID, device, inode and change time to
the wrapper in the internal `RABS_WORKER_ENDPOINT` variable. The Linux
wrapper checks every connection, including a reconnect after waiting for
another compiler. A daemon restarted at the same path must earn its own
admission. Wrappers without this check cannot enforce the handoff.

**Remote placement and cache setup have separate failure policies.** A
confirmed preparation failure can run the original Cargo command once on
the selected worker with cache consultation disabled. The dispatcher has
still satisfied a remote-only request. Requiring a daemon through the
local controls instead gives exit `2` on confirmed setup failure. If the
worker cannot confirm cleanup of its preparation processes, it returns
`255` without starting Cargo. Once Cargo starts, the preparer has no retry
loop that could launch a second copy.

#### What makes two compiler actions equivalent

The [action key](rabs-key/src/action_key.rs) covers more than a crate name
and version. RABS encodes the key epoch, path-projection epoch, action class
and twelve typed component digests in a fixed order, then hashes that
encoding with SHA-256 in the action-key domain. Each digest includes a
domain so that, for example, an environment digest cannot stand in for
an input-manifest digest with the same bytes.

| Inputs in the [action descriptor](rabs-protocol/src/descriptor.rs) | Why they affect reuse |
|---|---|
| Normalized invocation and virtual working directory | Flags and relative path resolution can change the compiler's result. |
| Action inputs, negative dependencies and dependency inputs | A recorded lookup that found no file can matter. Adding the missing file may change what the compiler reads. |
| Toolchain, output platform and environment | The same sources can produce different code under a different compiler, target or environment. |
| Sandbox policy, build-path policy and execution semantics | Reuse requires compatible assumptions about what the compiler can observe. |
| Output declarations | A metadata-only result cannot satisfy a request for a linked artifact. |

When two callers request the same eligible action, the coordinator can ask
one wrapper to wait for the other. The [singleflight protocol](rabs-wrap/src/singleflight.rs)
bounds that wait and tracks who owns execution. Even for a matching key,
serving still depends on publication, trust, verification and the ability
to install the requested outputs. A verification sample deliberately runs
the compiler. Once a wrapper accepts an installation, a broken connection
cannot safely grant it permission to compile the same action again.

To investigate a miss, use `rch why miss --prior-key KEY_A --current-key KEY_B`
with two recorded action keys and the matching `--cas-root`. The comparison
identifies which input components differ. If the key matched but serving
was refused, use the recorded outcome instead, for example
`rch why refusal --outcome trust-refused`.

### Backing up the RABS index

The coordinator keeps publication decisions, pins and quarantines in
`meta.sqlite`. A copy of that file alone can miss commits still in SQLite's
write-ahead log. Run the following as the store owner on the coordinator
host, with the same `RABS_STATE_DIR` as `rabsd`. The daemon can keep running.
Choose a private directory outside the store, preferably on another disk.
Keep the receipt on separate storage. This example uses a new private file
in your home directory for each run.

```bash
set -o pipefail
backups=/backups/rabs
receipt=$(mktemp "$HOME/rabs-receipt.XXXXXXXX") &&
rch --json rabs backup create --dir "$backups" | tee "$receipt" &&
generation=$(jq -er '.data.backup.generation' "$receipt") &&
rch rabs backup verify --dir "$backups" --generation "$generation" &&
printf 'Backup verified. Receipt saved to %s\n' "$receipt" &&
rch --json rabs backup status --dir "$backups"
```

`create` can make the final directory if its parent exists. `status` reports
the newest generation, its age and the last failure. It checks file sizes.
`verify` reads the whole copy and checks it against its manifest. Naming the
generation checks the exact copy you just made, even if a scheduled backup
finishes in the meantime.

To inspect an offline copy, set `receipt` to the path printed for the
latest successful backup. The original source directory can be offline.

```bash
generation=$(jq -er '.data.backup.generation' "$receipt") &&
source_root=$(jq -er '.data.backup.source_root' "$receipt") &&
cluster_id=$(jq -er '.data.backup.cluster_id' "$receipt") &&
database_sha256=$(jq -er '.data.backup.database_sha256' "$receipt") &&
rch --json rabs backup inspect --dir "$backups" --generation "$generation" \
  --source-root "$source_root" --cluster-id "$cluster_id" --database-sha256 "$database_sha256"
```

`inspect` reads every retained generation, checks that their publication
and authority histories agree, and refuses an older receipt even if the
newest backup is damaged. It never opens the source store. Inspection and
backup rotation both refuse a rollback of peer credentials, operator
resets or serving revisions. A later backup can add evidence for an
action but must preserve which attempt supplied each earlier record.
A newer revision cannot lift an action quarantine.

If you also have an offline copy of the blobs, append
`--replica-root /mnt/recovery/rabs` to the inspection command. In this
example the copy contains `/mnt/recovery/rabs/blobs/`. Keep it separate
from both the source and the backup directory. The inspector checks
the newest index against this copy. For each published result it checks
the outputs, follows the winning attempt's evidence bundle and compares
the worker, generation and attempt with the provenance receipt. A bundle
that names only the action and manifest has too little information for
this check. `pinned_objects_verified` counts distinct objects reachable
from live pins. Without the flag, inspection checks only the index history.

Keep the store offline. Even a complete copy cannot prove that the old
coordinator stopped publishing or that the backup includes its last
decision. Both forms of inspection report `serving_authorized: false`.

To schedule backups, set `RABS_BACKUP_DIR` to the same directory in `rabsd`'s
service environment and create it before starting the service. The
defaults are one backup per hour, up to three readable generations and
10 GiB in total. The byte limit can reduce the count. Manual backups keep
older generations unless you pass `--keep` or `--max-bytes`.
Keep separate copies of the blobs and private keys. The manifest detects
damage but cannot authenticate a replacement of both files. See the
[backup settings and failure handling](docs/rabs-cas-maintenance.md#back-up-the-metadata-index).

If you see `CAS recovery required`, preserve the entire store, including
the SQLite journal files. The daemon refuses to start a new authority
over incomplete publication history. Each publication eligible to serve
needs a generation for the same action, evidence for the winning attempt
and manifest, and a durable pin protecting that manifest. Evidence from a
different attempt cannot fill a gap. Both `rabsd` and
`rch rabs release-verdict record` refuse to create a missing index beside
an existing blob directory or SQLite journal, WAL or shared memory file.
An empty `meta.sqlite` also stops startup. A crash during initialization
can leave the same empty file as a truncated database. Preserve it until
you can account for the store's history.

A backup generation is read-only. Pointing the daemon at it or copying
its index over the live one cannot establish which coordinator owns the
next publication.

### Inspecting a RABS store

Start by identifying the storage you care about. `rch cache status` and
`rch gc` inspect worker directories across the fleet. `rch rabs` opens a
content-addressed store (CAS) **on the machine running the command**. For a
worker-local cache, log in to that worker as the account running `rabsd` and
use a matching `rch` CLI there. The CAS root is the directory containing
`meta.sqlite`. The daemon and CLI use `$RABS_STATE_DIR/cas` when
`RABS_STATE_DIR` is set. Otherwise they use `$HOME/.cache/rch/rabs-state/cas`.
The selected environment path must be absolute. Unset an empty
`RABS_STATE_DIR` to use the home default. To choose another store for one
command, pass `--cas-root` explicitly. Rollout commands take `--state-dir`
for the parent directory. These flags take precedence and accept relative
paths from the current directory.

The daemon and inspection commands use SQLite through `rusqlite` for CAS
metadata. To compare FrankenSQLite against that engine, see the
[offline qualification command](docs/rabs-cas-maintenance.md#qualify-a-candidate-metadata-engine-offline).
It uses separate test databases and leaves the live store unchanged.
Standalone consumers can [build the CAS library with only FrankenSQLite](docs/rabs-cas-maintenance.md#use-frankensqlite-in-a-standalone-consumer)
and query the open store with `SqlMetadataStore::backend()`.

The following session inspects an existing store. The `jq` examples select
fields from JSON so you can see the totals without a long list of paths.

```bash
rch --json rabs inventory
rch --json rabs doctor
rch --json rabs telemetry
rch --json rabs quarantine list
rch --json rabs gc plan --budget 32 --max-listed 0 |
  jq '.data | {seq, budget, reclaim_total, protected_total, truncated, reason_counts}'
rch --json rabs gc history --limit 5 |
  jq '.data.entries[] | {seq, planned, reclaimed, skipped, unaccounted}'
```

`inventory` combines store metadata with a saved in-memory cache summary
and a directory scan. Project namespaces outside the viewer's allowlist
appear as a count. `doctor` proposes resolutions for stale operations and
pins. `telemetry` reports durable state. For a particular object, use
`rch rabs locate DOMAIN:HEX` with its complete object key. If a location
is quarantined, `rch rabs quarantine inspect location STORE_PATH` explains
that copy's status. Pass the same `--cas-root` to both commands.

Use the daemon's `operation_id` to inspect an exact request on the same
store. If you missed the reply, `operation list` shows the last recorded
observation for each distinct ID in the newest 4,096 receipts of all kinds.
It defaults to 20 IDs. Several builds can share a store, so check the
recorded identifiers before following the action and output manifest.

```bash
rch rabs operation list
rch --json rabs operation list --limit 50
rch rabs operation show "$operation_id"
rch --json rabs operation show "$operation_id" --limit 256
rch rabs action show "$action_key"
rch rabs object stat "$manifest_key"
rch rabs object verify "$manifest_key"
```

`operation show` starts with the earliest retained events. If it is truncated,
a terminal result may be outside the window. Replica paths, quarantine flags
and child objects describe the store at inspection time. Missing historical
fields stay unknown. A remote completion indicates a remote execution result.
Only a delivered cache hit counts as a proven compiler skip in replay.

For a release decision, compare the live coordinator's standing with the
verdict for **that coordinator's build**. Without `--build` the inspection
defaults to the identity derived by the inspecting CLI. Use the same
worker environment as above.

```bash
build=$(rabsd --coord-status | jq -er '.build_identity') &&
  rch --json rabs release-verdict show --build "$build"
```

If the coordinator uses a nonzero clock epoch, supply it with `--clock-epoch`.
The stored verdict is evidence for one build. The running process also
needs authority, an available store and the requested release policy.

#### Why a preview stays a preview

Each inspection pins a read-only SQLite snapshot. If another client commits
a pin while you are reading, your current plan remains internally consistent.
The next command sees the new pin. Filesystem samples in an inventory can
have different observation times from the database snapshot.

* **Live store.** A reader uses the existing write-ahead log (`-wal`) and
  shared-memory index (`-shm`) so it can see committed changes that have
  yet to reach the main database file.
* **Closed Unix store with no journals.** The reader holds a shared lock
  and opens the database in immutable mode. It can inspect a read-only file
  without creating sidecars or a mount lock file.
* **Missing or incomplete store.** Inspection cannot initialize an index,
  migrate an unsupported schema or recover a partial journal. Check the
  selected root first. If recovery is needed, let the matching daemon open
  the store. Keep the database, journals and `.mount.lock` together.

#### How garbage collection chooses locations

A logical object can have several physical copies. Each `(object key, store
path)` pair counts as one location. The [GC planner](rabs-cas/src/gc.rs)
begins with unreleased pins and follows their dependency edges. It also
carries protection from a stored member to the backing representation that
contains it. A visited set bounds this walk even if the storage relationships
contain a cycle.

For example, suppose a pinned result refers to object A, and A lives inside
pack B. Removing B would break the result even if B had no pin of its own.
The walk protects both. If a build also needs object C, pass its complete
key with `--protect`. Repeat that option for every additional hold on both
the preview and the eventual run. A preview creates no durable reservation.

To see the full keys of the first ten candidates, request detail rows.

```bash
rch --json rabs gc plan --max-listed 10 |
  jq -r '.data.reclaim[] | [.object_key, .store_path] | @tsv'
```

Copy the entire `object_key` column, including the digest domain. Several
paths can have the same key. A single `--protect` holds them all. Both
`plan` and `run` refuse the request if even one key is unknown to the
selected index. On `RCH-E004`, check the selected root and the exact key
before retrying. Dropping the hold would change the scope of the run.
The hold covers that object and its backing storage.
Use a durable pin for a dependency graph that must survive future runs.

The engine sorts eligible locations by retention class, last-use sequence,
then location for a reproducible tie-break. The offline CLI supplies explicit
build holds and leaves the per-object policy map empty. This gives every
unclassified object the committed-result default with a last-use sequence
of zero. It cannot infer every active reader or reconstruct a full runtime
retention policy from the directory contents.

Normal mode retains hot dependencies and toolchains when the engine has
those classifications. Emergency mode admits them as candidates. Pins and
explicit holds still take precedence. `--reconciled` asserts that recovery
has finished for provisional state. The flag performs no recovery itself.

| Control or receipt field | Meaning |
|---|---|
| `--budget N` | At most N locations enter the reclaim plan. The default is 256. Zero selects none. |
| `--max-listed N` | Display up to N entries per detail list. The default is 200. Zero still reports totals. |
| `truncated` | The work budget deferred candidates. Look for `STORAGE_GC_BUDGET_TRUNCATED` in the plan's reason counts. |
| `reclaim_truncated` and `protected_truncated` | The preview omitted detail rows to honor the display limit. |
| `reclaimed_total` and `skipped_total` | Full execution counts in `rch.rabs-gc-run.v2`. The `reclaimed` and `skipped` arrays are bounded independently. |
| `reclaimed_truncated` and `skipped_truncated` | The run omitted rows from the respective detail list. A new pin or a missing location can turn planned work into a skip. |
| `unaccounted` in history | `planned - reclaimed - skipped`. Investigate any nonzero value before relying on that run. |

With three eligible locations, `--budget 2 --max-listed 1` selects two,
lists one and defers one. Both `truncated` and `reclaim_truncated` are true.
Raise only the display limit to two and `reclaim_truncated` becomes false.
The deferred location still counts toward `protected_total` with the budget
reason. Use `gc plan` for a dry run. Even a `gc run` with a zero budget is
a maintenance operation that records a receipt.

#### Which operations need exclusive access

Drain work and stop the owning **`rabsd`** before offline maintenance.
Stopping the dispatcher's `rchd` does not release a worker's store. Use
the store owner's account and matching `RABS_CLUSTER_ID` (default `local`).

| Read-only question | Corresponding maintenance operation |
|---|---|
| `gc plan` or `gc history` | `gc run` computes a fresh plan, rechecks durable pin protection and retires eligible metadata locations. |
| `doctor` | `worker reconcile` can end sessions and repair recorded state for a departed worker. |
| `locate` | `verify` can repair a bad copy from a healthy replica or quarantine it. |
| `quarantine list` or `quarantine inspect` | `quarantine release` requires the matching repair evidence. |
| `release-verdict show` | `release-verdict record` persists evidence from an actual corpus replay. It alone can initialize a fresh store among these commands. |

The daemon and offline writer share a [mount lock](rabs-cas/src/startup_reconciliation.rs).
The writer starts an immediate SQLite transaction, checks the store identity
and cluster, and holds the lock through database close. Individual operations
use savepoints. Before commit the writer rechecks the index and lock identities,
the authority term and schema. A successful transaction commits its metadata
and an `offline-maintenance` decision naming the actor, command and generation
together. If the mount is busy, find the owner. Never remove the lock file to
force access.

For machine-readable errors, read `error.details` alongside `error.code`.
For example, `RCH-E504` with `CAS already mounted or lock unavailable`
means the command could not acquire exclusive access. An inspection can
still succeed while a daemon is serving builds. If you only need usage
counts, run `inventory` or `telemetry` and leave the daemon running.

**A retired location is a metadata count.** Physical file reclamation is a
separate opt-in daemon operation with a grace period, a final protection
check and a durable intent before unlink. Even bytes unlinked can remain
allocated while a reader has a file open. See [CAS maintenance and crash
recovery](docs/rabs-cas-maintenance.md) for the controls and measurements.

#### Recovering a quarantined replica

A checksum failure can affect one copy while another copy of the object
still works. `rch rabs verify` scans the store and can repair a bad raw
copy from a verified raw donor. If no good copy remains, the scrubber can
also place a hold on the logical object. A hold on an action has a different
meaning. Restoring a file cannot settle conflicting compiler results.

`rch rabs locate` reads the raw replicas of one object. Its `verified_raw`
flag answers whether the bytes match the object key at inspection time.
The separate `quarantined` flag tells you whether a copy remains on hold.

After restoring a replica from a trusted source, use
`rch rabs quarantine verify` to check **one** replacement against the
recorded content digest. This offline operation returns a repair ID and
leaves the hold in place. `quarantine release` checks the incident and
reads the same replica again. A repair ID from an earlier failure at the
same path cannot release the current hold.

Release a repaired location first. If the logical object also has a scrub
hold, verify and release that subject separately using its full object key.
The [quarantine recovery example](docs/rabs-cas-maintenance.md#recover-a-checksum-failure)
shows both commands and the limits of byte verification.

### Where a remote build spends its time

When a ten-second check spends two seconds running Cargo, the other eight
seconds can have very different causes. A worker may have been hard to
reserve, a retry may have repeated the upload, or the caller may still have
been collecting outputs. Start with the last line of `rch --json exec`.
For a remote job, RCH streams the program's output to stderr and writes
the receipt to stdout. A locally executed command can write to stdout
before the receipt. This Bash example keeps the pipeline
sensitive to a failing command and displays the receipt even for a failed
compilation.

```bash
set -o pipefail
rch --json exec --require-remote -- cargo check --locked |
  tail -n 1 |
  jq -e 'select(.outcome and .location) |
    {outcome, location, worker_id, remote_exit_code, payload_exit_code, error_code,
     acknowledged: .admission.terminal_acknowledged,
     duration_ms, remote_attempts, classification_us, selection_us,
     admission_ms, pipeline_ms, timing, transfer}'
```

Read the [execution receipt](rch/src/hook/remote_result.rs) from the outside
in. The wrapper uses a monotonic clock. The following intervals overlap.

| Field | What the clock covers |
|---|---|
| `duration_ms` and `timing.total` | One sample from entry into `run_exec` to preparation of the terminal receipt. Includes earlier attempts. The caller still has to receive and parse the output. |
| `classification_us` | Time to classify a recognized compilation, rounded up to at least one microsecond, as reported to the daemon. The millisecond value in `timing.classify` can be zero. An explicit `--job` skips classification. |
| `admission_ms` | Time spent obtaining the final selection, including any wait for a daemon restart or a place in the queue during that admission. |
| `selection_us` | Time inside the daemon selector call that won the final reservation. Excludes earlier rounds, queue waits and recording ownership. `timing.select` is the same measurement in whole milliseconds. Older daemons omit `selection_us` and leave `timing.select` null. |
| `pipeline_ms` | The final call to the remote pipeline, including preparation, execution and retrieval where applicable. This is the total in the timing record sent on ordinary worker release. |
| `timing.pre_sync` | Milliseconds from pipeline entry to the start of source sync, including connection setup, dependency planning and worker preflight. |
| `timing.pre_exec` | Milliseconds from the end of the source upload loop to command launch, including source verification and any dependency preparation. Omitted on `--sync-only`. |
| `timing.exec` | Milliseconds spent executing the remote command, including draining output and waiting for the SSH process to exit. |
| `timing.confirm` | Milliseconds spent confirming completion, source ownership and supervisor status after the transport exits. Includes receipt retries. Ends before telemetry and artifact retrieval. Omitted on `--sync-only`. |
| `timing.sync_up`, `timing.sync_down` | The source transfer and artifact retrieval within that pipeline, in milliseconds. Declared job directories have separate collection records in `result_dirs`. |
| `timing.cleanup` | Bookkeeping immediately after the pipeline returns, including release handling and recording the observed exit. Check `admission.terminal_acknowledged` separately for confirmation. |

`remote_attempts` counts entries into the pipeline, including a return to
the same worker after a disk reservation changes. An attempt can end before
the command starts. With two attempts, a wrapper total of 10,000 ms and a
final pipeline of 2,000 ms, the remaining 8,000 ms include the earlier
attempt and work outside both pipelines. Calling all of that time queueing
would send you looking in the wrong place.

For ordinary remote commands, daemon history receives the same `pre_sync`,
`pre_exec` and `confirm` measurements as the receipt. Older records omit
measurements that were unavailable.
In `rch dashboard`, select a build in the history panel and press Enter
to see these measurements alongside transfer and execution times.
The `classify` and `select` measurements precede the pipeline, so neither counts
toward the history record's `timing.total`. History leaves `cleanup` null
because the client is still releasing the worker when it sends the record.
Use the final `rch --json exec` receipt for that measurement.

On Linux, the mirror topology and dependency manifest checks skip login
initialization when the SSH environment already provides `nohup`, `flock`
and `sha256sum`. The client checks this on the same connection before the
script runs. The build still gets its usual login environment.

To investigate repeated `Selected worker` messages in an exec log, group
them by `local_wrapper_id` and compare `pipeline_attempt` and `build_id`.
A change in the target pool before launch can require a second reservation
on the same worker. The client requests a capacity refresh for that worker
alone. The log records the requested cold budget in `cold_gib` and the
time spent on the refresh request in `refresh_ms`. The daemon still checks
disk space before granting the new reservation.

The final attempt's `transfer` reports `upload_bytes` and `upload_files`
for source and `download_bytes` and `download_files` for artifacts **plus**
declared result directories. These are the counters used on worker release.
Adding `result_dirs[].bytes` again would count those downloads twice.
Rsync reports bytes moved over the connection, which can be compressed.
Compare two runs on the same worker after a small edit to see whether the
upload shrinks. Keep the revision, toolchain and cache state with the sample.

A measured zero is useful. A missing measurement is unknown. A transport
error can leave a pipeline duration without byte counts or phase timings.
`--sync-only` can supply an upload measurement with no command exit or
execution time. Local fallback and early refusals can omit the remote fields.
The `jq` projection above displays missing fields as null.

For a throughput comparison, keep every attempted command and its process
status. Count a successful remote delivery only after checking the worker,
exit, acknowledgement and expected outputs. Measure caller time through
usable outputs externally. Comparing it with a direct build on the same
worker under matching conditions answers the overhead question. A local
build answers a different question about how much time the user saves.

#### Check what a client will execute

Run the [discovery suite](scripts/e2e_discovery_surfaces.sh) with a prebuilt
client and `jq`. It checks the CLI's machine-readable help and compares
`rch admit` with `rch exec` in a private directory. No worker is required.

```bash
RCH_E2E_RCH_BIN=/opt/candidate/rch scripts/e2e_discovery_surfaces.sh
```

The payload is an ordinary `printf` command with an empty argument, a
value containing a space and literal discovery flags after `--`. With
`RCH_FORCE_REMOTE=1`, this unclassified command still runs locally.
With `--require-remote` or `--require-tool cargo`, RCH must refuse it
before it starts. The suite checks the exact output and the matching
receipt, including when both environment policies are set.

Set `RCH_E2E_PROBE_BIN` to the absolute path of the prebuilt
[`hello_world` fixture](tests/true_e2e/fixtures/hello_world) to check a
program that exits 120. It records each argument with a zero byte delimiter
in a fresh directory. The suite prints the evidence directory and records
the client, program and output fingerprints in its JSONL log, along with
the number of start markers in each stream. To check a worker's
execution and artifact delivery, use the live test below.

#### Verify a delivery before timing a batch

The [strict delivery test](tests/true_e2e/performance_tests.rs) exercises
the actual CLI, daemon and one selected Linux worker. Build the `true_e2e`
test binary with the `true-e2e` feature. On a dispatcher with a writable
canonical project root, select a dedicated Linux worker. Start the
prebuilt harness from the matching checkout.

```bash
RCH_WORKER=builder-1 RCH_E2E_RCH_BIN=/opt/candidate/rch \
  scripts/run_true_e2e.sh --strict-delivery /opt/candidate/true_e2e
```

To check the command through the hook, a shell list, a configured job
and the Cargo shim, place the matching `rch-hook` beside `rch` and run

```bash
RCH_WORKER=builder-1 RCH_E2E_RCH_BIN=/opt/candidate/rch \
  scripts/run_true_e2e.sh --command-identity /opt/candidate/true_e2e
```

Both commands check the client's path, version and BLAKE3 fingerprint
in the preflight and the live test. The runner keeps the two logs in a
private directory. When Cargo runs the test on the dispatcher itself,
the equivalent delivery test is

```bash
RCH_WORKER=builder-1 cargo test --locked -p rch --features true-e2e --test true_e2e -- \
  --ignored --exact performance_tests::strict_remote_delivery --nocapture
```

The test prints the location of a private fixture under the configured
project root and retains it for inspection. Each job gets a fresh random
identifier. The Rust program prints that identifier once and writes each
argument with a zero byte delimiter. The test compares the downloaded bytes
against the original arguments, including `--help-json`, `--capabilities`
and a value containing a space. It checks exits 0, 17 and 120 and attaches
to each original wrapper to confirm the same build and terminal status.
Exit 120 here comes from the program itself. A prelaunch refusal with the
same number would have no matching output.

The first three jobs expect successful delivery. Two run with upload
diagnostics off. The third enables `rch::source_upload` debug events and
checks the rsync sender byte count against the final receipt. Use a
dedicated Linux worker with rsync for this pilot. The test prints caller
time and source sync time separately. One set of three observations cannot
establish tail latency. The remaining jobs exercise failure and recovery.

The test treats stdout as one complete JSON document. A start marker on
that stream would break a script piping the receipt into `jq`. It counts
the exact marker on stderr, where the program's output appears alongside
diagnostics. Counting just the identifier would also count a log line that
quotes the command. The byte comparison catches a different problem. A
worker can start the right command and still return an old report or split
`two words` into two arguments. Reattaching by wrapper ID checks that the
daemon and the caller agree about which attempt finished.

#### Find the right job after losing a receipt

Use the same dispatcher setup and a dedicated Linux worker with two free
slots. The test submits two similar jobs and closes the reader of the
first job's stdout before launch.

```bash
RCH_WORKER=builder-1 RCH_BUILD_SLOTS=1 RCH_E2E_RCH_BIN=/opt/candidate/rch \
  scripts/run_true_e2e.sh --lost-receipt /opt/candidate/true_e2e
```

The first program exits 103 and the second exits 120. Both must start
exactly once and deliver their own argument files. The test follows the
`rch jobs show` advice on stderr for the lost receipt and checks the
acknowledged job against the other job's saved receipt. It also checks
that duplicate and out-of-order upload events from the second job leave
the first job's byte count intact.

#### Verify which job published a report

On a dedicated Linux dispatcher and worker, run the report test from the
checkout that matches the prebuilt `true_e2e` test binary and `rch` client.
The runner starts the test on the dispatcher so it can read the original
job journals. Each fixture runs its Rust program through `rch exec --job`.

```bash
RCH_WORKER=builder-1 RCH_E2E_RCH_BIN=/opt/candidate/rch \
  scripts/run_true_e2e.sh --report-attribution /opt/candidate/true_e2e
```

By default each job runs the fixture with `cargo run --offline`. To test
publication without compiling on the worker, set `RCH_E2E_PROBE_BIN` to
the absolute path on the dispatcher of the
[`hello_world` executable](tests/true_e2e/fixtures/hello_world) built for
that Linux worker. The runner checks the executable's BLAKE3 digest
before dispatch. Both jobs in every pair run the same bytes via
`rch exec --job --require-remote`.

The test compares [saved digests](#saving-a-report-digest) with
[journal lookups](#looking-up-a-published-digest) and current files in
JSON and TOON. Two jobs can both exit 17 and deliver reports to the same
directory. A nested file from the first job may still be there when the
second job publishes an empty directory. The test checks both wrappers
again after a merge and checks the first after a local edit.

Each job must run in one remote attempt. If a partial delivery returns
before acknowledgment, the test must observe it pending before it calls
`jobs recover` twice on the same wrapper. Automatic recovery can finish
first. In that case the test fails because it missed the pending state.
Check the saved receipt and the current journal before interpreting the
failure.

Set `RCH_E2E_PACKAGED_RCH` to an absolute path to a separate installed
client supporting `--fresh-result-dirs`, `--result-dest` and `--verify-result`
to include a cross-version pair. The installed client writes the first
reports, the candidate writes the second, and both inspect each delivery.
The runner keeps the fixtures, receipts and logs for inspection.

### Measuring concurrent builds with rabs-replay

Fifteen commands in a log can describe one agent working through a list or
fifteen agents waiting for results at the same time. The distinction matters
when sizing a fleet. Sharing compiler work can help the second group even if
it makes little difference to the first.

Give each benchmark run a fresh `RCH_BENCH_SESSION` value. Share that value
across the participating agents and give each agent a stable, distinct
`RCH_BENCH_AGENT` for the entire run. An agent that retries a command keeps
its identity. The following example runs one participant in a Rust project.
Use your own run identifier and project on each participant.

```bash
RCH_BENCH_SESSION=workspace-trial-17 RCH_BENCH_AGENT=agent-03 \
  rch exec --require-remote -- cargo check --workspace
```

The [invocation recorder](rch/src/hook/rabs_recorder.rs) writes a line for
each observed, completed offload it can represent, including a failed
compilation. It covers Cargo commands, Nextest, rustc and supported native C
and C++ compilers. It stores correlation digests of the two labels. Use
opaque labels and treat the spool as private. Redacted commands and paths
can still reveal project details. Local fallback, unsupported tools and
dropped writes leave gaps, so compare the record count with the workload
you launched.

#### Time a command from the caller

`rabs-replay observe` starts `rch --json exec --require-remote` from your
`PATH`, reads the result and waits for the wrapper to exit. It prints one
JSON observation. Its exit code tells you whether it produced the observation.
Read `outcome` and `exit` for the build. A compiler failure can have a
delivered result. A refusal or a missing receipt cannot establish delivery.

Use a fresh caller file per trial and keep the planned number of calls
independently. Save the original JSON lines. Clock readings and identifiers
can exceed the exact integer range of a JavaScript `Number`, so parsing and
rewriting a file can break the match. This example measures two calls from
one agent on Linux.

```bash
export RCH_BENCH_SESSION=workspace-trial-18 RCH_BENCH_AGENT=agent-03
calls="$(mktemp)"
rabs-replay observe -- cargo check --workspace >> "$calls"
rabs-replay observe -- cargo test --workspace >> "$calls"
spool="${XDG_CACHE_HOME:-$HOME/.cache}/rch/rabs-corpus/invocations.ndjsonl"
rabs-replay inspect "$spool" --callers "$calls" --expected-calls 2 --json |
  jq '.caller_observations'
```

The observer assigns a fresh request ID. The recorder associates each
admission with its worker and build ID. Inspection compares the command,
wrapper, final admission, attempt count, earlier records and clock domain.
It matches calls independently of file order. A lost or duplicated record,
a truncated history, or a mismatch leaves `dispatch` empty. The caller's
`elapsed_ns` survives. Compare `matched`, `delivered`, `failed`, `refused`,
`unconfirmed` and `missing` with `expected`. The `failed` count is the subset
of delivered commands with nonzero exits. Missing counts include invalid
or duplicated caller records. Inspection accepts up to 10,000 planned calls
and checks at most 32 attempts per call.

Each attempt reports the dispatcher's admission wait and pipeline duration.
Admission includes communication with the daemon. For the selection request
that reserved the worker, `daemon_queued` tells you whether it entered the
queue. `daemon_queue_wait_ns` runs from the start of enqueueing to the start
of the poll that won the reservation. It includes earlier unsuccessful
polls and excludes any queue age carried over from another request. A direct
admission reports `false` and zero. Both fields are `null` if the daemon
resumed a queue entry after a restart or supplied no measurement.
`selection_us` measures the winning selector round. These times fall within
`admission_ns`, so adding them to it would count time twice.

`transport_ms` includes the remote command
and output drain. On a Unix worker that reports supervisor timings,
`worker_admission_ns` measures the worker's resource reservation and
`worker_execution_ns` runs from the spawn request until the supervisor
observes the child's exit. A missing measurement is `null`. These intervals
can overlap. Use `pipeline_union_ns` for time inside any pipeline and
`elapsed_ns` for the caller's total. `outside_dispatcher_ns` covers time
outside the recorded wrapper interval, including process startup and work
after the final pipeline such as release and result delivery.

#### Inspect the invocation spool

For `rch exec`, the recorder applies redaction to individual command
arguments before writing a line. Each argument contributes its own byte
sequence and a zero separator to the correlation digest. A shell string
without known boundaries, credential-like flags, configuration expressions,
URLs, and complex or oversized argument lists leave an opaque marker.
The environment display keeps only simple toolchain and target tags.
Identities, durations and outcomes remain useful for counting even if a
command cannot be reconstructed. For `literal-argv.v1`, the replay reader
checks the displayed arguments against the digest and launches the program
with those exact arguments. It quotes each word independently in reports.
The digest checks consistency. It cannot authenticate a
file. Only execute traces from a source you trust.

Build the analysis binary from the RCH checkout with
`cargo build --locked -p rabs-replay --bin rabs-replay`. With the binary on
your `PATH`, inspect the Linux caller's spool as follows. On macOS, use
`$HOME/Library/Caches/rch/rabs-corpus/invocations.ndjsonl`.

```bash
spool="${XDG_CACHE_HOME:-$HOME/.cache}/rch/rabs-corpus/invocations.ndjsonl"
rabs-replay inspect "$spool" --json | jq '.replay_eligibility, .concurrency, .intent_to_green'
rabs-replay stratify "$spool" --replayable-only --min-overlap 15 --per-stratum 3 --json |
  jq '{concurrency, selected_count, selected_indexes, skipped_malformed, excluded_unreplayable}'
```

The spool rotates at 64 MiB with one previous generation under the suffix
`.1`. For a reproducible trial, take a private snapshot after all participants
finish and include both generations if the trial crossed a rotation.
The reports summarize the entire input. Use a distinct spool or extract
the desired run by its `timing.session` digest when comparing trials.

#### Which records can I replay?

Neither command runs the recorded tools. `inspect` counts every nonempty
line in `replay_eligibility`. A replayable line has a reconstructable command,
an absolute working directory, a supported schema and tool, a valid outcome
and a duration. The reader accepts version 1 records with one intact shell string
and a matching digest. It rejects unmarked lists of words, display escapes
and abbreviated paths such as `~/project`. Check that the checkout and
toolchain still exist before executing a trusted trace.

Version 2 records separate the supervised child's wait status from the
wrapper's decision. A child can be a shell that exits 137 after a nested
tool dies. Only an observed signal on the child itself counts as
`signaled`. A worker without wait evidence contributes a `shell_status`
under `wait_scope: "unobserved"`. The reader also treats version 1 signal
records, exits above 128 and exit 102 as ambiguous, and in version 2 exits
129 to 192, which a shell also reports for a killed tool. The inspection
report counts the first group in `outcomes.shell_statuses`, the second in
`outcomes.exit_codes`.

If a compiler exits zero and required artifacts fail to arrive, the record
keeps the zero alongside `delivery: "collection_error"` and
`wrapper_exit_code: 102`. A tool that exits 102 with successful collection
has `delivery: "completed"`. The wrapper records each attempt before it
finishes reporting to the caller. A record cannot prove the caller received
the result or that a retry succeeded.

Ambiguous waits, failed collection and enforced deadlines contribute timing
evidence but cannot turn a loop green or enter a replay comparison.
By default, `stratify` samples historical work, including redacted commands.
It counts selected rows with uncertain outcomes in `selected_incomparable`
and excludes them from baseline latency.
Add `--replayable-only` to filter before applying each cap. A redacted first
record can then contribute timing evidence without taking the only sample
slot from a later usable command. `skipped_malformed` counts lines missing
the fields needed to form a stratum, including missing durations.
`excluded_unreplayable` counts additional lines rejected by the replay
reader across the whole input, before the overlap filter.

Both readers skip a line with invalid UTF-8 or more than 64 MiB of
content. Each such line counts once as malformed and keeps its position.
JSON reports list the zero-based indexes in `read_errors.invalid_utf8_indexes`
and `read_errors.oversized_indexes`. Like `selected_indexes`, these indexes
exclude blank lines. Timing and loop statistics describe the surviving
records only. Check the original attempt count before drawing conclusions
about a trial. An I/O error still stops the read.

The [release gate](rabs-replay/src/release_gate.rs) requires an actual stock
execution and a candidate result for each comparison. If both processes fail
to start, their empty outputs cannot authorize serving. For old shell records
the reader treats exits 126 and 127 as unavailable because the shell can
return either code when it cannot launch the program. Direct execution of
literal records preserves a real program's exit status in both cases.

#### Which interval does a record describe?

| Field | What the caller measured |
|---|---|
| `timing.ingress_unix_ms` and `timing.completion_unix_ms` | Wall-clock observations at wrapper ingress and when the remote execution pipeline returns. These help match a trace to external logs. |
| `timing.start_ns` and `timing.end_ns` | Readings of the caller's monotonic clock. For `rch exec` the interval includes admission, retries, transfer and retrieval up to the result. It excludes the final worker release and spool write. |
| `timing.elapsed_ns` | Difference between those two readings, checked when replay parses the line. |
| `duration_ms` | Command duration reported by the execution pipeline, used for duration buckets. |
| `recorded_at_unix_ms` | Time the spool writer prepared the record. A busy writer can receive several completions together or out of order. |

Suppose one agent runs from millisecond 10 to 110 and another from 110 to
111. The [overlap calculation](rabs-replay/src/scenario_labels.rs) processes
the first end before the second start. The peak is one. Counting forward
from the two completion times would put the first agent in the interval
`[110, 210)` and invent a second concurrent agent. Counting active identities
also keeps two overlapping commands from one agent from doubling its weight.

Both reports compute concurrency across the full input before sampling.
`eligible_records` counts identified invocations with valid version 2 timing.
`unknown_timing` covers legacy and invalid intervals. `missing_identity`
counts valid intervals without both tags. Ordinary duration and outcome
reports still include readable older records. With `--min-overlap`, only
invocations present during a proven overlap of that size enter the sample.
`selected_indexes` are zero-based positions among nonempty input lines.
The cap applies separately to each combination of repository, tool,
toolchain and duration bucket. A sample of three records can therefore
come from an observed fifteen-agent storm.

The [intent-to-green report](rabs-replay/src/intent_to_green.rs) follows
one agent in one repository, run and clock domain. It starts at the first
invocation after the preceding success and ends at the first successful
completion in that sequence. A failed check followed by a successful test
includes the time between them. Another agent's success leaves that loop
open. So does a success that started before the failure ended: records do
not say which of an agent's overlapping commands belong together. A loop that
reaches green after such an overlap counts in `ambiguous_loops`, outside the
percentiles. Read `ambiguous_loops` and `unresolved_loops` alongside the
percentiles to see how much work they leave out.

`rabs-replay inspect invocations.ndjsonl --json | jq .intent_to_green.stage_breakdown`
shows per-invocation percentiles for completed loops. A failed check and its
successful retry count as two samples. The time between them contributes
only to the whole loop. These historical loops use the recorder's pipeline
boundaries. Caller observations report delivery separately. They do not
provide all ten stage measurements, so the stage breakdown normally reports
`not_instrumented`.

To supply stage data, each invocation in a completed loop needs a
`stage_timings_ms` object with nonnegative integer durations for
`queueing_ms`, `capture_ms`, `key_ms`, `lookup_ms`, `transfer_ms`, `execution_ms`,
`materialization_ms`, `notification_ms`, `cancellation_ms` and `retries_ms`.
If present, `events_truncated` on the record and `truncated` on the object
must both be `false`. A missing or incomplete sample leaves the whole-loop
result intact and makes the stage breakdown unavailable.

#### Which test commands take the most time?

Run `rch advise --corpus invocations.ndjsonl` from a Cargo project to see
which test commands dominate the supplied file. The report sums elapsed
time for Cargo test and Nextest run requests, including compilation and
failed attempts. Concurrent requests can overlap. A package or test
target appears in the label when the request selects it unambiguously.
RCH groups requests by runner, recorded directory, explicit directory
and manifest options, and selector type. It keeps different `--target`
values, positional filters, Nextest partitions and filter expressions
separate. Arguments after `--` belong to the test harness and do not
define a group. When two groups would print the same label, a numbered
suffix separates their evidence without exposing parent directories or
filter text. The numbers are local to the report. Keep
corpora from different homes separate when they use identical `~/…`
paths. The recorded directory alone cannot distinguish those homes.
The share describes whole commands across the file, so it cannot tell you
how long an individual test function ran or how much time a change would save.

`rch advise` uses `cargo metadata --frozen` to leave the workspace lockfile
untouched and avoid fetching dependencies. If Cargo can only read workspace
members, corpus analysis still works. Check `evidence_limits` for missing
dependency information. Run `cargo metadata --frozen` in the manifest
directory to see which lockfile or cache inputs Cargo needs.

The `corpus_tests` summary counts `--no-run` builds separately as `compile_only`.
Listing tests contributes no test time. Check `unclassified_commands` and
`malformed_lines` for excluded evidence, including redacted arguments and
damaged records. A row with invalid UTF-8 or more than 64 MiB of content
counts once as malformed. Analysis continues at the next line.
For `dominating_tests` advice, JSON and TOON use
`expected_saved_ms: 0` with `NO_CLAIM_SAVINGS` to indicate unknown savings.

#### Where did a warm build spend its time?

Start with the elapsed time the caller observed. Two jobs can each wait
100 ms for a worker during the same 100 ms of the build. Summing those
waits would charge the build twice. Keep the end-to-end clock alongside
the [daemon's per-action evidence](docs/rabs-rch-worker-cache.md#reading-a-warm-run).

For example, consider an edit that leaves one dependency unchanged and
forces another to compile. A useful comparison checks three things together.

1. The unchanged unit has a terminal served result, an authorized compiler
   skip and the same output bytes as an ordinary build. An offer alone can
   still fail during installation.
2. The edited unit actually runs, and the final diagnostic or delivered
   product reflects the edit. A successful exit alone cannot show this.
3. Ordinary RCH and RABS run the same edit with comparable target state.
   Include preparation, transfer and delivery in both timings. Repeat
   ordinary RCH against itself to measure the spread before interpreting
   small differences.

If Cargo already considers both units fresh, the developer still benefits
from a fast command. That observation belongs in the elapsed-time sample.
It supplies no evidence that RABS avoided a compiler invocation.

#### Reading a trace from several callers

Worker placement can vary within a run. The clock that matters belongs to
the machine running `rch exec`. A reboot or a different Linux time namespace
can give its monotonic clock a different origin. Within one run, replay
uses the largest proven peak across those domains as a lower bound. An
upper bound allows their local peaks to coincide, capped by the number of
distinct agents. Different runs never add together. If `peak_overlap` is
14 and `possible_peak_overlap` is 15, `storm_ge_15` stays false.

When an independent clock measurement is available, both commands accept
`--clock-bounds FILE`. The file maps each participating domain into the
same reference clock. The following example illustrates the units and
shape. Substitute measured bounds including drift throughout the validity
window and use the exact integer digests from the spool.

```json
{
  "schema": "rabs.clock-bounds.v1",
  "bounds": [
    {"session": 17, "clock_domain": 41, "valid_from_ns": 0, "valid_through_ns": 9000000000, "min_offset_ns": 0, "max_offset_ns": 0},
    {"session": 17, "clock_domain": 52, "valid_from_ns": 0, "valid_through_ns": 9000000000, "min_offset_ns": -1200000, "max_offset_ns": -800000}
  ]
}
```

Add the signed offset to the local reading to obtain reference time.
The guaranteed interval uses the latest possible start and earliest
possible end. The possible interval uses the earliest start and latest
end. If the calibration window misses even one endpoint for a domain in
that run, replay retains the local evidence and leaves that domain out of
the calibrated join. The caller supplies the measurements. Replay cannot
establish their accuracy from matching wall-clock timestamps.

#### Showing which tool contexts a trial captured

`inspect` reports two things under `b003_coverage`. `distinct_repos`,
`tools_present` and `missing_tools` count labels: `distinct_repos` is the
number of working directories, and two of those can lie in one repository.
`satisfies_two_repo_all_contexts` asks whether all ten tool contexts were
captured in each of two repositories. A record holds only a redacted
directory, so the answer is `false` until you say which repositories you ran.
Give each its own `RCH_BENCH_SESSION`, then pass `--capture-trial FILE` with
the session digests from the spool:

```json
{
  "schema": "rabs.capture-trial.v1",
  "captures": [
    {"repository": "rch", "session": 17, "root": "~/work/remote_compilation_helper"},
    {"repository": "asupersync", "session": 18, "root": "~/work/asupersync"}
  ]
}
```

A record counts for a repository when its session matches, its directory lies
under `root`, and the tool's own exit was observed. `captured` then shows the
records and the missing contexts of each repository, and `unmet` says why the
answer is `false`. One rejected line is enough for that. The report cannot
notice a tool that ran without leaving a record.

### Named Cargo JSON for installer consumers

An installer can request caller-visible Cargo JSON when building named binaries,
examples and the libraries of named packages through the canonical Cargo shim.

```bash
RCH_CARGO_JSON_STDOUT=1 RCH_REQUIRE_REMOTE=1 cargo build --locked --release \
  -p my-cli --bin my-tool --bin my-alias --message-format=json,json-render-diagnostics
```

Use `-p` or `--package` to bind selected outputs to a package, especially when
workspace members have targets with the same name. Before publication, RCH
checks the worker's Cargo package ID against the translated manifest's name,
version and source directory. Inherited versions must resolve within the
caller source tree. Recovery retains the same package selection. Older clients
that cannot read this policy will refuse recovery of these jobs.

This mode accepts repeated literal package names made of ASCII letters,
digits, underscores and hyphens. It rejects package globs, version-qualified
selectors and combining `-p` with `--workspace` or `--all`. Without `-p` or
`--package`, the target selection can span workspace members.

This opt-in requires the durable POSIX worker route and refuses local fallback,
arbitrary jobs, machine envelopes, and unsupported target selections. Selected
artifact records reach stdout after artifact publication and acknowledged worker
release. Their executable, filenames, manifest, and source paths refer to the
caller tree. Selected output files are copied into an invocation-private retained
directory beneath the caller's actual target root and checked against the exact
publication fingerprints. A later build cannot replace these copies by publishing
into the shared target paths. Each record carries an `rch` extension retaining the original worker
record, exact retained stdout receipt, and wrapper/build identity. Executables carry
an `executable_blake3` fingerprint. Use `--example NAME` for an executable or
library example, including alongside `--bin NAME`. A library example retains
Cargo's `null` executable. Its `filenames` refer to the delivered files, and
`rch.file_blake3` maps their output-relative paths to verified fingerprints.
`cargo build --lib` needs a literal `-p PACKAGE` for each library, because
`--lib` does not say which crate it means. The record then names every file of
that library, also when Cargo keeps an `rlib` only in its build directory, as
it does since 1.102. The libraries of dependencies are not delivered.
Unselected dependency records keep their worker
metadata and do not assert local delivery of intermediates. Diagnostics stay on
stderr. Compiler failure stdout comes from the same invocation's immutable
nonzero completion receipt; a successful compile with failed artifact delivery
advertises no caller-local success records. The ordinary hook and `rch --json
exec` envelope contracts are unchanged.

The delivery JSON, its private file paths, and their fingerprints are persisted
before source retirement and worker release. After the original wrapper has
exited, recover that same invocation without compiling again:

```bash
rch jobs recover ORIGINAL_WRAPPER_ID --cargo-json
```

If RCH confirms Cargo's exit but cannot collect its diagnostics, it withholds
compiler stdout and prints the wrapper ID on stderr. A successful build
returns 102 in this case. A failed build keeps Cargo's exit code. Use the
same `--cargo-json` recovery command to finish collecting the streams.
If RCH also reports that it could not save the wrapper status, restore
write access and free space in the dispatcher's state directory first.
Recover the original wrapper even if its journal still shows `execute`.

This explicit output mode requires an invocation originally admitted with
`RCH_CARGO_JSON_STDOUT=1`; it cannot upgrade an ordinary job. It returns verified
retained stdout only after the original recovery and acknowledgement complete,
and uses the original exit status. Repeating it returns the first delivery's
exact JSON bytes and private paths, including after later builds or a failed
stdout write. A live unacknowledged wrapper or unknown owner identity refuses
detached recovery. `--json` machine envelopes conflict with `--cargo-json`.
The complete compiler stderr is collected from the same supervisor log with
the original completion status and retained before retirement. Its path,
length, BLAKE3 and compiler status appear in the selected record's receipt.
Recovery verifies the full log before hiding the same internal deadline,
setup and disk usage records as the live client. It matches the original
attempt's marker and disk budget and preserves all other bytes. Older journals
without that marker replay the verified log verbatim. Failed compiler stdout
and stderr use the exact nonzero completion.
No successful Cargo record is advertised when artifact delivery failed. Older
completed journals lacking retained diagnostics refuse this explicit output
mode rather than fabricate diagnostic parity.

Use the exit status together with the record binding. This route does not
provide native Windows delivery, an installer transaction, a source-content
receipt, or performance qualification. The Rust tests in
[Cargo output contracts](rch/src/hook/cargo_output_contract.rs) cover delivery
of named examples. The [retrieval tests](rch/src/hook/retrieval_recovery.rs)
exercise retained Cargo JSON and terminal recovery outside the original stage.
Wrapper-loss, pending recovery, cancellation, full installers, native Windows,
and same-invocation live-incumbent/A/A performance acceptance remain open.

### Job Mode (non-compilation workloads)

`rch exec --job` admits an arbitrary NON-compilation workload (sharded tests,
fuzzing, benchmarks, mutation testing) onto the same remote rails. It bypasses
ONLY the compilation classifier. Ordinary commands stay local unless the
operator explicitly enables a matching job interception rule below.

```bash
rch exec --job -- ./run_shards.sh
# Declared result directories sync back on ANY exit code (including failures):
rch exec --job --result-dir fuzz/corpus --result-dir crashes -- ./fuzz_target.sh
# Keep job reports outside a shared or read-only checkout:
mkdir -m 700 /var/tmp/verification-output
rch exec --job --result-dir reports --result-dest /var/tmp/verification-output -- ./verify.sh
```

Semantics: the remote exit status surfaces verbatim; no compiler-failure or
signal-based rerun heuristics apply. A declared `--result-dir` that is missing or only
partially transferable fails loudly (`RCH-E309`, exit 102) regardless of the
job's own exit status. Paths must be repository-relative; conflicts with
`--clean-overlay` / `--source-content-receipt` are refused.

#### Did the command fail, or did its output fail to arrive?

Consider a test runner that writes a report and exits 17. When the report
arrives, `rch --json exec` reports `completed` and returns 17. If the
connection drops during report collection, the same test failure can
produce the following fields in the receipt.

```json
{
  "outcome": "collection_error",
  "location": "remote",
  "remote_exit_code": 102,
  "payload_exit_code": 17,
  "error_code": "RCH-E309"
}
```

`remote_exit_code` tracks the status RCH records for the attempt and
returns to the shell. `payload_exit_code` preserves what the worker
program returned when delivery failed. Check `outcome` first. A program
can itself exit 102 and deliver every file successfully. That case has
`outcome` set to `completed` and no separate `payload_exit_code`.

Inspect `result_dirs` to find the affected path. If RCH reports pending
delivery, use `rch jobs recover <local_wrapper_id>` with the ID from
`admission`. Recovery resumes the original attempt. Launching the same
job again can repeat side effects, overwrite a useful report, or exercise
different source files. A zero payload exit alone gives no assurance that
an existing local binary came from this build.

The same distinction matters for timing comparisons. RCH records a
successful build in the local timing history after checking the required
outputs. A fast compile with a failed transfer still has an execution time
in the receipt, but it cannot set a project record or earn a success entry
for worker selection.

| Remote collection error | What to check |
|---|---|
| `RCH-E309` | Check that the job produced each declared path, then check local space and the connection to the worker. |
| `RCH-E326` | A transfer matched no expected build outputs. Check the selected profile, target and artifact patterns before using an older binary. |
| `RCH-E327` | The target platform is incompatible with the caller. Check the worker and target triple before running the output. |

#### The command exited and source release is still pending

When a worker takes too long to release the source folder, RCH checks the
release receipts for that job. If the worker still holds the original
locks, RCH can finish releasing them without running the command again.

If release remains unconfirmed, `rch exec` exits 1. For a known command
exit, the JSON receipt shows `outcome` set to `transport_error`, preserves
the command's exit in `payload_exit_code` and omits `remote_exit_code`.
Even a payload exit of 0 leaves the job open. Keep
`admission.local_wrapper_id` and check `rch jobs show <local_wrapper_id>`
for the final status. If the job still needs recovery, run
`rch jobs recover <local_wrapper_id>`. Do not submit a second build.

#### Choosing where job results land

`--result-dest ROOT` publishes each declared directory beneath an existing,
absolute, caller-owned output root: `--result-dir reports` becomes
`ROOT/reports`. Declared directories must not overlap each other. The root
must not be writable by other users, overlap source or
RCH state directories, or change identity while the job runs or is recovered.
Traversal and symlink escapes below the root are refused. Delivery still runs
after a nonzero job exit, and the JSON receipt records `remote_source` and
`local_destination` for every collected directory. This option requires remote
execution and guarded publication; it never falls back to a local job. An
interrupted collection uses the same persisted destination with
`rch jobs recover`.

If a result directory goes missing, restore the original `--result-dest`
directory and run `rch jobs recover WRAPPER_ID` on the original dispatcher.
An empty replacement at the same path cannot receive the reports. Once RCH
has recorded the program's exit, recovery checks for a lost destination
locally before contacting the worker again.

If you can give up **all outstanding reports** for that attempt, run
`rch --json jobs recover WRAPPER_ID --abandon-lost-results`. This decision
is irreversible. The wrapper must have stopped. RCH accepts a missing
destination whose parent is still on the recorded device, or a changed
device number with the same directory inode, owner and safe permissions.
It confirms worker completion, releases the claim, keeps staged evidence
and leaves published files alone.

Successful settlement exits **0**. The [terminal report](#reading-a-terminal-job-report)
records **102** in `data.exit_code` because delivery failed. Both the report
and `rch --json jobs show WRAPPER_ID` give the reason in
`data.abandoned_result_destination` as `missing` or `device_changed`.
If settlement is interrupted, use ordinary `rch jobs recover WRAPPER_ID`
to finish a recorded decision.

#### Starting a job with fresh result directories

Add `--fresh-result-dirs` when each run must start with empty reports or
mutation outputs on the worker. For incremental outputs such as a shared
fuzzing corpus, leave the flag off and collect results into the checkout.
The next source upload can then include the previous results. Files collected
into a separate `--result-dest` outside the checkout stay out of that upload.

```bash
# Choose a new destination for each run to keep local results separate too:
mkdir -m 700 /var/tmp/verification-run-001
rch exec --job --fresh-result-dirs --result-dir reports \
  --result-dest /var/tmp/verification-run-001 -- ./verify.sh
```

Before launching the payload, an updated Linux worker moves each existing
declared directory beneath
`SOURCE_ROOT.rch-job-results-PLAN_ID/old/<source-relative-result-path>` and
creates fresh empty directories. The retained sibling records the exact
request and completion receipt; previous output bytes are preserved, not
deleted. All result paths are checked before preparation starts. A Git working
tree is required, and paths containing tracked source, submodules, repository
metadata, symlink ancestors, or overlapping result directories are refused.

If a worker refuses CPU or disk admission after preparation, RCH reports the
worker and the exact sibling on stderr. Run `rch gc --retained --workers ID`
to inspect released attempts on an updated Linux worker. The
`retained_job_results` section lists each path and its verdict. A
`reclaimable` tree has matching preparation records, no overlapping claim
in the snapshot, and no saved contents beyond the expected empty directory
structure. This includes retries that moved empty outputs. Check again before
manual cleanup. Neither the preview nor `--apply` removes these trees.

The directories already exist, empty, when the command starts. An empty result
is valid: the job's exit status determines whether its work succeeded, and RCH
does not infer that a required report was produced. Have the job check its own
expected outputs before returning success when that matters.

This mode requires remote execution and the native preparation helper.
Commands that explicitly require Darwin or Windows are refused before reserving
a worker; configured-rule admission and diagnostic previews apply the same check.
Unsupported or older workers, incomplete preparation, or an unconfirmed
receipt stop the invocation before the payload runs; there is no local
fallback or automatic second preparation of the same plan. Existing retained
directories are never overwritten. This prepares the worker's directories;
local result publication still merges into its destination, so use a unique
`--result-dest` root when the caller also needs a clean result tree.

#### Saving a report digest

Suppose `reports/test.json` is still in your checkout from an earlier job.
If `./verify.sh` writes nothing, the outcome depends on what the worker
received. Request the file's BLAKE3 digest in the job receipt to tell the
two cases apart.

| What the job starts with on the worker | What the job publishes | `historical` in the receipt |
|---|---|---|
| An empty `reports/` from `--fresh-result-dirs` | An empty directory | `absent` |
| The previous report from an incremental upload | The same report again | `published` |

Both deliveries leave the previous report on disk locally. This example
uses a fresh directory on the worker. The script can write directly into
`reports/` because RCH creates it before the script starts.

```bash
receipt=$(mktemp) || exit 1
rc=0
rch --json exec --job --fresh-result-dirs --result-dir reports \
  --result-digest reports/test.json -- ./verify.sh >> "$receipt" || rc=$?
printf 'RCH exit %s, receipt path %s\n' "$rc" "$receipt"
jq -e '{outcome, remote_exit_code, result_digests}' "$receipt"
```

Keep the receipt even if the program fails. A test runner that exits 17
can still publish a useful report. Check [execution and delivery](#did-the-command-fail-or-did-its-output-fail-to-arrive)
separately. When `result_digests.status` is `available`, look up the file by
`relative_path` in `result_digests.files`.

| `historical` | What the job published |
|---|---|
| `published` | The file was included. `blake3` holds its lowercase hexadecimal digest. |
| `absent` | The completed directory omitted this file, even if a copy remains locally. |
| `unavailable` | The journal cannot establish whether the file was included. Check `reason`. |

If the whole `result_digests` object is missing or its status is `unavailable`,
the receipt cannot answer the question. See [looking up a published digest](#looking-up-a-published-digest)
to check retained history using the same admission.

Use `--result-digest` on a Unix dispatcher with JSON or TOON output. It
requires remote execution and conflicts with `--detach`. Repeat it for
up to 64 distinct files (16 KiB of paths in total). Give each file's exact
path, including the declared directory, even with `--result-dest`. RCH
collects the full directories and includes only the selected files in
`result_digests`. See the [path and receipt limits](docs/extending/integration-hooks.md#saving-selected-file-digests-with-a-job-receipt).

Compare the saved `blake3` value with the output of `b3sum reports/test.json`
from the destination root. The saved digest remains useful after the
dispatcher retires its journal.

#### Native Apple jobs

Native Apple commands can use job mode too: direct `xcodebuild` and `xcrun`
invocations require a worker declaring `os = "darwin"`. This preserves the OS
fence: ordinary jobs cannot consume that worker, and Linux workers cannot take
an Xcode job. Invoke the tool directly; RCH does not inspect arbitrary scripts
or infer a Mac requirement from text merely mentioning Xcode.

```bash
RCH_REQUIRE_REMOTE=1 RCH_BUILD_SLOTS=1 rch exec --job -- \
  xcodebuild -project ios/App.xcodeproj -scheme App -jobs 1 build
```

This is host routing, not proof that Xcode, signing credentials, or a Simulator
are ready. Native test and Simulator safety checks still apply. Both `rch` and
`rchd` need the native-command routing support; keep explicit strict-remote
mode when qualifying a build so an older daemon cannot silently run it locally.

#### Requiring a verified tool

A compilation or job that needs a tool the fleet does not uniformly have can demand a worker
that has **verified** it:

```bash
rch exec --job --require-tool clang -- ./native_fuzz.sh
rch exec --require-tool cargo-xwin --require-tool llvm-ar -- \
  cargo xwin build --locked --release --target x86_64-pc-windows-msvc --bin my-cli
```

The gate runs before any slot is reserved, and it is evidence-based: the worker
must have run the operator-declared probe (see
[Worker Config Example](#worker-config-example)) successfully. A project can
make the requirement a default for all of its jobs:

```toml
[jobs]
required_tools = ["clang"]
```

Project defaults ADD to `--require-tool` in job mode. These `[jobs]` defaults
apply only to jobs; explicit CLI requirements also apply to compilations while
preserving their classifier, Rust target and toolchain checks. Any required tool
makes execution strict remote, including when configuration forces local or
disables RCH. Both client and daemon must support the verified-tools endpoint;
an older daemon refuses the request instead of silently ignoring requirements.

A successful named probe establishes cached tool presence. It does not bind the
executable bytes, compiler version or SDK inventory used by a particular build.

**Exact Node and Bun versions.** `--require-tool` (alias `--require-toolchain`)
also accepts `node@VERSION` and `bun@VERSION`, matched against the version each
worker reports in its capabilities (`rch workers capabilities --refresh`):

```bash
rch exec --require-toolchain bun@1.3.2 -- bun test
rch exec --job --require-toolchain node@22.11.0 -- npm test
```

```toml
[jobs]
required_tools = ["node@22.11.0"]   # job mode only, like named tools
```

The version must be a complete `MAJOR.MINOR.PATCH`; an optional prerelease or
build suffix must match exactly, and the `v` that `node --version` prints is
ignored. Ranges, partial versions (`22`, `22.11`) and aliases (`lts`) are
refused, and a worker that reports no version, or another one, is not
admitted. Like named tools, the check happens before reservation, makes the
run strict remote, and only filters: it never reorders workers. It compares
the version the worker's capability probe found. It does not install runtimes,
and it does not override a version manager (nvm, fnm, a login profile) that
picks a different binary when the job runs.

There is no `rust@VERSION`: a worker's default `rustc` says nothing about the
compiler a job selects. Pin Rust exactly with the toolchain instead, for
example `channel = "1.90.0"` in `rust-toolchain.toml` (or `RUSTUP_TOOLCHAIN`,
or `cargo +1.90.0`). RCH sends that toolchain to the worker, only selects a
worker on which `rustup run <toolchain> rustc --version` and
`cargo --version` succeed, and runs the build under that toolchain.

`rch admit [--job] [--require-tool NAME]... -- <command>` preflights the same
decision read-only — it syncs nothing and reserves nothing. Without `--job` the
preflight consults the compilation classifier and enabled job rules; an unmatched
fuzz script answers `local`. Explicit `--job` bypasses the classifier exactly as
`exec --job` does. The original classification facts remain visible. Admission
reports the daemon's current preview when available; an unavailable observation
stays unknown. A preview does not guarantee a later reservation.

A required name that no worker has verified admits **no worker at all**,
including when the name is a typo. That is deliberate: silently dropping the
requirement would route the job to a machine that cannot run it, and job mode
returns the remote exit status verbatim — so the resulting failure would be
indistinguishable from the job's own. Selection reports
`capability_missing:tool:<name>:probe_failed` when a worker declared the tool
but its probe failed, and `...:not_declared` when nothing declared it.

### Opt-in job interception

The Bash PreToolUse hook can delegate explicitly selected mutation runners and
quality gates through the same `rch exec --job` path. Add rules to
`~/.config/rch/config.toml` or a repository's `.rch/config.toml`:

```toml
[jobs]
intercept_enabled = true

[[jobs.rules]]
name = "cargo-mutants"
argv_prefix = ["cargo", "mutants"]
result_dirs = ["mutants.out"]
fresh_result_dirs = true
require_tools = ["cargo-mutants"]
output_flag = "--output"

[[jobs.rules]]
name = "mutation-gate"
argv_prefix = ["my-gate-cli", "gate"]
required_flags = ["--mutation"]
result_dirs = [".gate-reports"]
require_tools = ["my-gate-cli"]
```

Interception is off by default. The first matching rule wins; the normal
compilation classifier has precedence. Prefixes match exact executable and
argument tokens, so a toolchain-qualified invocation such as
`cargo +nightly mutants` needs its own matching prefix. Rules do not
unwrap shell, `env`, or other launcher commands. Pipelines, redirections,
compound commands, and active shell expansions stay local. Quoted literal
arguments retain their values, and the rewrite preserves tool timeouts,
background settings, and normal permission checks.

`required_flags` are literal argv tokens before `--`. An optional
`output_flag` maps one caller-supplied output path onto the rule's single
default result directory: `--output 'reports/this run'` makes that directory
the declared result. Long flags accept separate or equals values; short flags
also accept an attached value (`-oreports`), while ambiguous `-o=reports` is
declined. Missing or repeated output options, absolute paths, `..`, and invalid
result roots decline interception before any worker
reservation. Options after `--` are payload arguments and do not affect the
rule. Configure the actual output option used by the tool; RCH does not infer
arbitrary tools' output conventions.

An intercepted rule with `fresh_result_dirs = true` adds
`--fresh-result-dirs` to the job invocation, including when `output_flag`
selects a different directory. It uses the same Linux preparation and retained
output safeguards described above, and requires remote execution. Omit the
field, or set it to `false`, to preserve the existing output behavior.

Rule `require_tools` and project `jobs.required_tools` combine and use the
existing verified worker probes. Declared results are collected on completed
nonzero exits, and a completed job is not replayed by compiler-failure or signal
retry heuristics. `general.enabled = false` and `general.force_local = true`
keep automatic rules local. In its `[jobs]` section, a project can disable
inherited interception with `intercept_enabled = false` or replace inherited
rules with `rules = []`.

Inspect a rule's name, resolved result paths, and effective tool requirements
without reserving or running a job:

```bash
rch admit -- cargo mutants --output reports/current
rch diagnose --dry-run "cargo mutants --output reports/current"
```

Explicit `rch exec --job` and `rch admit --job` keep their explicit
contracts; they do not inherit a rule's result directories.

### Detached builds

A build normally ends with the `rch exec` that started it. An agent's harness
that stops its background commands, or a closed SSH session, therefore cancels
the build. `--detach` starts the build in a session of its own and returns as
soon as it is a job:

```bash
id=$(rch exec --detach -- cargo test --workspace)
rch jobs attach "$id" --timeout-secs 3600   # shows the output, ends with the exit code
rch jobs cancel "$id"                       # stops the build
```

- Without `--json`, `attach` shows the whole output from the start, follows it
  to the end and exits with the build's exit code, or with 143 if the build was
  cancelled, like `rch exec` itself. It can be repeated, also by several
  callers at once. When its own time runs out it reports `RCH-E303`
  and exits with 1, and the build goes on. A build can also end with 1, so a
  script that must tell them apart uses `--json`, which reports on the job as
  described below.
- `--detach` implies `--require-remote`. All other options, limits and waiting
  times are those of `rch exec`; for a long wait in the queue set
  `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS`.
- A command that is refused before it becomes a job is answered as usual, with
  the usual exit code. `--json` answers `"outcome": "detached"` with the job's
  `local_wrapper_id`.
- Output and exit code are kept in `~/.local/state/rch/detached/<id>` (or under
  `RCH_STATE_HOME`), readable by this user only. A later `--detach` removes
  those of builds that ended more than seven days ago.
- It needs a Unix dispatcher and does not survive a reboot of it.

### Same-identity job recovery

```bash
rch jobs                                      # list unsettled jobs and those of the last 24 hours
rch jobs --all                                # list every job ever kept, with its recovery data
rch jobs pending                              # find wrappers still awaiting settlement
rch jobs attach <wrapper-id> --timeout-secs 300 # observe the original job
rch jobs cancel <wrapper-id>                   # cancel the identity-matched job
rch jobs recover <wrapper-id> --timeout-secs 300
rch jobs recover --without-outputs <wrapper-id> # end a finished job, copy nothing
rch jobs forget <wrapper-id>                   # retire an eligible phantom build
```

`rch jobs` lists every job that is not settled, whatever its age, and the settled
jobs that were last heard from in the past 24 hours. `has_recovery` says whether a
job has recovery data, which this list leaves out. `older_settled_count` and
`retained_evidence_count` say how many settled jobs and replaced journals it leaves
out. `rch jobs --all` prints all of them with their recovery data, which can be
hundreds of megabytes on a busy dispatcher.

New job leases record the canonical socket of the daemon that receives their
admission. `attach`, `cancel`, `recover`, and `forget` use that recorded daemon
even when the current shell's `RCH_SOCKET_PATH` names another one. If the
recorded endpoint is unavailable, the job remains unresolved; another daemon's
missing history cannot settle it. `rch jobs --json` exposes the address as
`data.jobs[].lease.daemon_socket_path`. Each daemon's background recovery and history
maintenance leave other daemons' leases alone.

#### Ending a finished job without its outputs

A job keeps its source folder on the worker until its outputs are back. If they
cannot come back, for example because the disk here is too small for them, every
later build that needs the folder is refused there. The refusal names the job
that holds it, if that job was started from this machine.
`rch jobs recover --without-outputs <wrapper-id>` ends the job without copying
anything, and the folder is free for the next build.

If the `--result-dest` directory itself is gone, use `--abandon-lost-results`
instead (see above). It checks the loss and keeps staged evidence, while
`--without-outputs` discards what was staged. When RCH cannot prove the loss, for
example because the parent directory is gone too, `--without-outputs` still ends
the job.

It changes nothing while the command or its `rch` process still runs. Result
directories declared with `--result-dir` stay protected: name each one with
`--without-result-dir DIR` to give it up too. The job then ends with exit code
102, because something did not come back. `--json` reports the command's own
status as `command_exit_code`, next to `"outputs_given_up": true`. A later
recovery, also the daemon's own, copies nothing either. If a build's outputs were
delivered and only the copy for its caller's Cargo JSON failed, the job ends with
the build's own status.

#### Inspecting one job without waiting

`rch -v queue` shows the `rch jobs show` command for each active or waiting
job whose wrapper ID the daemon knows. In `rch queue --json` and
`rch status --json`, look for `local_wrapper_id` on the corresponding build
row. Older daemons can omit it. Two identical commands can have different
owners, so use the ID on the row you intend to inspect.

If the queue is empty but admission still refuses your project, run
`rch diagnose --dry-run "cargo test"` from the project with your original
command in place of `cargo test`. A `project.source_fenced` diagnostic names
the lease that still holds the checkout and gives its recovery command.
`project.lanes_full` identifies an active build on that worker. Inspect it
before retrying. A busy lane alone is no reason to recover a job. A live
`rch admit` preview reports the same project details on refusal.

Both previews describe an ordinary build. A `--clean-overlay` build can also
wait for a build that another machine started, because they share a source folder
on the worker. This dispatcher has no record of that build to inspect. Then
`rch queue` shows your build as `blocked by: project.lanes_full (WORKER)`
although no build of your project is active there. It starts once the other one
ends. If the wait runs out first, the refusal says that "a build started from
another machine uses this project's source folder on this worker".

A worker can also be assigned before RCH learns that the source folder is
busy. If the wait for the folder reaches 30 seconds, RCH names the worker
once on stderr. The same wait covers both the source and target pair and
the individual source directories. The build keeps its reservation while
it waits.

With just the wrapper ID, `rch jobs show` reads that dispatcher's
local journal directly. It opens one file even if the directory holds thousands
of past attempts. It checks the wrapper identity and journal version, observes
the owner's process identity, and returns immediately without polling either
daemon. It leaves the journal, recovery locks and output files alone.

```bash
set -o pipefail
wrapper=$(jq -esr 'select(length == 1) | .[0].admission.local_wrapper_id |
  select(type == "string" and length > 0)' receipt.json) &&
rch --json jobs show "$wrapper" |
  jq -e --arg wrapper "$wrapper" '
    select(.success == true) | .data | select(.local_wrapper_id == $wrapper) |
    {local_wrapper_id, remote_build_id, worker_id, state, phase, owner_presence,
     heartbeat_unix_ms, exit_code, terminal_acknowledged, job_result}'
```

The remote build ID is a decimal string, or `null` before admission. A wrapper
can span multiple placement attempts, so compare both the worker and remote
build ID with the original receipt. `owner_presence` describes the wrapper
process on this dispatcher. An absent wrapper can leave work running elsewhere.
The recorded phase and heartbeat can also lag behind the worker. Use
`jobs attach` to follow the job or `jobs recover` to reconcile it.

If the wrapper exits during finalization, the daemon can release its slot
before delivery finishes. When automatic cleanup finds a confirmed nonzero
worker exit in the matching journal, history keeps that exit (for example,
101 for a failed Cargo test) alongside the cancellation details. Without
that evidence, cancellation records 130. A successful worker exit alone
cannot establish that the outputs reached the caller. Check the original
job before retrying.

Use the exact `rchw-` prefix and lowercase, hyphenated UUID from the receipt.
The CLI checks the 64 MiB limit before allocating the document and while reading it.
`rch jobs --json`, with or without `--all`, reports unreadable entries in
`journal_errors` and still includes readable neighbors.

Single-job lookup errors still exit 1. Read `error.code` and
`error.context.reason` in JSON or TOON. `rch --schema jobs show` describes
the machine response.

| Code | Observation | Next check |
|---|---|---|
| `RCH-E004` | `invalid_wrapper` | Copy the ID exactly from the original receipt. |
| `RCH-E332` | `directory_not_found` or `journal_not_found` | Check the original dispatcher and its state directory, including `RCH_STATE_HOME`. |
| `RCH-E333` | Access denied, unsafe file type or failed read | Check ownership, permissions and the directory binding. Leave the journal and locks in place. |
| `RCH-E334` | Malformed, unsupported, oversized or mismatched journal | Preserve the evidence and check the original client version and wrapper ID. |

Eligible terminal history can be reaped after one hour. A missing journal
cannot distinguish retention from a wrong dispatcher or an ID never seen
there. It establishes nothing about execution or output delivery. Keep the
saved receipt and check the outputs. Do not retry, forget, release or change
daemons on the strength of a lookup miss.

#### Looking up a published digest

While the original dispatcher retains the journal, you can ask whether a
job published a specific file under a declared result directory. Check the flags on
`jobs show` separately from `exec`. Some clients can save a digest in the
execution receipt but only support [checking one delivered file](#checking-a-single-delivered-job-result)
with `jobs show --verify-result`.

```bash
rch --help-json jobs/show | jq -e 'any(.arguments[]; .long == "result-digest")'
```

If the check prints `true`, use the
[saved JSON receipt](#saving-a-report-digest) to ask whether the same job
also published `reports/coverage.json`. One wrapper can span several attempts.
Use the worker and exact decimal build ID from the original admission.

```bash
wrapper=$(jq -er '.admission.local_wrapper_id | strings' "$receipt") &&
build=$(jq -er '.admission.remote_build_id | strings' "$receipt") &&
worker=$(jq -er '.admission.worker_id | strings' "$receipt") &&
fingerprint=$(jq -er '.admission.caller_command_fingerprint | strings' "$receipt") &&
rch --json jobs show "$wrapper" --result-digest reports/coverage.json \
  --expect-build-id "$build" --expect-worker "$worker" \
  --expect-command-fingerprint "$fingerprint"
```

Exit 0 means the admission matched and the dispatcher could read the
selected history. Read `data.result_digests` using the same fields as the
execution receipt. An `absent` file is a valid answer. Later local edits
leave this answer unchanged. Use [`--verify-result`](#checking-a-single-delivered-job-result)
separately to compare the file on disk.

For a `collection_error`, check each directory separately. If the job
delivered `reports/` but failed to deliver `coverage/`, the lookup can
return `published` for `reports/test.json`, `absent` for another file in
`reports/`, and `unavailable` with reason `delivery_failed` for a file in
`coverage/`. The payload exit and the delivery error both remain on record.

An execution receipt can say `unacknowledged` even when the daemon finishes
recovery before your first lookup. Check `rch --json jobs show "$wrapper"`
for `data.terminal_acknowledged` and compare `data.job_result.initial_delivery`
with `data.job_result.delivery`. Use the original admission for the lookup
after settlement.

If the output pipe closed before you saved the receipt, use an independent
record of that invocation's wrapper, build ID and worker. Supply the command
fingerprint whenever you have it. Without the expected build ID and worker,
`jobs show --result-digest` exits 1 and reports `data.observed_admission`
when available. A matching command line or a recent jobs listing cannot
establish which attempt you submitted.

An identity mismatch or busy, missing, damaged or unacknowledged history
also leaves the digest unknown. Check `error.context.reason` and
`data.guidance` on `RCH-E335`. The lookup reads local history without
contacting the daemon or worker, recovering the job or extending retention.
Use `jobs recover` only for confirmed pending delivery of the same wrapper.
Never rerun a job just to recreate a missing receipt.

#### Checking a single delivered job result

When several jobs merge reports into one tree, a file can survive from an
earlier job. On the original dispatcher, give `jobs show` the saved wrapper
ID and one normalized job-relative file path, including the `--result-dir`
prefix. Use the same path even if the job used `--result-dest`.

```bash
rch jobs show "$wrapper" --verify-result reports/test.json
rch --json jobs show "$wrapper" --verify-result reports/test.json
rch --format toon jobs show "$wrapper" --verify-result reports/test.json
rch --help-json jobs/show
rch --schema jobs show
```

Exit 0 means the retained publication journal records that exact path and
the current file matched its BLAKE3 digest during the check. Compare the
decimal string `remote_build_id`, `worker_id` and `command_fingerprint` with
the receipt for the intended attempt. A program that exited 17 can still
publish a report. Even when `delivery` is `collection_error` because another
directory failed, an independently sealed directory can verify.

The default display is formatted JSON. JSON and TOON use the same envelope.
An unsuccessful observation exits 1 with `success: false`, `RCH-E335` and
`error.context.reason`. Read `data` even on failure. Version 1 includes
`wrapper_id`, `relative_path`, `reason`, `guidance` and two independent answers.

| Field | Meaning |
|---|---|
| `historical` | `published` records this file. `absent` proves the sealed phase omitted it. `pending`, `unavailable` and `invalid` leave membership unknown. |
| `current` | `unchanged`, `changed`, `missing` or `unverifiable` for a published file. `unchecked` means the file was never read. |
| `blake3`, `current_blake3` | Lowercase hex for the published and observed bytes respectively. Each is null without that evidence. |
| `result_dir`, `payload_exit_code`, `wrapper_exit_code`, `delivery` | Available with a validated attempt and scope. Check these separately before consuming the report. |

This is a point-in-time comparison. Incremental jobs can return preexisting
bytes. A match cannot establish authorship, guarantee future contents, or
authenticate evidence against someone able to rewrite local state.

The check requires a bound version 2 lease and job recipe, terminal
acknowledgment and a pinned version 1 publication journal. Older inline
records, busy locks and pruned evidence cannot establish absence. Retry a
busy check later. Preserve the receipt if history is unavailable. Verification
never starts a job, contacts a worker, repairs history or changes retention.
Omit the flag for the ordinary single-journal lookup.

If `--verify-result` reports `invalid_history` on a dispatcher with
multiple client versions, check which `rch` wrote the journal. A reader
that does not recognize `transfer.upload_min_free_bytes` rejects a recipe
that stores it, even when the value is zero. Keep the journal intact and
repeat the check with a client that understands the setting.

Use ASCII paths without traversal, redundant separators or dot components
(at most 4,096 bytes and 64 components). The check accepts a symlinked
checkout root and revalidates the original physical directory for mapped
results. It refuses descendant links and special files. Inspection limits
are 2 MiB per lease, 64 phases, 16 MiB of journals in total and 64 MiB
for the requested file. An over-limit check is inconclusive.

#### Finding jobs after losing a receipt

If a worker lost contact during completion or release, run `rch diagnose`
in the original project with the same command and arguments. For example,
`rch diagnose -- cargo build --locked` can identify the worker, build ID
and `rch jobs show` command for that attempt. Machine output includes
`data.readiness_evidence.ownership_incidents` when the latest 16 matching
incidents contain a complete identity for that exact command.

These are historical observations. A worker can report a CPU or disk
refusal while ownership remains uncertain, and the daemon can settle the
job later. Check the current journal and match both the worker and build
ID before deciding what happened. A reported refusal alone gives no
permission to replay the command.

Use `rch jobs pending` on the dispatcher where you submitted the command. It
lists wrappers that lack an acknowledged terminal state, including submissions
that never received a build ID. Each row has the lifecycle fields from
`jobs show`. Use `show` for the individual job's delivery evidence.
For example, to find the oldest heartbeats first and keep a visible warning
when the directory could only be read in part, run this in Bash.

```bash
set -o pipefail
rch --json jobs pending |
  jq -e 'select(.success == true) | .data |
    {complete, journal_errors, acknowledged_terminal_count, retained_evidence_count,
     jobs: (.jobs | sort_by(.heartbeat_unix_ms) |
       map({local_wrapper_id, remote_build_id, worker_id, state, phase,
            owner_presence, heartbeat_unix_ms, terminal_acknowledged}))}'
```

The scan checks each journal and retained snapshot. It discards recovery data
as it goes and checks process identity only for the wrappers it returns. A
snapshot from a previous attempt counts as evidence and never creates another
row. The command can run while the daemon is stopped. If a journal is unreadable,
the command prints the readable rows, sets `complete` to `false` and exits 1.
Check that flag before treating an empty array as an all-clear.

`acknowledged_terminal_count` includes acknowledged failures. For example,
a finished job with exit 102 can have missing outputs. Use `rch jobs`, or
`rch jobs --all` for older ones, to investigate those jobs. A terminal state without
acknowledgement stays visible in `pending`, as does a nonterminal state with
an unexpected acknowledgement. Neither observation authorizes a fresh run.

#### Reading a terminal job report

The exit status of `rch jobs attach` or `rch jobs recover` tells you whether
RCH could report the job. Only `attach` to a [detached build](#detached-builds)
without `--json` ends with the build's own status. The original job has its own
`exit_code`. For example, a recovery request can succeed and return
`status: recovered`, `terminal_acknowledged: true` and `exit_code: 102`
together. A terminal record can describe a failed delivery. Once that attempt
has retired, requesting the same record again cannot recreate a missing binary.

If you lost the original stdout from `rch exec --job`, check `data.job_result`
in `jobs show` or the terminal `attach` or `recover` report. Version 1
distinguishes a program that exited 102 and delivered its outputs from a
collection failure after any payload exit, including 102.

| Field | What the dispatcher recorded |
|---|---|
| `payload_exit_code` | The worker's observed program exit. |
| `initial_exit_code`, `initial_delivery` | The first wrapper decision, which stays fixed through recovery. It cannot prove the caller received stdout. |
| `delivery` | The latest checkpoint for declared result directories. Values are `not_requested`, `pending`, `delivered` and `collection_error`. |
| `daemon_exit_code` | The separate daemon accounting receipt when recorded, otherwise null. |

For example, after a failed transfer and successful recovery of a program
that exited 17, `initial_exit_code` remains 102 and `initial_delivery` remains
`pending`. The current `delivery` becomes `delivered` and the terminal
`exit_code` is 17. Publication records describe past delivery. Check the
files before using them. A missing or null `job_result` means the evidence
is unavailable, including for older journals, unsupported operations or
conflicting records. Neither a number nor a missing observation authorizes
replay.

If the dispatcher runs out of space or loses write access while saving a
failed delivery, it can still confirm the payload exit from the original
journal. Save the `collection_error` receipt and its `payload_exit_code`.
The journal may lack the first delivery decision even after recovery.
Restore write access or free space, then use `rch jobs recover` with the
same wrapper ID.

Keep the original `exec` receipt so you can compare the wrapper, worker
and build, then inspect the output you plan to use. Run the following
example on the dispatcher with the original `RCH_STATE_HOME` setting and
the remote receipt saved in `receipt.json`. The wrapper ID locates a
local journal. Copying the receipt alone to another host leaves that
journal behind.

```bash
set -o pipefail
wrapper=$(jq -esr '
  select(length == 1) | .[0].admission |
  select(.remote_build_id | type == "string" and test("^[0-9]+$")) |
  select(.worker_id | type == "string" and length > 0) |
  .local_wrapper_id | select(type == "string" and length > 0)
' receipt.json) &&
rch --json jobs attach "$wrapper" --timeout-secs 5 |
  jq -e --slurpfile receipt receipt.json '
    (.data // .) as $job |
    $receipt[0].admission as $original |
    select($job.identity.local_wrapper_id == $original.local_wrapper_id
           and $job.admission.remote_build_id == $original.remote_build_id
           and $job.admission.worker_id == $original.worker_id) |
    {status: $job.status, command_started: $job.command_started,
     exit_code: $job.exit_code, acknowledged: $job.terminal_acknowledged}'
```

The example requires one receipt and all three identifiers. That prevents
two missing fields from comparing equal. The admission reference carries
the build ID as a decimal string. Comparing those strings preserves all
64 bits in clients that round large JSON numbers.

In TOON `jobs` reports, numeric build IDs from 9007199254740992 (2⁵³)
upward are quoted decimal strings, including those in retained journals
and recovery records. Smaller numeric IDs stay numeric. JSON keeps its
original integer fields. Accept both TOON types and compare their exact
decimal digits. If an older client has already rounded a number, use
`jobs show <wrapper-id>` to read the decimal string for the current
attempt and check it against the original admission and worker before
taking action.

Keep a missing `command_started` value distinct from `false`. A resource
refusal can explicitly say that nothing started, while a program that ran
and exited 120 can return a complete report and its own output files.

For an acknowledged job, use `jobs show` or `jobs attach` to read the
recorded exit offline. After a nonzero exit, `jobs recover` can still
contact the worker to reconcile cancellation records for the source tree.
If it returns `RCH-E100` with `error.context.program` set to `ssh`, check
`command -v ssh` and `ssh -V` on the dispatcher. Once the client works,
use the same wrapper ID for recovery. The SSH error gives no reason to
submit the build again.

`jobs forget` still accepts a numeric build ID when it identifies a single
lease. If several wrappers share that ID, use the wrapper ID to select the
owning daemon. With no matching lease, the numeric ID addresses the configured
daemon. Older leases without recorded ownership retain the configured-daemon
behavior; set `RCH_SOCKET_PATH` to their original daemon when recovering them.

Numeric selection scans the directory once for matching ownership records.
It skips process probes and keeps only matching identities, daemon paths and
worker IDs. An unreadable journal or snapshot blocks numeric selection even
when one readable entry matches. Two matching wrappers produce `RCH-E004`
with their IDs and daemon paths. For a unique match RCH reopens the wrapper's
journal and compares the build, wrapper, worker and daemon before contacting
the recorded owner. Use `jobs show` first when you already know the wrapper ID.

To inspect and reclaim old terminal history locally, including while the daemon
is stopped:

```bash
rch jobs prune                                # preview history older than 24h
rch jobs prune --older-than 7d                 # preview a longer retention period
rch jobs prune --older-than 7d --apply         # reclaim the eligible history
```

`--older-than` accepts a positive integer followed by `s`, `m`, `h` or `d` and
measures age from the journal's last heartbeat. Preview is the default and does
not create locks or change files. `--apply` rechecks each journal under its
exclusive ownership lock. Only acknowledged terminal journals with no recovery
recipe, or with a valid explicit release of their exact evidence, are eligible.
A dead wrapper alone does not authorize deletion: unfinished, unacknowledged,
legacy, unknown and recoverable evidence remains. Prune keeps recovery-lock
files, including those of the journals it removes; the daemon later removes
old ones whose journal is gone (see below). Unreleased predecessor snapshots,
source trees, staging and caller outputs are not pruned.

`rch --json jobs prune` reports one reason per retained journal under
`data.report.retained_by_reason`. Counts sum to `retained` in preview and
apply mode. A disk or CPU admission refusal requires both the recorded
refusal phase and exit 120. Other failed recipes count as `nonzero_exit`.
For successes without a release, the report distinguishes caller JSON replay,
unconfirmed retirement, incomplete publication and unreleased staging.
`missing_custody_release` means the journal shows no more specific reason.
The preview cannot reconstruct an earlier owner's decision from missing evidence.

The daemon also reclaims eligible history older than one hour every minute.
Each pass attempts at most 64 jobs, with separate 64 MiB allowances for journal
documents and released payloads. It resumes after the previous pass's last
attempt, so busy locks or damaged evidence cannot indefinitely prevent cleanup
of other jobs. Maintenance retains unreadable entries and continues checking
their neighbors. Each pass also removes up to 1,024 empty recovery-lock files
that are over an hour old and whose journal is gone. It holds each lock while
removing it, and every owner checks after locking that the name still refers
to its file, so a later owner locks a new file instead of sharing the old one.

Restart readiness uses an independent, read-only scan and still refuses to
confirm quiescence if any journal it reads cannot be inspected. It does not
reread settled history. Every writer publishes a journal by renaming a new
file over it, so while the directory lists the same inode, a terminal,
acknowledged journal, or an unfinished one whose recorded owner process is
provably gone, keeps the verdict the daemon read from it. Every other journal
is read on each check, so a check costs one directory listing plus the live
journals, not the whole history. A first check that overruns its 3-second
budget keeps running in the background, and later checks reuse what it read.
Journal reads are capped at 64 MiB, including files that grow during a read;
oversized evidence is preserved and reported as unreadable.

Automatic recovery also settles abandoned pre-admission journals once their
heartbeat is at least 24 hours old and their recorded wrapper is provably absent.
An eligible journal must still be queued with no build ID, worker, exit code,
recovery recipe or custody receipt. The recovery client claims and reloads the
exact journal before recording `failed_before_admission`, with no execution
result. This operation is entirely local and shares the daemon's four-client
recovery budget. The queue alternates between admitted jobs and pre-admission
journals so old local history cannot consume every recovery start. Live or
unverified owners, unknown evidence and journals that
change during recovery remain protected. Settlement starts a new retention
period; the normal history maintenance pass can reclaim the journal afterward.

The JSON report includes `apply`, `older_than_secs`, `complete`, and a `report`
with entry/lease counts, candidate and reclaimed wrapper IDs, retained/busy/changed
counts, and per-entry errors. Preview candidates remain subject to apply-time
ownership and exact payload validation. Busy or changed journals are deferred. An unreadable
or malformed entry is retained and makes `complete` false; the command exits 1
after emitting the report, while still reporting any eligible history reclaimed
elsewhere in the directory. Neither preview nor apply requires daemon admission
or replays a job.

For an unfinished detached retrieval, the current `[transfer]` configuration
can extend the original recipe's `max_transfer_time_ms`. Recovery persists a
larger positive budget under its exclusive journal lock; smaller values never
shorten the retained budget. Recovery extensions are bounded to 24 hours.
It keeps the original worker, build, output policy,
verification settings and ownership evidence, and never replays compilation.
Set `--timeout-secs` large enough for the entire recovery operation as well;
that observation deadline is separate from the transfer budget.

```toml
[transfer]
max_transfer_time_ms = 900000
retrieval_staging_dir = "/mnt/controller-storage/rch-retrieval"
retrieval_min_free_bytes = 67108864
```

`retrieval_staging_dir` is an absolute durable controller staging base, separate
from the worker's `remote_base`, the checkout and `TMPDIR`. Unset uses the
job-lease directory's `retrieval/` subtree. Before downloading, Unix retrieval
checks the selected uncompressed file size plus `retrieval_min_free_bytes`
against space available to the controller user. Windows-worker tar retrieval
also stages its bounded archive there and budgets both the archive and extracted
outputs while they coexist. This preflight cannot reserve
space against concurrent writers; a later storage failure remains retryable.
Failure retains the outputs and ownership and does not acknowledge completion.
Internal `.rch-clean-overlay-base.tar` source archives are excluded even when
recovering an older broad Make artifact recipe.

You can also set these values in your user configuration from the CLI.
They persist across jobs. The time limit also affects transfer estimates for
new builds. Check for project overrides with `rch config show --sources` and
use `rch config reset <key>` to remove a user override.

```sh
rch config set transfer.retrieval_staging_dir /mnt/controller-storage/rch-retrieval
rch config set transfer.retrieval_min_free_bytes 67108864
rch config set transfer.max_transfer_time_ms 900000
rch config get --sources transfer.retrieval_staging_dir
```

Before publication begins, ordinary recovery can use the new staging base.
If a publication is pending or another phase has already published, changing
the config alone is refused. To relocate unfinished collection after a
successful build, choose a fresh, private staging base outside the output and
journal directories. Keep the original state home and daemon endpoint.
Replace both occurrences of `rchw-example` with the original wrapper ID.

```sh
RCH_RECOVERY_RELOCATE_STAGING=rchw-example \
  rch jobs recover rchw-example --timeout-secs 1200
```

This authorization applies to one wrapper. Do not combine it with
`RCH_RECOVERY_ARTIFACT_EXCLUSIONS`. Recovery retains the old stage and
publication checkpoints and recollects unfinished outputs without replaying
the build. Terminal acknowledgment still requires verified delivery and
source release. See the [relocation checks and retry instructions](docs/recovery-artifact-selection.md#relocating-an-unfinished-collection-without-changing-its-artifact-policy).

The worker ends a cancelled build with exit 120, the same code as a resource
refusal. If rchd recorded 130 for that build, `rch jobs show` reports
`cancelled: true`, and `attach` and `recover` report `status: "cancelled"`.
Both also report rchd's `daemon_exit_code`. A real refusal still reports
`status: "refused"`, and a build that finished keeps its own exit code.

`rch --json jobs` reports valid leases alongside `journal_errors`. An unreadable
or malformed journal, or an entry observed as nonregular, makes `complete` false
and the command exits 1, while valid jobs remain visible in the same JSON document.
Each valid row
also reports `owner_presence` as `live`, `absent` or `unknown`; a false legacy
`wrapper_alive` value alone does not establish that an owner is absent. The listing
does not remove, repair or treat the unreadable entry as an absent owner. An
initially missing journal directory is an empty, complete listing.
The directory is opened once and journal names are read relative to its file
descriptor. Journal opens reject symlinks and do not wait for a FIFO writer;
the opened descriptor must represent a regular file before any bytes are read.
The directory root itself must be a directory rather than a symlink.
Initial attach/recover loads and recovery-owner reloads use the same regular-file,
nofollow, nonblocking reader. A changed parent directory is refused; a FIFO
cannot block these journal reads while waiting for a writer.
Detached recovery retains the opened directory and persistent lock through
journal publication and terminal reporting. Its clones share that ownership;
reads and atomic writes use the held directory. A replaced directory or lock
refuses acknowledgement. Failed recovery publications retain their exclusive
temporary bytes for diagnosis; recovery does not remove them. Ordinary running
wrappers keep their existing journal writer.
`complete` describes this scan, not an immutable ownership snapshot: entries
and regular-file contents can still change during observation.
If a journal path contains non-UTF-8 bytes, its error has a printable `path`
and an exact Unix `path_bytes` array. A job command whose output cannot be written
or flushed exits with an error rather than reporting successful delivery.

Completed/recovered reports include an `admission` reference from one committed
terminal observation: exact decimal build ID, wrapper, worker, journal path and
caller fingerprint, matching the ordinary execution reference. Unadmitted
terminal jobs have `admission: null`. Unknown exit, incomplete identity or
unacknowledged state cannot become a completed report. This reports journal
identity/custody; it does not replay the original execution envelope or attest
compiler, SDK, slots or artifact contents.

These commands never replay the original command. Recovery requires retained
identity and completion/retrieval evidence; ambiguous or missing evidence is
reported as an error. For a live wrapper stalled during artifact retrieval,
`recover_requested` means the request was recorded, not that outputs have arrived:
use `jobs attach` to observe completion. The wrapper cancels and reaps the old
transfer before retrying that retrieval phase. An absent wrapper can recover
outstanding outputs from its retained journal without starting another build.
Use a rebuilt daemon with the identity-aware job routes; older daemons are refused.

On POSIX workers, source ownership is saved before synchronization starts and
remains active through output retrieval, including after the SSH lock holder
disappears. Another job cannot overwrite an overlapping source root while that
ownership is unresolved; disjoint source trees can still run concurrently.
Uploads, verification, execution, and collection check the same ownership token.
Operations within one token are serialized. An uncertain preparation failure
ends that preparation; its token is drained and cancelled before a new attempt,
so an older upload cannot arrive after verification and change compiler inputs.
Recovery of an interrupted preparation drains surviving transfers and cancels
that token, so a delayed upload cannot mutate a tree after ownership is released.
Once execution may have started, recovery requires its exact completion record
or worker activity evidence that the original execution is gone; a missing
receipt alone does not prove completion.

If a clean-overlay build loses a lock connection while the command runs,
RCH checks the command's exit against the worker's durable completion record.
When they agree, it can reattach the original source and target pair and
its source grant, then continue collecting outputs. A different owner, a
cancelled grant or conflicting completion evidence stops delivery. Use
`rch jobs recover <wrapper-id>` to settle the same attempt without running
the command again.

If a worker loses its ownership registry or the local recovery recipe predates
this protocol, recovery refuses to infer ownership from the current source bytes.
Worker cache cleanup also respects retained source grants, including jobs whose
outputs are quiet but still await recovery.

`rch jobs recover` also reconciles an acknowledged terminal cancellation when
its retained recipe still owes worker settlement. A local `state=finished` and
`terminal_acknowledged=true` are insufficient by themselves: recovery verifies
the exact journal, failed result, resource retirement, worker records and drained
activity before recording `source_cancellation_settled=true`. This operation
does not reopen source trees or rerun the command. A retained `.cancelling`
marker may remain after success to fence delayed requests for the old token;
its presence alone does not block a new token. Missing or conflicting evidence
remains an error rather than permission to remove records.

Recovery records the source registry namespace as part of its durable recipe.
For older journals it first verifies exact worker evidence and checkpoints the
current or legacy binding before cancellation or cleanup. This keeps recovery
on the original registry and lock hierarchy instead of creating a contradictory
receipt in a newer namespace. Ambiguous or incomplete evidence remains refused;
cleanup also checks for competing lexical and physical owners.

New POSIX source-lock sessions send heartbeats every 10 seconds and expire after
90 seconds without a complete heartbeat, subject to worker process scheduling
and termination. Expiry retains durable ownership and leaves separately running
compiler/rsync activity to the normal recovery protocol. See the
[source namespace and terminal cancellation runbook](docs/runbooks/reliability-operations.md#source-namespace-and-terminal-cancellation-recovery-111)
for diagnostics, legacy registry handling, and the native-worker acceptance
still required for [#111](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/111).

### Why a worker can refuse a build before compilation

A worker can accept a reservation and still be unable to prepare a safe source
tree. Before uploading files, RCH checks the destination and initializes the
source registry. The worker supervises that operation in a private session.
Even if the initializer prints the expected reply, a descendant might still
hold a lock or write to the tree. The observer checks that the session has
stopped before it forwards a successful reply.

When `RCH_SOURCE_NAMESPACE_PRE_ADMISSION_FAILED` appears, use the worker, build
ID and stage to trace that attempt. A metadata-lock timeout means the initializer
couldn't acquire the registry lock within five seconds. A live-checkout refusal
protects an occupied destination. `RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED`
means the observer couldn't confirm execution or teardown. Its reason can
distinguish an expired deadline from an incomplete process census.

On workers with `/etc/rch/live-checkouts`, RCH checks the destination, its
parents and nested Git checkouts before it prepares a mirror. A failed
directory search gets one retry. If both attempts fail,
`RCH_SYNC_INSPECTION_FAILED` stops the upload without placing a six-hour
live-checkout hold on that project and worker.

An ordinary upload that excludes `target/` and sends nothing under it leaves
test repositories there alone. A full workspace upload includes a tracked
package such as `tools/target/Cargo.toml` and checks that directory for Git
checkouts. A metadata-only upload honors the directory exclusion before
selecting Cargo files. The check also applies when the destination
itself is named `target`. If a file or symlink would replace an excluded
directory containing local files, rsync refuses the replacement.

Linux workers sample `/proc/pressure/io` when reporting an unsettled operation.
For example, `io_psi_full_avg10=42.00 io_psi_full_avg60=8.50` describes a recent
spike. The kernel estimates that all non-idle tasks were stalled on I/O for
42% of the time on the short average, compared with 8.5% on the longer one.
`io_psi=unavailable` means the worker couldn't obtain a complete sample.
Older workers can omit the fields entirely.

Use the [incident query](docs/runbooks/reliability-operations.md#reading-source-setup-incidents)
to compare repeated refusals. The sample covers the whole host. A busy disk
can still serve other tasks, and a quiet disk at the next poll can miss an
earlier stall. RCH keeps this observation separate from the admission decision.
Retry still depends on the daemon confirming the original attempt's terminal
state and release.

### Config + Diagnostics

```bash
rch config show|get|set|reset|init|validate|lint|doctor|edit|diff|export
rch doctor [--fix] [--dry-run]
rch doctor --reliability [--check-schemas] [--scope <scope>] [--strict|--lenient] [--json]
rch doctor --reliability --watch [--watch-interval N] [--transitions-only]
rch doctor --runbook RCH-Rnnn | --runbook-list
rch error explain <RCH-Ennn|RCH-Innn|RCH-Rnnn> | list [--category <name>]
rch self-test [--worker <id>|--all]
rch self-test status
rch self-test history --limit 10
```

### Fleet + Release + UX

```bash
rch update [--check|--rollback|--fleet]
rch fleet deploy|rollback|status|verify|drain|history
rch speedscore <worker>|--all [--history]
rch dashboard   # alias: rch tui
rch web
rch schema export|list
rch completions generate|install|uninstall|status
```

Use `rch update --fleet --dry-run` to see which enabled workers would receive
the release. The preview checks the local configuration without contacting
workers. If the dispatcher is already current, no worker deployment runs.

With an update available, `--fleet` requires a release containing `rch-wkr`
and a nonempty selection of compatible workers with unique IDs. For mixed
operating systems, update the dispatcher separately and use
`rch workers deploy-binary WORKER` from a matching host for each worker.
If deployment fails after the dispatcher update, the command exits nonzero
and reports the installed version, backup path and affected worker IDs.
Some workers may already have updated. Verify the affected workers before
retrying them individually.

Fleet commands validate enabled SSH destinations before contacting workers.
Each enabled entry needs a unique ID and an explicit host. Review the
selection with `rch fleet deploy --dry-run`. Canary percentages range from
1 to 100.

`rch fleet deploy` and `rch fleet verify` exit 1 if any targeted worker
fails. JSON and TOON keep the results in `data` with `success=false`.
Check the worker IDs and issues in `rch fleet verify --json`, then retry
`rch fleet deploy --worker ID --verify` from a compatible host. Verification
checks the worker tools and the version reported by the active `rch-wkr`.
An older installation can pass those checks even after a failed deployment.

#### Reading the terminal dashboard

Use `rch dashboard --test-mode` for one frame or `rch dashboard --dump-state`
for a JSON snapshot. Both read the same daemon response. Three clocks help
explain a worker that appears in the list but has stopped answering.

| Field in the version 2 state dump | Meaning |
|---|---|
| `daemon.refreshed_at` | When the dashboard last received a successful status response. |
| `workers[].last_probe` | When the daemon finished its latest health check for this endpoint, including a failed check. |
| `workers[].last_seen` | When a health check last succeeded. The worker list shows the elapsed time since this observation. |

A failed probe advances `last_probe` and preserves `last_seen`. A disabled
worker may retain an old success while probes are paused. Restarting the
daemon or replacing the worker endpoint clears both observations. Missing
times appear as `null`, including when a daemon lacks probe timestamps.
Open a worker's details to compare the two UTC timestamps.

The header separates **retained** history from the **recent** records sent
with status. The daemon sends up to 20 recent completions, newest first.
The terminal client limits a larger response to 100. Both counts can span
midnight. Each worker's `builds_completed` counts its rows in that recent
window. Filters change which rows are visible and leave the totals alone.

For example, a header showing `Retained: 100 | Recent: 20 | Transfer: 6.0 MiB (17/20)`
means 17 of those 20 records supplied a byte count. The other three may have
transferred more. A reported zero counts as a measurement. With no measurements
or a sum too large for the counter, `bytes_transferred` is `null`.

```bash
rch dashboard --dump-state | jq '{
  refresh: .daemon.refreshed_at,
  history: (.daemon | {retained_builds, recent_builds, transfer_samples, bytes_transferred}),
  workers: [.workers[] | {id, status, last_probe, last_seen, builds_completed}]
}'
```

### Agent Discovery Surface

For AI agents and automation, start with:

```bash
rch --robot-triage --json       # quick_ref + recommended commands + health probes
rch capabilities --json         # commands, aliases, env vars, exit codes, output formats
rch robot-docs guide            # in-tool operating guide, no README lookup needed
rch --help-json workers/list    # machine-readable help for nested command paths
rch --schema self-test          # full response schema for run, smoke, soak and load
rch --schema completions status # schema lookup does not run the command
```

`--json` and `--format toon` use the same response envelope. Read the
`self-test` report under `data`, including `data.events` and `data.log_path`
for smoke runs. A failed load check can carry both `error` and a diagnostic
report in `data`. For `doctor --runbook RCH-R002`, read `data.markdown`.
Unattended `init` requires `--yes` and operates only on configured workers.
On the first run it writes the templates and stops before contacting the
example worker. Replace that entry in `workers.toml` before rerunning setup.

Before offering a remote job, read `data.features` in `rch capabilities --json`.
Each entry has a `name` and an `enabled` flag. Both client profiles support
`client-project-id` and `client-rchignore`. Only Unix clients currently enable
`client-source-transfer`, `client-force-invalidation`, `client-remote-execution`
and `client-result-delivery`. Forced invalidation also requires a POSIX worker.
`job-result-digests-v1` covers [selected digests in job receipts](#saving-a-report-digest).
`job-result-digest-lookup-v1` covers [lookup by saved admission](#looking-up-a-published-digest).
`client-artifact-manifest` is disabled on both profiles. These flags describe
the installed binary. Use `rch admit` to check availability for a particular
command. Discovery works without a worker or daemon.

On a non-Unix client, `rch --schema exec` describes local completion and
invocation errors. When policy permits a local command, its receipt reports
`location: "local"` and the program's exit in `remote_exit_code`. Requests
that require the Unix transport, including `--job`, `--sync-only` and
`--require-remote`, fail before the command starts.

The `response_schema_commands` field in `rch capabilities --json` identifies
groups that publish the full response schema. Older schemas such as
`rch --schema workers list` describe the payload under `data`.
`--capabilities`, `--help-json`, `--schema` and `dashboard --dump-state`
write raw JSON. `completions generate` writes a shell script. In machine mode
`exec` writes its execution receipt to stdout and streams command output to
stderr. Use `--cargo-json` on its own for Cargo's JSON stream on stdout.

For `config export`, put the format after `export`. It takes precedence
over a global format. `rch config export --format toon` and
`rch config export --format json` return envelopes. The default `shell`
format writes `export NAME=value` lines and `env` omits the `export` prefix.

`workers benchmark` always measures a fresh compile. Drop the former
`--force` flag from scripts. Use `workers compare` to read stored SpeedScores.

---

## Configuration

Primary files:

- User config: `~/.config/rch/config.toml`
- Worker list: `~/.config/rch/workers.toml`
- Project override: `.rch/config.toml`
- Optional source-upload excludes: project-root `.rchignore`
- Additional Cargo artifact exclusions: `[transfer] cargo_retrieval_exclude_dirs`
  in `.rch/config.toml` (see below)

Precedence (highest first):

1. CLI flags
2. Environment variables
3. Project config
4. User config
5. Built-in defaults

`RCH_PROFILE` and `.env` / `.rch.env` files are not read.

### Canonical Project Root

By default rch expects projects to live under `/data/projects` (with the `/dp`
alias symlink). Both roots are configurable, so repos under `~/code`,
`/workspace`, etc. work without relocating anything:

```toml
[path_topology]
canonical_root = "/home/me/code"   # default: /data/projects
alias_root = "/home/me/code"       # default: /dp (set equal to canonical_root if you have no alias)
```

Or via the CLI / environment (env wins over TOML):

```bash
rch config set path_topology.canonical_root /home/me/code
rch config set path_topology.alias_root /home/me/code
# or
export RCH_CANONICAL_PROJECT_ROOT=/home/me/code
export RCH_ALIAS_PROJECT_ROOT=/home/me/code
```

Empty strings are treated as unset (defaults apply). See
`docs/guides/configuration.md` (`[path_topology]`) for details.

A project outside the canonical root (a git top level, or else the directory of
its outermost `Cargo.toml`) is still offloaded: rch roots it at the project's
parent directory, as `RCH_CANONICAL_PROJECT_ROOT` would, and workers mirror it
under `<remote_base>/offroot/`. It builds locally instead when that parent is
`/`, your home directory, or a directory containing your home directory or the
canonical root.

### Loaded or High-Latency Workers

Increase bounded control-operation deadlines together when healthy workers need
more time for SSH setup, filesystem scans or lock acquisition:

```toml
[timeouts]
scale = 2.5                  # default 1.0; finite values from 1.0 through 10.0
```

`RCH_TIMING_SCALE=2.5 rch exec -- cargo check` overrides the client policy for
one invocation. The daemon reads its own user configuration and environment at
startup; restart `rchd` after changing its policy. A project override or an
environment variable on `rch exec` does not reconfigure an already running
daemon. Inspect the effective client value with
`rch config get timeouts.scale` or `rch config show --sources`.

The scale extends slow-path control deadlines and bounded retry windows. The
shared timing policy caps each scaled control budget at one hour, including at
scale 1.0. Build and test execution time limits, signal-escalation grace,
polling cadence, disk thresholds, ownership checks and the proof required to
release a worker remain separate. Invalid, non-finite or out-of-range values
are configuration errors. See the
[configuration guide](docs/guides/configuration.md#timeouts) for scope and
precedence.

### Minimal Example

```toml
[general]
enabled = true
force_local = false
force_remote = false
# Leave this unset: rch and rchd then find each other in $XDG_RUNTIME_DIR, or
# in the user cache directory without one.
# socket_path = "~/.cache/rch/rch.sock"
log_level = "info"

[compilation]
confidence_threshold = 0.85
min_local_time_ms = 2000
remote_speedup_threshold = 1.2
build_slots = 4
test_slots = 8
check_slots = 2
# Optional additional build-disk headroom for each remote job (GiB).
# Include expected output growth and a safety margin. Zero disables it.
# disk_headroom_gib = 80
build_timeout_sec = 1800
test_timeout_sec = 1800
bun_timeout_sec = 600
external_timeout_enabled = true
# Keep `cargo run` on this machine. Other builds still go to a worker.
# cargo_run_local = true

[transfer]
compression_level = 3
# Staging base for the transfer paths that do NOT mirror the client's layout:
# `--clean-overlay` roots, Windows workers, and `rch cache warm`. An ordinary
# `rch exec` mirrors the project under the worker's `[path_topology]
# canonical_root` instead, with the pooled Cargo target store inside that
# mirror — see `[remediation.pooled_target] store_base` below to place those
# stores on another filesystem.
remote_base = "/data/tmp/rch"
# Optional durable controller staging base (absolute, independent of TMPDIR).
# retrieval_staging_dir = "/mnt/controller-storage/rch-retrieval"
# Free-space reserve in addition to the selected uncompressed outputs.
# retrieval_min_free_bytes = 67108864
# Folder for the source archive of an isolated build (`--clean-overlay`), which is as large as the
# checked-out commit. Absolute; unset uses TMPDIR (after v2.1.52). Don't share it between machines
# unless a file lock taken on one holds on the others: one could remove another's archive.
# upload_staging_dir = "/mnt/controller-storage/rch-upload"
# Free bytes this archive must leave there. If it does not fit, the build is refused with exit
# code 103 and its command does not start (after v2.1.52).
# upload_min_free_bytes = 10737418240
# Optional per-attempt source-sync cap. When unset, the default is payload-aware:
# 30 seconds plus four seconds per MiB, and at least 30 seconds more than the
# silence limit below (after v2.1.53), capped at one hour.
# sync_timeout_ms = 120000
# Abort a source sync after this many seconds of NO rsync output (dead channel /
# wedged rsync); a progressing transfer is never affected. 0 disables.
# source_sync_silence_timeout_secs = 120
# Explicit rsync binary. Unset lets RCH prefer a modern (3.x) rsync over the
# stock macOS openrsync automatically; RCH_RSYNC_BIN overrides this.
# rsync_bin = "/opt/homebrew/bin/rsync"
# A dispatch to a Unix worker shares one SSH connection among its preflight,
# sync, execution and retrieval. Zero gives every command its own connection.
# A positive idle window also lets a dispatch borrow rchd's open connection, if
# the keepalive and idle settings match; such a build does not survive a daemon
# restart without recovery.
# ssh_control_persist_secs = 60
# Choose the zstd level by upload size instead of compression_level. Off by default.
# adaptive_compression = true
# The extra BLAKE3 pass requires a manifest from the producing job.
# RCH rejects true until workers supply one. The reserved verify_max_size_bytes
# setting has no effect on rsync checks or recovery publication checks.
verify_artifacts = false
# Run locally when the estimated upload is larger. Where local fallback is off or
# remote is required, the build is refused instead. No limit by default.
# max_transfer_mb = 2048
# Optional worker-private directories, relative to the Cargo target root.
# cargo_retrieval_exclude_dirs = ["debug/.wrapper-shims", "debug/.kache-build-script-shims"]

[remediation.pooled_target]
# Where pooled Cargo target stores are PLACED on the worker. Unset (the
# default) keeps them inside the project mirror, i.e. under the canonical
# root, on whatever filesystem holds it. Set an absolute path to move every
# pooled store to <store_base>/<project_id>/.rch-target-<worker>-pool-<key>,
# which is how a worker with a small root disk keeps multi-GB warm pools on a
# larger volume. `rch gc`, `rch cache status`, and the daemon sweep scan this
# root in addition to `remote_base` (with `reaper_max_cache_gb` applying per
# scan root). Ignored for Windows workers.
# store_base = "/bigdisk/rch-pools"
#
# Where the reaper SCANS for stale target dirs (not a placement setting).
# remote_base = "/data/projects"
#
# EXTRA roots `rch gc` scans, on top of the ones it derives itself
# (`remote_base`, `store_base`, and the worker temp base resolved exactly as
# the code that creates the dirs resolves it: $TMPDIR -> /data/tmp -> /tmp).
# Use this for a runtime root rch cannot know about, e.g. an operator build
# root on a mounted volume. Each entry must be absolute, `..`-free and free of
# shell metacharacters -- it is embedded in a remote command. `rch gc --root`
# adds one for a single run.
# gc_extra_roots = ["/mnt/big/rch"]
#
# Idle days before `rch gc` may collect a durable per-worker Cargo cache
# (`rch-cargo-cache-*`). 0 disables. Collection ALSO requires zero open file
# descriptors under the dir and no live process rooted at it; a gate that
# cannot be evaluated counts as "in use".
# gc_cargo_cache_idle_days = 14

[selection]
strategy = "balanced"
# Reserve this much free disk, then budget space for each concurrent slot (GiB).
min_free_gb = 10.0
disk_gb_per_slot = 10.0
# Critical when both this ratio and the absolute cap below are reached.
# disk_critical_free_ratio = 0.05
# Default cap in GiB; use "uncapped" for an unconditional critical ratio.
# disk_critical_ratio_cap_gb = 25.0

[self_healing]
hook_starts_daemon = true
daemon_installs_hooks = true

[alerts]
enabled = true
suppress_duplicates_secs = 300
```

When the Unix launcher enforces a compilation deadline, RCH preserves exit 137
and reports that the configured deadline expired. It does not retry on a larger
worker or fall back locally. Machine-mode `rch exec` reports
`outcome: "deadline_exceeded"`. This classification requires evidence from the
launcher. Exit 137 or elapsed time alone does not establish a timeout.

The message names the limit and the setting behind it. A build that needs longer
can raise `build_timeout_sec`, `test_timeout_sec` or `bun_timeout_sec` under
`[compilation]` in the project's `.rch/config.toml`. For one `rch exec`, set
`RCH_BUILD_TIMEOUT_SEC`, `RCH_TEST_TIMEOUT_SEC` or `RCH_BUN_TIMEOUT_SEC`.

The same numeric exit can come from an ordinary return or a signal.
RCH preserves the number and requires separate evidence for signal recovery
on compiler commands. A supervisor can report the signal it observed, and
Cargo can report an illegal instruction in a compiler or build script.
Commands that can run user code, such as `cargo run` and `cargo test`
without `--no-run`, keep their result even if the program prints a matching
diagnostic. SSH reports its own errors as 255, so RCH accepts 255 as the
program's exit only when the worker's records confirm it. Without that
confirmation, or without any status, completion stays unconfirmed and the
original job available for recovery.

For projects with large build outputs, set `compilation.disk_headroom_gib` in
`.rch/config.toml`. A value of `80` requires 80 GiB of additional space on the
worker's reported build filesystem. Selection requires a successful disk probe
within 90 seconds and subtracts budgets already held by active builds in this
daemon. Budgets survive daemon restart and remain held until the owning build
completes. Releasing a budget does not prove its output files freed any space:
the next budgeted admission requires a disk probe started after that completion.
A probe already in flight cannot reuse the earlier free-space reading. Retries,
queue recovery, and `rch diagnose` use the same requirement.
Smaller CPU-slot estimates and cache affinity cannot bypass it. Older daemons
reject the distinct budgeted selection endpoint rather than ignoring the
requirement.

On Unix, the daemon also checks live reservations from other dispatchers
using the same worker account when the probe supplies them. The check covers
reported project and staging filesystems. It cannot predict external writes
or growth on arbitrary custom target mounts. The full budget stays reserved
even after a disk sample reflects some of the build's output. The default
of `0` leaves the automatic [build disk budget](docs/runbooks/build-disk-budgets.md)
in effect for recognized commands.

The daemon also learns disk allocation for each project and exact command,
with separate compilation families and narrow/workspace scopes. Valid worker
observations attribute newly allocated bytes to a build; existing output in a
shared target directory is not charged again as that build's entire footprint.
For a single command, only a successful measurement from an empty output
baseline can establish a smaller cold estimate. Incomplete measurements and
unshared filesystem deltas can raise the conservative default. Once a project
has eight unexpired measurements of the same command kind and scope, the largest
of them replaces a larger default. A command that hits its budget gets at least
the default for its next run, or twice the growth it was stopped at if that is
more. A warm allowance additionally requires
qualified evidence for the exact command, endpoint, and retained output pool.
The resulting growth allowance includes at least 2 GiB or 25% above the estimate;
worker reserve floors and active reservations are accounted for separately.
Recent high-water measurements are retained for 30 days in
`history.footprints.json` beside the build history. When that is a runtime
directory that a reboot empties, or the user's cache folder, `rchd` also keeps
[copies in the state directory](docs/runbooks/daemon-restart.md#daemon-state-after-a-reboot).

On a worker where you have measured smaller builds, set `max_build_growth_gib = 12`
in its `[[workers]]` entry in `workers.toml` to limit each new job to 12 GiB of
additional allocation. Use a positive whole number. Omit the field for the
normal estimate. Run `rch daemon reload` to apply changes to new admissions.
Existing reservations keep their original limits.

The cap applies after the learned or cold estimate and any explicit
`disk_headroom_gib` request. It also limits cold retries. The protected
free-space floor still applies. Without a cap, a running build that
[outgrows its allowance](docs/runbooks/build-disk-budgets.md#a-build-that-outgrows-its-budget)
can get up to four times as much if the worker has the space. With a cap it
never gets more than the cap, so a low cap can cause the worker to stop a
build with `RCH-E330`. Preview the [budget and protected floor](docs/runbooks/build-disk-budgets.md#reading-a-workers-budget)
with `rch admit --worker <id> -- cargo build --workspace`. When the cap
reduces the allowance, `rch --json admit`
shows the original `uncapped_growth_bytes` alongside the enforced
`max_growth_bytes` in `data.selection.worker.disk_budget`.

Use the exact project ID from `rch queue --json` to inspect the retained
evidence and the cold admission budget for a command:

```bash
rch footprints show franken_engine-5d919732
rch --json footprints show franken_engine-5d919732 --command 'cargo test -p engine'
```

The output distinguishes exact measurements, shared family evidence, older
filesystem observations, and conditional warm pools. Retired schemas remain
visible with an explicit label. Historical family rows from older scope rules
are considered only for wide commands. A displayed warm measurement alone does not
authorize a smaller allocation on another worker or a changed pool.

For an unclassified command, `footprints show --command` assumes an explicit
`rch exec --job` request. An unseen script with no family history starts at
16 GiB and gets a 20 GiB growth budget. Use `rch admit --job -- ./run.sh` to
see how worker limits and the protected floor affect placement.

If retained evidence is no longer representative, clear a deliberate selection
without restarting the daemon:

```bash
rch footprints forget franken_engine-5d919732 --command 'cargo test -p engine'
rch footprints forget franken_engine-5d919732
```

With `--command`, the reset removes that command's exact measurements, warm
pool evidence and matching copies in the current project, package and script families.
It preserves legacy observations and unrelated family samples. Without
`--command`, the reset removes recognized evidence for that project. Project
IDs are literal and unknown schemas are preserved. The daemon persists a reset
before publishing it in memory. Active reservations and queued requests are
preserved, and future admissions use remaining evidence and conservative
defaults. Worker growth enforcement and reserve floors remain in force.

Unix artifact downloads estimate the files matched by the retrieval filters
before transferring them. Their default total retry budget grows with that size
(30 seconds plus one second per MiB, adjusted for a slower `bwlimit_kbps`, up to
one hour). An explicit `max_transfer_time_ms` keeps its existing hard ceiling
and skips estimation. Rsync also stops after 30 seconds without network I/O.
If estimation fails, RCH logs the failure and retains the configured retry
budget. A literal `cargo build --bin NAME` or `--example NAME` retrieves only
the named payloads, not the pooled target's other cached outputs. Anything the
narrowing cannot parse exactly (unknown flags, shell expansion, other target
kinds, response files, custom target specs) keeps the broad per-profile filters,
which can include other cached build outputs in the same profile.

To keep worker-private Cargo caches out of artifact downloads, commit this
policy in the project's `.rch/config.toml`:

```toml
[transfer]
cargo_retrieval_exclude_dirs = [
    "debug/.wrapper-shims",
    "debug/.kache-build-script-shims",
]
```

Entries are literal directories relative to the **Cargo target root**, including
custom target directories. Include the actual profile and cross-target prefix,
such as `aarch64-unknown-linux-gnu/release/.wrapper-shims`. Globs, absolute paths
and traversal are rejected. The default is `[]`; the list adds to the built-in
cache exclusions. A project list replaces the user list, and an explicit `[]`
clears it. Inspect the effective policy with
`rch config get transfer.cargo_retrieval_exclude_dirs --sources`.

Artifact-returning commands using this policy require durable POSIX execution
and complete Cargo output evidence. RCH refuses exclusions that could hide
required executables, libraries, sidecars or priority outputs. The same recorded
selection governs sizing, download, staged validation and recovery. Full builds
use normal human output; explicit Cargo JSON remains supported only by the
existing named-executable contract for ordinary Cargo commands when its evidence
permits. Unsupported command and output forms refuse before remote execution.
Check, clippy, running tests, native outputs and explicit result directories
retain their existing policies.

With nonempty exclusions, ordinary `cargo zigbuild` and supported literal
standalone `cargo-zigbuild` build forms also use complete output capture.
Zigbuild requires the default message format. An explicit
`--target universal2-apple-darwin` is refused because that plugin mode does not
forward complete Cargo JSON evidence. An empty exclusion list leaves existing
Zigbuild behavior unchanged.
See [Cargo target exclusions](docs/recovery-artifact-selection.md#cargo-target-exclusions)
for the supported grammar and output-evidence limits.

`transfer.exclude_patterns` controls source upload. The project-root `.rchignore`
also supplies guarded project-root retrieval directory rules, but the separate
Cargo target pull reads `<local Cargo target dir>/.rchignore` instead. That
target-local file accepts guarded directory rules such as `.wrapper-shims/`,
and is removed by `cargo clean`. The committed project configuration above
survives target cleanup and applies across target roots.

For `cmake --build DIR`, Unix Makefiles builds also return the exact executable,
static-library and unversioned shared-library files declared by CMake's generated
link rules, including custom build directories and outputs elsewhere inside the
project. Discovery reads the existing generated files; it does not reconfigure
the project or require a CMake File API query. Generated Makefiles, caches and
the `CMakeFiles` metadata tree are excluded from artifact retrieval. This requires
a worker with `rch-wkr cmake-outputs` support; an older worker reports a retrieval
failure instead of silently omitting these outputs. Ninja and Ninja Multi-Config
continue to use their own graphs. Other generators and custom-command outputs
retain the existing artifact policy, and versioned library symlink aliases are
not added to the regular-file publication contract.

Windows workers return artifacts through tar in both quiet and interactive
execution. The transfer honors the requested output patterns and cache exclusions,
including custom Cargo target directories and explicit compiler outputs outside
`target/`. RCH inventories regular files, downloads only selected paths, and
validates the complete archive before writing outputs locally. Remote tar errors,
missing selected files, and unexpected archive members fail artifact retrieval;
successful downloads include file counts and a manifest for output validation.
Inventory and transfer use bounded deadlines, and cancellation reaps the transport
before recovery can begin. This transport requires GNU `find` from the worker's
Git for Windows installation and native `tar`.

Artifact staging retains the original caller directory as the source-protection
reference. Recovery restores that reference for each output phase, so an empty
staging directory cannot make source files eligible for a broad output pattern.

Built-in worker selection defaults to `balanced`, which blends speed, load,
health, and cache affinity. Use `priority` only when you want explicit
worker-priority control, and `fair_fastest` when you want extra load spreading.

Worker capacity is capped at the configured `total_slots` and reduced to
`floor((free_disk_gb - min_free_gb) / disk_gb_per_slot)` as disk fills, with a
minimum of zero. Unknown disk telemetry keeps the configured ceiling. Existing
builds retain their reservations when capacity drops; new work waits for space.
`rch workers list` reports the effective total, including zero, when the
daemon reports the same worker ID, host and SSH user. Without a match, it
shows the configured slot ceiling and omits live readings and SpeedScores.
This keeps a replacement worker from inheriting the old endpoint's status.
Change the budget with `rch config set selection.disk_gb_per_slot 10` and restart
the daemon to apply it.

Disk-supervised Unix execution also checks the exact granted CPU slots on the
worker before starting the command. Independent dispatchers using the same SSH
user share one locked process ledger across all staging and output filesystems.
Admission uses the worker's available parallelism and the smallest capacity
recorded by its active reservations. A live legacy reservation without slot
metadata (from a 2.1.36 or 2.1.37 dispatcher) is charged eight slots, the old
clients' default `CARGO_BUILD_JOBS` ceiling, or the whole capacity on a smaller
worker. Dead reservations become
reusable only after a complete process census; live descendants keep their
slots even after their original leader exits.

`rch-wkr capabilities` reports these slots, so rchd counts the ones other
dispatchers hold as busy before it picks a worker. A build that starts elsewhere
between two reports can still fill a worker first. `rch exec` therefore asks the
worker to hold the build's disk space and slots before it uploads the source, so
a full worker refuses at once and not after the upload. See
[Room held during the upload](docs/runbooks/build-disk-budgets.md#room-held-during-the-upload).

A full worker returns an attempt-specific prelaunch CPU refusal. `rch exec`
tries another eligible worker within its existing retry limit only after exact
completion, source ownership retirement, and acknowledged daemon release. If no
other worker can take the build, for example because `RCH_WORKER` names only this
one, it queues for the full worker again. While the others are only busy, it
queues for them and for each worker that refused it this way, if that worker is
large enough and reports its slots, and takes the first with room. In both cases
it also takes any other allowed worker that has not refused it, for example one
that was unreachable or short of disk when it began to wait. Each such wait
uses one retry and can last as long as the first one
(`RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS`). This
normal contention does not mark the worker unhealthy or report disk pressure.
Deploy `rch-wkr` with `disk-supervise probe-cpu` support before using this path;
an older binary refuses before execution. Automatic Cargo parallelism is capped
at the admitted slots, including when worker memory/CPU probes are unavailable.
This checks declared reservations, not kernel CPU quotas: explicit compiler
parallelism settings still apply.
Disk-only transfers, unannotated legacy invocations, jobs without a disk guard,
and different SSH users do not share this CPU admission contract.

Separately, on build filesystems of at least 50 GiB, rchd marks a worker Critical
when free space falls to 10 GiB, or when **both** the free ratio is at or below
`selection.disk_critical_free_ratio` (default `0.05`) and free space is at or below
`selection.disk_critical_ratio_cap_gb` (default `25.0` GiB). These defaults also
apply when the dispatcher has no `config.toml`. A 900 GiB disk with 30 GiB free
retains disk-budgeted capacity despite its low free percentage; the same disk
with 8 GiB free stays Critical. Existing small-filesystem and `/tmp` rules still
apply. A noncritical classification alone does not admit a
build: fresh storage evidence, active reservations, the authorized build budget
and safety buffers must still fit.

Explicit caps such as `15.0` or `30.0` and custom critical ratios remain honored.
Set `disk_critical_ratio_cap_gb = "uncapped"` to enforce the ratio independently
of absolute free space. A finite cap must be at least 10 GiB; invalid numeric
caps fall back to the stricter uncapped rule with a daemon warning. Inspect or
change the settings with `rch config get selection.disk_critical_ratio_cap_gb --sources`
and `rch config set selection.disk_critical_ratio_cap_gb 25`. The `get` and `set`
commands also accept `selection.disk_critical_free_ratio`.
Both keys take effect when rchd restarts, and its startup log reports the
effective disk policy. The cap does not change per-slot allowances, protected
free-space floors, or authorized build-storage budgets.

Balanced selection also favors free disk before a worker reaches the admission
floor. `selection.weights.disk` (default `0.2`, range `0` to `1`) adds disk
headroom credit after the other score adjustments. Equal ample headroom preserves
the existing worker order. Credit rises from zero at `min_free_gb` to full credit
at 25% free disk, with at least one slot's disk budget above the floor on small
disks. Unknown measurements receive full credit; the admission gate still handles
missing telemetry. Affinity pins and explicit worker requests retain their
existing behavior. Set the weight to zero to disable disk ranking independently
of disk admission and slot limits, then restart the daemon to apply the change.

`rch workers list` shows daemon-reported free disk and pressure. `rch workers probe`
shows fresh disk measurements alongside latency and labels any cached daemon
pressure separately. JSON and TOON include numeric free GiB and free ratios;
unavailable measurements remain `null` (displayed as `unknown` in text).

When a probe reports mount names, `rch status --workers` and `rch workers list`
label the free-space reading and the cause of disk pressure separately. For
example, a small `/tmp` can fall below its safety floor while `/data` has the
lowest free percentage. In that case `rch doctor` suggests inspecting `/tmp`.
The optional `pressure_mounts_v1` object records `tightest` for the percentage,
`build` for capacity and `trigger` for the pressure decision. Worker capabilities
report `disk_mounts_v1` for the project, temporary and staging samples.
Each known mount has a `mount_point` and, where available, `fs_type`. Older
workers omit these details. The labels do not affect admission or slot limits.

### Worker Config Example

```toml
[[workers]]
id = "css"
host = "203.0.113.20"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 32
priority = 100
tags = ["fast", "ssd"]

# Optional literal absolute POSIX staging base for this worker. Isolated
# `--clean-overlay`, source-receipt and off-root jobs use this instead of
# [transfer].remote_base. Shared canonical mirrors keep [path_topology]; their
# builds put the completion receipt here, and Go builds also their caches. No
# build starts on this worker while the path cannot be created, for example on
# an unmounted drive.
# remote_base = "/mnt/build-storage/rch"

# Verified named tools. Each entry is a FIXED argv the worker runs as the
# configured user; a zero exit marks the tool present, anything else marks it
# absent. Unlike `tags`, which are an unverified naming convention, these are
# evidence — which is what lets `--require-tool` gate worker selection.
tools = [
  { name = "clang",  command = ["clang", "--version"] },
  { name = "ld.lld", command = ["/usr/bin/ld.lld", "--version"] },
]
```

For a macOS worker, `remote_base = "/Users/builder/rch-staging"` lets isolated
jobs use writable host storage without requiring the dispatcher's Linux paths.
The path must be literal and absolute with at least two components; `~`, relative
paths, traversal, and Windows-worker overrides are rejected. Spaces are allowed,
and the dispatcher's environment is never used to expand the value. Omit it to
retain the global staging base.

Go jobs that use a managed external runtime place their caches, scratch space
and private build output under the worker's `remote_base` even when the source
stays in the canonical mirror. An explicit `[remediation.pooled_target] store_base`
takes precedence for both Go runtimes and pooled Cargo targets. Ordinary Cargo
pools stay in the mirror when `store_base` is unset.

For a configured worker base, `rch-wkr capabilities --staging-root <path>`
checks write and search access without creating directories. If the base is
missing, the worker checks its nearest existing parent. An inaccessible base
leaves staging capacity unknown and blocks admission. Check the mount and
permissions as the worker's SSH user.

`rch workers probe <id>` requests the same staging measurement as the daemon.
For a disabled worker, `rch workers probe <id> --verify-disabled disk --min-free-gib 16`
checks that the staging volume also has at least 16 GiB free. A missing, invalid
or wrong-path reading leaves the review inconclusive unless another filesystem
already falls below the requested minimum. The probe never enables the worker.

Selection, source preflight, and durable admission use the same resolved root.
A live reload affects new admissions; a running or recoverable job keeps its
original worker endpoint, source namespace, target paths, and output locations.
Changing this setting does not relocate existing namespaces or clear topology
failures recorded for an old root. `rch admit` previews the same placement rule.
The worker override also selects the staging root for the daemon's
`[cache_cleanup]` sweep. Canonical shared mirrors, Windows staging and
cache warming keep their own configuration.
Worker capacity telemetry still uses the configured capability roots. Existing
global disk-pressure and unknown-capacity refusals remain in force, even if a
different staging volume has space. The native job supervisor checks the actual
selected source and output filesystems before launching the workload.

Names must be ASCII letters, digits, `-`, `_`, `.` or `+`: a name carrying a
space or `=` could not survive the probe's fact format and would be read back
as a different name, so it is refused when the config loads rather than
becoming a capability lie. `rch workers capabilities --refresh` reports the
results under **Named tools** as `verified:` and `failed:` — a declared probe
that fails is a different operational state from one that was never declared,
and only the first points at a broken worker.

There is deliberately no general remote-shell probe API. A caller that could
ask a worker to run an arbitrary command "to check for a tool" would be a
remote execution primitive wearing a capability-probe hat; declaring the argv
in operator config keeps the set of probe commands finite and reviewable.

### Worker Execution Policy (Linux workers)

A worker can lower the priority of the builds RCH runs on it, or confine them
to a systemd slice, independently of `rchd`'s own service settings. The policy
is set on the worker, in exactly one of these files:

- `/etc/rch/worker-execution.conf`, owned by root, or
- `~/.config/rch/worker-execution.conf` of the SSH user, owned by that user or
  by root.

```ini
version=1
nice=10
systemd_slice=jobs.slice
systemd_manager=user
```

`version=1` is required, plus at least one of `nice` (-20 to 19) and
`systemd_slice` (an existing, active `*.slice` unit). `systemd_manager` (`user`,
the default, or `system`) names the manager that owns the slice and is only
valid together with `systemd_slice`. Every setting in the file is enforced
before the build starts. The launch is refused, never run unconfined, when the
file is unsafe (not a regular single-link ASCII file of at most 8 KiB, writable
by group or others, wrongly owned), has unknown or duplicate keys, or exists in
both places, and when enforcement fails (no `busctl`, `systemctl` or `timeout`,
an inactive slice, a failed priority change, a cgroup placement it cannot
confirm, or a non-Linux worker). The launcher writes the cause to its stderr as
`RCH_WORKER_POLICY_REFUSED:<reason>`, and what it applied as
`RCH_WORKER_EXECUTION_POLICY:nice=…,slice=…,manager=…,scope=…`.

With a slice, RCH attaches the build's existing process-group leader to a
transient scope in that slice, so the watchdog, cancellation and recovery keep
working, and cleanup covers the whole cgroup. Without a policy file, builds run
as before.

The policy covers the tracked build payload only. Source sync, pre-launch
package bootstrap and untracked execution are not confined, so it does not on
its own make a shared developer machine safe to admit as a worker (#104).

Before enabling a Linux worker, inspect it by its exact ID from a Unix dispatcher.
This also works for an entry with `enabled = false` in `workers.toml`.

```bash
rch workers policy shared
rch workers policy shared --json
rch --schema workers policy
```

The command reads the launcher settings over SSH without changing worker state,
syncing files or starting a build. A successful inspection can still report
`data.execution_policy.status = "refused"`. Check `reason` in that case.
`absent` means neither file exists. `configured` shows the selected file
(`user` or `system`), nice level, slice and manager. Launch still has to verify
priority and cgroup placement. Missing or malformed policy evidence fails the
inspection.

Run the inspection from the project you intend to build. Like `rch admit`, it
detects scratch projects outside the canonical root automatically and respects
an explicit `RCH_CANONICAL_PROJECT_ROOT`.
Compare `mirror_root` with `staging_base` and inspect `source_topology` for the
worker's physical namespace check. Ordinary builds under the canonical root
still share that mirror. A worker's `remote_base` applies to isolated and
off-root layouts. A matching namespace alone cannot establish that the mirror
is separate from a live checkout.

---

## Output Modes

RCH auto-selects output mode by context:

- `hook`: strict JSON for hook protocol
- `machine`: explicit machine output (`--json`, `--format`)
- `interactive`: rich terminal rendering
- `colored`: ANSI-only when forced without TTY
- `plain`: text fallback

Environment controls:

- `RCH_JSON=1`, `RCH_HOOK_MODE=1`
- `NO_COLOR=1`, `FORCE_COLOR=1`, `FORCE_COLOR=0`
- `RCH_OUTPUT_FORMAT=json|toon`, `TOON_DEFAULT_FORMAT`

The CLI checks stderr separately for pretty and compact tracing. Use
`--no-color` or `--color=never` for plain diagnostics and `--color=always`
to force color. In auto mode, even an empty `NO_COLOR` disables color and
takes precedence over `FORCE_COLOR`. JSON logs and logs shared with a
rotating file stay plain. These controls do not strip a child's own colors.

JSON responses use a stable envelope (`api_version`, `timestamp`, `success`, `data`, `error`).

---

## Placement Controls

Worker placement, strict-remote, queue, wait-timeout, visibility, and target-dir
behavior are first-class, canonical controls — not folklore. The authoritative
list is discoverable at runtime (`rch capabilities --json`), and the resolved
plan for any command is shown by `rch diagnose <command> --json` under
`data.placement` (and in the human `Placement Controls` section):

| Control | Env (aliases) | Effect |
|---|---|---|
| Requested worker | `RCH_WORKER` (`RCH_WORKERS`) | Request specific worker(s) by id. Still passes capability/admission checks; an inadmissible requested worker is **refused** with a stable `RCH-Innn` reason code and a next action — never silently swapped. |
| Requested profile | `RCH_PRESET` | Named execution profile (recorded as `requested_profile`). |
| Strict remote (fail-closed) | `RCH_REQUIRE_REMOTE` or `rch exec --require-remote` | Refuse local fallback. Takes precedence over `RCH_FORCE_REMOTE`. Use the per-call flag to override local settings such as `force_local` and `cargo_run_local`. |
| Force remote | `RCH_FORCE_REMOTE` | Bypass the local-time and speedup checks for eligible commands. Classification, admission and local fallback policy still apply. |
| Queue when busy | `RCH_QUEUE_WHEN_BUSY` (default `1`) | Wait for a busy worker instead of falling back to local. Set `0` to disable. At startup the daemon reads `[queue] max_depth` (default 100, `0` for no limit). A build that finds the queue full holds no place. It asks again every 10 to 15 seconds while its wait budget allows. |
| Wait timeout | `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS` | The client waits 330 s by default for a queued compilation, or 6 h for `rch exec --job`. The daemon caps ordinary compilations at `[queue] timeout_secs` (default 300 s). Set the wait-specific variable to give a batch compilation a longer queue wait, up to 24 h. |
| Visibility | `RCH_VISIBILITY=none\|summary\|verbose` (`RCH_QUIET`, `RCH_VERBOSE`) | Hook output verbosity. |
| Target dir | `RCH_DISABLE_TARGET_REUSE` | Legacy unique-per-job remote target dir instead of the pooled, reuse-friendly dir. |
| Source-sync timeout | `RCH_SYNC_TIMEOUT_MS` | Per-attempt source-upload timeout in milliseconds (1000..=3600000). Unset uses the payload-aware default. This does not change remote Cargo or artifact-return timeouts. |
| Test-runner default | `RCH_REMOTE_TEST_THREADS` | `slots` (default), `off`, or a positive count capped by the current attempt's admitted CPU slots. Applies to remote Unix libtest/nextest execution, including runners launched inside jobs. |

A full queue can turn a build away even when some workers have free slots.
The refusal names the limit in effect when the daemon made that decision.
If a worker needs a larger disk reservation and the retry finds the queue
full, the client reports both causes. The daemon logs the first full-queue
refusal immediately and groups subsequent refusals into at most one warning
per minute.

A missed health check keeps a worker out of selection while the daemon
checks the connection again. A queued build keeps its place through that
miss. If two builds are waiting for one slot, the first can run once the
worker recovers. The second may still see `disk_headroom_awaiting_probe`
after the first finishes. The daemon needs a fresh disk reading before
it can assign that slot again. The original queue deadline still applies.

A build that must run remotely also waits when another build of its project
holds the only eligible worker. It keeps its place while that worker is out
of memory or its disk stalls, unless the problem has lasted longer than both
ten minutes and the build's wait limit. A shortage of free disk space does
not qualify for this wait. A full `/tmp` qualifies for the first ten minutes.

For example, `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS=1500 rch exec -- cargo test`
gives the client 1,500 seconds to receive a selection response. With queueing
enabled, it asks the daemon to keep the same queue entry for up to 1,499
seconds. This wait ends at admission. Source sync and compilation follow.
After two minutes, the oldest build with such a wait, or the oldest `--job`,
can hold one worker that is only short of free slots or disk space. Newer
builds are kept off that worker until it fits. It holds no worker on which
other dispatchers' builds alone reserve too much disk for it.
A build first waits for a worker with all the slots it asks for. After two
minutes in the queue, automatic selection can also use a smaller worker with
a free slot. An explicit worker request (`--worker`, `RCH_WORKER`,
`RCH_WORKERS` or `[routing] preferred_workers`) keeps the slot requirement
even if the list names every worker.

For example, suppose a four-slot build is waiting and both a two-slot worker
and a four-slot worker are full. With automatic selection, `rch queue` lists
both under `slots.insufficient`. With both workers explicitly requested,
the smaller one shows `slots.request_exceeds_capacity`. Freeing its slots
alone cannot admit that request.

Asking again after a `queue_timeout` refusal starts at the back of the queue, so
prefer one long wait to many short ones.
A build that still has no worker after 30 seconds says so once on standard
error, with the causes that `rch queue` lists for it. It is not hung.
A valid `RCH_DAEMON_RESPONSE_TIMEOUT_SECS` overrides the wait-specific
setting, including for queued requests, and does not opt a compilation into
the extended wait. Both the client and daemon must support batch queue waits.

The resolved plan reports `requested_worker`, `requested_profile`,
`effective_worker`, `strict_remote_policy`, `queue_policy`, `visibility_mode`,
`wait_timeout_ms`, `target_dir_policy`, the requested-worker admissibility
outcome, and a `diagnostics` list. Any control value that cannot be applied as
written (an unrecognized value or a superseded alias) surfaces a diagnostic
rather than being silently ignored.

The simulated selection also lists every worker the daemon considered, under
`data.worker_selection.inventory` (human output: `Inventory:` under `Worker
Selection (simulated)`). Each entry is `selected`, `eligible` (passed every
gate, ranked lower), `fallback_candidate` or `excluded`, with the selector's
reason and reason codes, for example `available slots 2 < 4`
(`slots.insufficient`), `not in the requested worker set`
(`selection.not_requested`), or a project exclusion such as
`project.live_checkout_fenced`. A daemon older than the client reports no
inventory after a successful selection.

### Remote test concurrency

Cargo's compiler job count does not limit test-runner concurrency. By default,
RCH exports `RUST_TEST_THREADS` for `cargo test`, `NEXTEST_TEST_THREADS` for
`cargo nextest`, and both for `rch exec --job`, using the positive CPU grant
for the current attempt. Jobs receive these defaults even without a disk
budget. Retries use their new admission grant. Windows workers and attempts
without a positive grant receive no test-thread default.

Configure this with `compilation.remote_test_threads = "slots"` (the default),
`"off"`, or a positive integer. A fixed value is capped by the admission grant;
for example, a setting of `8` produces a default of `3` when admitted with
three slots. `RCH_REMOTE_TEST_THREADS` overrides the configuration file.

Nonempty worker-session values, forwarded environment values, inline
assignments, and explicit runner flags retain their normal precedence. RCH
does not rewrite the workload's arguments. Nextest's environment setting
overrides `profile.*.test-threads`; use `"off"` to preserve a profile-only
choice, or specify the desired runner flag explicitly. These are harness
defaults, not CPU quotas: custom runners can ignore them, and multiple runners
started concurrently inside one job each inherit the same default.

---

## Monitoring and Observability

RCH exposes observability through daemon APIs and metrics:

- daemon health/readiness endpoints
- Prometheus metrics collection
- opt-in OTLP export of daemon request-duration metrics
- telemetry-backed worker SpeedScore history
- queue/build history, active alerts, cancellation metadata in status APIs
- an opt-in **tailnet status API** (`[api] bind = "tailscale"`): the daemon's
  full `/status` JSON over TCP, bearer-token gated, bound only to loopback or
  Tailscale addresses — so agents on other machines can ask a dispatcher "why
  are you local-only right now?" without ssh
- the **fleet dashboard** under `dashboard/` (encrypted static console + an
  agent endpoint `GET /api/fleet?view=problems|diagnose|help`); `rch web` opens it

#### Can this dispatcher take another build?

Suppose two workers have two slots each and one build is running. During a
maintenance drain, the existing build keeps its slot. The daemon answers
`/health`, both workers can still be healthy, and **zero slots are available
for new work**. If the drain times out and releases its hold while the build
is still running, three slots become available again.

| Question | Where to look | What the answer covers |
|---|---|---|
| Is the daemon responding? | `GET /health` | The daemon can answer requests, including during a drain. |
| Is there room for any new work? | `GET /ready` | HTTP 200 means at least one assignable slot on a worker with disk for a small build. HTTP 503 includes a reason. On the Unix socket, read the JSON `status` field. |
| Why is the pool unavailable? | `rch status --workers --json` | `data.daemon.readiness`, the admission record, and individual workers come from one status request. |
| Can this checkout use transparent offloading? | `rch check --json` | The CLI checks local policy and the Claude Code hook as well as the daemon's capacity and issues. |
| Can a worker run this particular command? | `rch --json admit -- cargo test --workspace` | A preview applies command requirements such as runtime, tools and project constraints. Only selection reserves slots. |

The daemon starts with each worker's **effective** slot limit. A worker
configured for eight slots might have a limit of three under disk pressure.
If two are occupied, it contributes one. The subtraction stops at zero if
the limit falls below the number already in use. Draining, disabled,
unreachable and critically pressured workers contribute zero. A degraded
worker can contribute slots if its connection is usable and its recent
success rate passes the normal or fallback threshold. An open circuit
contributes zero. A half-open circuit must have room for a trial request.
Reading readiness never spends that trial.

A worker's slots also count only if its disk has room for the smallest build
budget, 2 GiB, on top of the free-space floor and everything that running
builds have reserved there, including builds from other machines. A worker that
has not reported its disk yet contributes zero. A larger build can still find
no room in a pool that is ready.

After sampling workers, the daemon checks admission. A maintenance hold
(`restart_admission_barrier_active`), committed shutdown (`shutdown_committed`)
or failure to persist build ownership (`durable_ownership_uncertain`) sets
both `available_workers` and `total_available_slots` to zero. Inspect
`rch daemon admission status --json` for a hold. For an ownership failure,
inspect `rch daemon logs` before taking recovery action. If admission is open
and no slots qualify, `no_workers_available` directs attention to the worker
rows and `rch queue`. The reason is `disk_reserved` if slots are free, but
running builds have reserved the disk they would need. That clears when one of
those builds ends. An `rch` older than the daemon shows it as unknown
readiness.

For automation, capture the exit code even when `rch check` returns valid JSON.

```bash
rc=0
report=$(rch check --json) || rc=$?
printf '%s\n' "$report" | jq '.data | {status, readiness, issues}'
printf 'check exit %s\n' "$rc"
```

Exit **0** means ready, **1** means degraded, and **2** means unavailable
for transparent offloading. A pool consisting entirely of usable degraded
workers can return HTTP 200 and check exit 1. With `general.force_local` set,
the same pool can return HTTP 200 and check exit 2. The nested `readiness`
object describes shared capacity. The outer `status` includes this caller's
configuration. A pool that is only full, by slots or by reserved disk, also
returns 2, although nothing is wrong with the installation. `readiness.reason`
tells the cases apart. If every worker is reserved, `rch check` returns 2.
When reservations exist, `data.workers.pinned_only` lists their IDs
separately from `data.workers.unhealthy`.

The version 1 pool observation records `observed_unix_ms` at the start of
sampling. Compare `daemon_incarnation` and `maintenance_generation` with
the admission record in the same response. Each acquired hold advances
the generation, which stays advanced after release. A restart changes
the incarnation. The CLI and dashboard collector treat an observation
more than 30 seconds from their clock, an unsupported version or mismatched
counts as `readiness_unknown`. Check clock synchronization and request a
fresh sample. Older daemons can omit the observation, in which case clients
use available worker and slot information. A matching generation still
leaves room for another caller to claim the last slot.

The [fleet dashboard](dashboard/README.md) shows that sample under **Pool
observation** in the dispatcher drawer. In `/api/fleet?view=summary`,
read `pool_slots_available`, `pool_reason`, `pool_observed_ms` and
`maintenance_generation` together on the same `dev_machines` row. The
collector checks freshness when it takes the snapshot. A dashboard opened
ten minutes later still describes that snapshot. Query `/ready` directly
for a decision that depends on capacity right now.

#### Checking active builds

The fleet dashboard checks every reported active build and shows up to
40 per dispatcher, with stopped hooks and possible stalls first when
space runs out. In the agent API, `active_omitted` counts builds without
detail rows. A dispatcher can have complete detector coverage even when
some rows are omitted.

If `active_complete` is false, check `rch queue --json` on that dispatcher.
An incomplete list or a missing reading can leave a build's health unknown.
The dashboard still reports the stopped hooks and stalls it can identify.

#### Interpreting build locations

Suppose a dispatcher retains 100 completion records and returns 20 in its
status response. The fleet dashboard uses all 100 for its retained totals.
The dispatcher card and `/api/fleet` row use the 20 recent completions.
An agent asking for details sees the newest ten. The `basis` field still
reads `recent:20` because the counts include the entire status window.

If 17 records say remote, two say local and one lacks a location, the card
reads `17R / 2L / 1?`. An unknown location leaves the bar blank. Open the
dispatcher to see how many records have a completion timestamp and which
period they span. A quiet dispatcher can retain records for much longer
than a busy one, even when both store the same number of builds.

One command can leave a failed attempt on one worker and a successful
retry on another. A refusal before execution can leave no completion at
all. So these records cannot say what share of your commands is offloaded. A
machine can hold 100 remote records and no local one while a third of its
commands got no result.

For that share, read **Commands (24 h)** in the dispatcher's drawer or
`offload_pct` in the agent API. Both come from the `Commands` line of
`rch status`, which counts a command once, however many workers it tried. A
compile that never reaches `rch exec`, for example without a hook, is not in it,
and neither is a command that runs locally because of the configuration. A
dispatcher with an `rch` older than 2.1.51 has no share.

The fleet percentage needs a 24-hour report from every dispatcher and at
least one command owed a result. An idle dispatcher counts as reporting.
If a report fails or arrives incomplete, `offload_pct` is `null`. Check
`commands_dispatchers` for the number reporting and `collection_errors` on
the affected machine. Its workers and active builds can still be visible.

#### Reading fleet health across dispatchers

Two dispatchers can see the same worker differently. For example, an SSH
route can fail on a laptop while a build server still reaches the worker.
The [Prometheus rules](docs/observability/prometheus-alerts.yaml) group
worker health by `job` and `instance` so the build server cannot mask
the laptop's outage. Each scrape reads `rch_worker_state` from the current
pool, including workers that have stopped receiving probes.

The [Grafana dashboard](docs/observability/grafana-dashboard.json) counts
healthy and degraded workers as reachable. Draining, drained and disabled
workers appear separately in Worker Status. If all workers are drained,
the reachable count is zero and the outage alert stays quiet. If one
worker remains in service and becomes unreachable, the same count is zero
but the dispatcher raises an alert after two minutes. A reachable worker
can still lack a free slot or the toolchain for a particular build.

Set `rch_dispatcher="true"` on each Prometheus scrape target to catch a
failed first scrape. The [monitoring guide](docs/guides/monitoring.md#prometheus-alertmanager-rules)
explains how to distinguish a failed scrape, missing daemon metrics and a
target that disappeared from discovery.

#### Exporting request metrics

Enable OTLP metrics in the daemon's environment with `RCH_OTEL_ENABLED=1`
and `RCH_OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317` (OTLP/gRPC).
The endpoint falls back to `OTEL_EXPORTER_OTLP_ENDPOINT`. `OTEL_SERVICE_NAME`
defaults to `rchd`; `RCH_OTEL_EXPORT_INTERVAL_SECS` defaults to 30.
`rch_request_duration_seconds{entrypoint="rchd_api"}` records finite Unix-socket
request handling after parsing, including errors and cancellation. Event streams
and the separate HTTP API are excluded. The same observations reach Prometheus,
including when OTLP is disabled. Shutdown drains request tasks before a
best-effort final export. The banner reports exporter configuration, not collector
connectivity.

The same opt-in settings enable direct OTLP metrics export for both single-shot
`rch doctor --reliability` (including under `--quiet`) and continuous
`rch doctor --reliability --watch` sweeps. Its service name defaults to `rch`.
Each single-shot report or watch sweep emits one `rch_doctor_verdict_total`
observation, labeled with the actual verdict and scope (combined scopes use
`other`), and flushes before returning its original exit code. Reports whose
`daemon_unreachable` flag is true also increment
`rch_doctor_daemon_unreachable_total` once, even when several diagnostics report
the missing daemon. Non-passing findings (`info`, `warning`, `critical`) emit
`rch_doctor_diagnostic_total{code,severity}` using bounded code-class labels
(`known` for canonical `RCH-Ennn`/`RCH-Rnnn` codes, `other` otherwise). All five
doctor probes (`daemon_status`, `repo_convergence`, `helper_compatibility`,
`source_topology`, and `mirror_ownership`) emit
`rch_doctor_probe_duration_seconds{probe,result}` once per executed probe across
`completed`, `inner_error`, `timeout`, `panic`, and `cancelled` outcomes;
skipped probes emit nothing. Completed durations measure each probe's own
execution rather than time spent waiting to join other probes. With `--fix`,
each remediation step also emits `rch_doctor_fix_steps_total` and
`rch_doctor_fix_duration_seconds`, labeled by its actual outcome: `applied`,
`already_satisfied`, `would_apply`, `manual`, or `failed`. Dry-run previews
remain `would_apply`; they are never counted as applied changes. Durations
measure step execution, excluding the initial shared configuration load.
These CLI metrics are not forwarded to the daemon's Prometheus endpoint.

Observability is intentionally scoped to Prometheus + OTLP **metrics** only:
RCH does not export OTLP traces or logs, and the PreToolUse hook fast path
(`rch-hook` / `rch` hook mode) never initializes an OTLP exporter so hook
passthrough remains within its `<1ms` latency budget.

Quick checks:

```bash
rch status --workers --jobs
rch speedscore --all
rch doctor --json
```

On Linux boxes configured with `[general] role = "dispatcher"`, status and doctor
also report unmanaged local Cargo/rustc processes. The warning remains visible
while those processes run, including when the daemon is unavailable. Check
`rch shim status`, PATH order, and absolute-path toolchain Cargo invocations.
Processes descended from `rch` or carrying `rch`'s internal local-fallback marker (`RCH_CARGO_WRAPPER_BYPASS=1` with `RCH_CARGO_WRAPPER_ORIGIN=rch`) are excluded; a bare caller-set `RCH_CARGO_WRAPPER_BYPASS=1` is not excluded.

An alarm event is logged once per observed episode and clears after a successful
scan finds no unmanaged compiler processes. Status and doctor share a locked
one-byte latch at `$XDG_CACHE_HOME/rch/local-build-alarm` (normally
`~/.cache/rch/local-build-alarm`). Scan failures preserve the previous episode;
latch failures are reported without hiding current builds. Reliability doctor
includes this check in the `triage` scope and its default `all` scope.

#### Interpreting a local compiler count

`rch shim status --json` reports `compiler_survey` with the scan time, source,
scope, count and a short reason when the count is unknown. The Linux dispatcher
scan walks the visible process table and excludes zombies, processes descended
from `rch` and local fallbacks carrying both origin markers. It counts
**processes**. One Cargo invocation can have several `rustc` children, so
adding that number to the build history would count a single job many times.
A short compiler query can also appear between two scans.

The fleet dashboard collects the survey over SSH even when it reads daemon
status over HTTP. A fresh status response tells you when the daemon answered.
It says nothing about when the dispatcher last inspected its process table.
The dashboard checks the survey timestamp separately and displays the last
successful reading as history when a refresh fails. An unattended dispatcher
with a two-day-old reading of zero has an unknown current count. A worker
compiling on behalf of the fleet also has no dispatcher count.

Survey readings expire at 15 minutes. A failed refresh makes the current
count unknown immediately and forces another attempt on the next poll.
For example, `local_now: null` alongside `local_last_count: 3` means the
last successful scan saw three processes. Check `local_last_ms` for when
that happened and `local_reason` for why the count is unavailable. A raw
count from an older CLI cannot identify which processes RCH manages.

Use `compiler_surveys_known` and `compiler_surveys_total` alongside
`local_builds_running` in the agent summary. With three of four machines
reporting, two observed processes establish a lower bound of two. If those
three scans are clean, the fleet count stays `null` until the fourth machine
reports. The dashboard can report a fleet-wide zero only with complete,
current coverage.

---

## Testing and Validation

Workspace checks:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Reliability and E2E suites are provided under:

- `tests/`
- `tests/e2e/`
- `rch-common/tests/` (contract/reliability/perf suites)

If you are running CPU-intensive validation manually and want explicit offload:

```bash
rch exec -- cargo check --workspace --all-targets
rch exec -- cargo test --workspace
rch exec -- cargo clippy --workspace --all-targets -- -D warnings
```

When local fallback is not acceptable, set `RCH_REQUIRE_REMOTE=1` on the
`rch exec` process and keep the build command as direct argv:

```bash
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test --workspace
RCH_REQUIRE_REMOTE=1 rch exec -- cargo clippy --workspace --all-targets -- -D warnings
```

`rch exec --require-remote -- <cmd>` asks the same for one call without
touching the environment. Because it is always the caller's own request (the
cargo shim exports `RCH_REQUIRE_REMOTE=1` into every agent), it also outranks
config that would run the command locally (`force_local`, `enabled = false`,
the execution allowlist), as `--worker` does. A non-compilation command is
refused with `RCH-E301` instead of running locally; to run one on a worker, use
`rch exec --job -- <cmd>`.

### Measuring the cost of a repeat build

Time the whole request from submission until the caller can use its outputs.
Include the queue wait, source transfer, worker setup, Cargo, verification
and artifact retrieval. These stages can overlap. Adding up compiler times
can overstate what optimizing any one of them will save.

To isolate dependency reuse, run ordinary RCH and the worker-cache path on
the same worker with the same source, toolchain, flags and job count. Give
each run a fresh Cargo target so that Cargo's own fingerprints cannot explain
a skipped compiler. Record population and verification runs separately, then
alternate the two paths. Compare exit status and returned bytes before
comparing elapsed time.

The [worker-cache experiment](docs/rabs-rch-worker-cache.md) illustrates why
both checks matter. On the documented Linux build, eight registry metadata
outputs matched the ordinary build byte for byte. The warm cache run of
`cargo check --locked -j1 -p rabs-key` took 27.98 seconds. Ordinary RCH took
22.75 and 22.80 seconds. Reusing the dependencies worked, but the request
took longer. A larger project, a different worker or an already warm Cargo
target needs its own comparison.

### Parallel dependency uploads

Ordinary Cargo builds on Unix workers can upload up to eight independent
dependency roots concurrently while holding their durable source grant. Every
upload keeps checksum comparison and its existing transfer timeout, progress
reporting, and receiver safety checks. Source verification, compilation, and
retirement wait for all admitted uploads to finish. A failed upload stops new
admission, drains every upload already admitted, and enters the existing durable
preparation-cancellation protocol before another build can reuse those sources.

Overlapping source roots keep their original order. A worker destination with a
symlinked ancestor or an ambiguous physical directory identity uses the
exclusive upload path. Clean-overlay archive materialization and Windows
transfers keep their existing ordering. A positive `bwlimit_kbps` also keeps
uploads sequential so concurrency cannot multiply the configured bandwidth cap.

### Exact source-content receipts

Proof-oriented callers can require a single-worker, fail-closed source transfer
and retain the exact regular-file bytes admitted on that worker:

```bash
RCH_REQUIRE_REMOTE=1 rch exec --source-content-receipt -- \
  cargo test --locked --workspace
```

Receipt mode resolves the active Cargo path-dependency closure, stages its
roots beneath the configured worker build base, transfers with checksum
comparison, and reopens every selected file before and after the command.
Preflight initializes the isolated staging topology and skips canonical worker
repository convergence. The emitted
`rch.source_content_receipt.v1` JSON binds the worker and build IDs, exact
command digest and exit code, transfer filter policy, per-root file paths,
lengths, executable bits, SHA-256 digests, and content roots. Any unproved
dependency closure, transfer delta, worker verification error, local lasting
change, or local fallback refuses the invocation instead of emitting a
receipt. Receipt mode requires the Unix rsync transport.

One command yields at most one receipt. If a worker refuses the command before
it starts, for example because it is full, RCH tries again like for any other
build: it asks another worker or waits. Each try checks and uploads the source
anew, and the receipt names the worker and build that ran the command. Some
other failures end the command at once, for example an upload that stalls. Once
it may have started, RCH never repeats it.

While holding the source grant, receipt verification uses rsync to check the
selected namespace and metadata, then independently verifies every worker file
against the captured SHA-256 manifest and recaptures the local inputs. This
avoids a duplicate full-file rsync checksum pass during verification. Uploads
still use checksum comparison, and verification without a source grant retains
the checksum barrier. Equal size and timestamps never establish byte identity.

Clean-overlay builds can request the same byte-level proof:

```bash
rch exec --base HEAD --clean-overlay --overlay-path src/lib.rs \
  --source-content-receipt -- cargo test --locked
```

The manifest covers the complete selected Git archive plus the exact files
transferred by the explicit overlay filters. Unselected working-tree edits
never become receipt inputs. `--no-overlay` proves the committed tree and its
pinned submodules; each `--dependency-base PATH=REV` adds its own selected root.
The filter policy records the commit, tree, invocation directory, pinned
submodules, overlay paths, and fingerprint separately from the rsync rules,
because those rules select only the live overlay. Every selected
file is checked on the worker before and after execution, including committed
files that are absent or dirty in the local checkout. Receipt mode preserves
the clean-overlay source/target pair's stable paths and warm compiler cache.
An additional read-only namespace check rejects extra worker files, symlinks,
or directories, including in base-only runs. Only RCH-owned runtime paths and
the exact root archive transport file are exempt; selected source inputs that
overlap those exclusions refuse before upload. Missing selected paths also
refuse. Commands that leave source changes or outputs outside the owned runtime
paths therefore cannot produce a successful source-content receipt.

If the worker confirms the exit but the final source check fails,
`rch --json exec` reports `outcome: "source_receipt_error"` and the command's
`remote_exit_code`. RCH withholds the source receipt and exits with the
command's nonzero status, or 1 if the command succeeded. Check `fallback_reason`
for a count and sample of any rsync differences. In clean-overlay mode,
even a test log under a checkout-relative `target/` can change the source
tree. Write test output under the worker's `$CARGO_TARGET_DIR` instead.
Inspect the original wrapper with `rch jobs show <wrapper-id>` for pending
delivery or cleanup. Recovery cannot retroactively certify the source tree.

On Linux with target reuse enabled, supported Cargo commands use an owned
source/target pair. The source layout preserves sibling dependencies, selected
manifests, and enclosing workspace metadata under a stable
`source-content-pair-<key>/projects/` container. Every invocation materializes
fresh source files there while holding the pair and its complete source grant.
Uploads use checksums without deleting entries or running cache sweeps; the
read-only rsync barrier still rejects surplus selected files. Cargo's target
and build directories are bound to the granted pool outside that container.

An unchanged file can reuse its previous compiler-visible timestamp only when
the previous attempt completed its source-content verification. An interrupted
or unverified attempt forces fresh timestamps beyond the pool's artifacts on
the next invocation. After artifact delivery, the source container moves to
its recorded `.retained-<attempt>` sibling using Linux no-replace rename. The
job journal retains both paths before acquisition, so recovery can reconcile
an interrupted move without replacing an existing retained tree. The native Rust
`rch-wkr source-retain` helper and Linux `RENAME_NOREPLACE` capability are
checked before source ownership is acquired.

While the worker target reaper is enabled, `rchd` removes these siblings once
they are more than 12 hours old. A sibling stays, at any age, while a source
claim covers it, a process uses it, something is mounted in it, or it contains
a `.sbh-protect` marker or a Git repository. A check that cannot be completed
also keeps it. The daemon log names every removal and counts what was kept.

To see what a worker holds, run `rch gc --retained --workers ID`. Its
`retained_sources` section lists every sibling with its age, its size and whether
a source claim covers it. A file that several siblings share counts only in the
first of them. This removes nothing, not even with `--apply`.

Two things do not keep a sibling. One is a `.sbh-protect` that was uploaded with
the project, which is one that has not changed since the first job there began.
The other is a repository that the build itself made, in `.rch-tmp` or another
folder of RCH's own, or in `target` after that job began. To keep a finished
sibling, put a `.sbh-protect` in it. If its project uploads one to the same
place, `touch` that one. A sibling in which no job ran, or on a worker whose
`stat` cannot tell when a file was created, is kept by any marker.

The same pass saves space in the siblings that stay. In one that became final
less than six hours ago, a file with the same path, content, mode and owner as in
the sibling before it becomes a hard link to that file, so it takes its older
modification time. Neither of the two may be claimed, in use or marked
`.sbh-protect`. A sibling changed in this way can stay up to about six hours
longer. The daemon log counts these siblings and the space saved. A worker with
an older `rch-wkr` skips this step.

This owned route validates Cargo manifests and configuration against the
captured transfer inventory. Relative and absolute `--manifest-path` and `-m`
selectors map into that inventory, including attached (`-mcrates/app/Cargo.toml`),
equals (`-m=crates/app/Cargo.toml`), and grouped (`-qm crates/app/Cargo.toml`)
forms. Planning, source relocation, artifact selection, and worker scheduling
use the same manifest operand; duplicate or incomplete selectors refuse.
File-based `--config`, custom target-specification
files, directory-changing wrappers, and caller overrides of managed output
paths or Cargo home currently refuse before execution. Other Unix platforms,
invocations with `RCH_DISABLE_TARGET_REUSE=1`, and external Cargo drivers such
as Nextest, Zigbuild, and xwin retain invocation-unique staging paths. The
owned route currently covers the built-in build, test, check, documentation,
benchmark, and verified packaging families, plus Clippy.

The receipt is emitted after the remote command and its post-command source
barrier, but before ordinary artifact retrieval completes. Artifact-grade
callers must therefore retain both the receipt and the later successful
retrieval/terminal transcript; the receipt alone is not proof that build
artifacts reached the caller. A recursive local mutation watcher is still
needed when transient edit-and-restore (ABA) detection is part of the caller's
source-stability contract.

### Clean Git overlays for shared working trees

`rch exec` can build an immutable committed tree plus an explicit, repeatable
set of local paths without transferring unrelated working-tree changes:

```bash
RCH_REQUIRE_REMOTE=1 rch exec \
  --base HEAD \
  --clean-overlay \
  --overlay-path src/lib.rs \
  --overlay-path tests/focused.rs \
  -- cargo test --test focused

RCH_REQUIRE_REMOTE=1 rch exec \
  --base HEAD \
  --clean-overlay \
  --no-overlay \
  -- cargo check --workspace --all-targets
```

The client resolves `--base` to a commit object, streams that Git archive into
a fresh isolated worker path, and then uploads only the literal repository-
relative `--overlay-path` selections. Modified and untracked files are
supported, together with selected deletions of tracked regular files and
directories containing only regular files. A directory selection also includes
tracked files and subdirectories removed within that directory. Deleted entries
are omitted from the composed archive and source receipt; no deleting rsync is
used, and cached source bases remain intact.

The selected files are copied to a private temporary directory when the command
starts, and the build uses that copy. Editing, deleting or replacing them while
the build waits for a worker neither stops it nor reaches it; run the command
again to build the newer files. The copy is removed when the command ends, or by
a later clean-overlay run if it was killed. Go builds still read `go.mod`,
`go.sum`, `go.work` and `go.work.sum` from the checkout once a worker is chosen.

For a rename, select both the old and new paths, or select their containing
directory. Selecting only the destination keeps the unselected original from
the base. For example, after renaming `src/old.rs` to `src/new.rs`:

```bash
rch exec --base HEAD --clean-overlay \
  --overlay-path src/old.rs --overlay-path src/new.rs \
  -- cargo check
```

Missing paths that were not present in the base, absolute/traversing paths,
Git metadata, non-ASCII/backslash/control-character paths, case-only or otherwise
ambiguous filesystem spellings, overlay symlinks, and Git archive
`export-ignore`/`export-subst` attributes fail closed. A selected directory may
become empty through admitted deletions; newly selected empty directories remain
unsupported. Exactly
one of one-or-more `--overlay-path` options or `--no-overlay` is required.
Clean-overlay mode also implies remote-only execution even when
`RCH_REQUIRE_REMOTE` was omitted, so a worker or transfer failure never falls
back to the ambient local tree.
Explicit clean-overlay execution also admits the read-only `cargo fmt --check`
diagnostic, which the ordinary interception classifier intentionally leaves
local.

On Unix workers, clean-overlay commands can start below the Git root. RCH
materializes the entire selected repository and executes from the corresponding
selected subdirectory. Cargo discovers the nearest selected ancestor manifest
and toolchain; dirty or untracked nearer files do not change that choice.
Relative command arguments, `--manifest-path`, `--dependency-base`, target
destinations, and job result directories retain their caller-directory basis.
`--overlay-path` always remains relative to the Git root:

```bash
cd crates/app/src
rch exec --base HEAD --clean-overlay --overlay-path crates/app/src/lib.rs \
  -- cargo test --manifest-path ../Cargo.toml
```

The invocation directory must exist in the selected base or overlays, with an
unambiguous spelling and no selected file or symlink ancestor. Trailing-space
directory names are refused. The receipt names the invocation directory, and
recovery keeps command/output locations separate from the full source roots.
Named Cargo JSON outputs use the full selected source root to map ancestor
manifests back to the caller, including after detached recovery. Source leases
and retirement retain the complete selected roots. Disk-growth accounting
still covers the full primary source root.

Initialized Git submodules are materialized recursively at the exact gitlink
commits in the selected base. Their dirty working files and current checkout
revisions do not affect the selected bytes. Each submodule must have the pinned
commit locally; RCH never fetches or updates a checkout during admission. Missing
pins, uninitialized or symlinked submodule roots, archive-transform attributes
or NUL-containing attribute files in any selected repository, and overlays
inside or containing a submodule fail closed. All clean-overlay compilers,
including direct `rustc`, validate selected symlinks before upload: targets must
exist inside the selected source inventory without escapes or cycles. The source
fingerprint and execution receipt bind every submodule path,
commit, and Git tree. Admission allows at most 1,024 submodules and 32 nesting
levels, including queued descendants. Composed archives preserve executable
permissions and symlinks and refuse case-aliased destination paths.

Admission reads pinned symlink targets, Cargo metadata, and archive attributes
in Git object batches per selected repository. Symlink resolution still uses
the complete selected inventory, so a linked Cargo configuration is read from
its pinned target even when that target has a different filename. Every batch
response must match the requested object ID, blob type, and exact byte framing;
missing objects, malformed responses, and bounded-resource failures refuse
admission. This reduces Git process startup work without consulting dirty
checkout contents or introducing a timestamp-based source cache.

On Unix workers, pooled Cargo builds use a stable source path paired with a
versioned target cache. After a successful clean-overlay build, the daemon
prefers the same eligible worker for that pool, even from another folder of
the repository. It restores that preference from recent build history after
a restart. An ordinary build or a different pool has its own preference.

While a job holds the pair, another job for that pool can run on a different
worker. On the same worker it waits for execution, artifact retrieval, and
source retirement to finish, even if CPU slots are free. Different pairs
remain independent. Source timestamps are refreshed beyond cached
artifacts so changed archive or overlay contents cannot appear older than a
previous build; registry and Git dependency caches remain reusable.
These paired builds also retain immutable Git archives in a private directory
inside the owned target pool. Each selected repository has a separate slot, so
primary and sibling dependency archives can stay warm together. Before reuse,
the worker checks the bounded cache header against the caller's requested
archive. A different identity is a miss without reading the old payload. A
matching archive is copied into the fresh source tree while its length and
SHA-256 are verified in one pass against the archive constructed by the caller;
only a verified private copy can proceed to extraction. A verified hit skips
the base archive upload; local archive creation
and source-content verification still run. The cache admits at most 64 slots
and 1 GiB including pending publications, and preserves the configured worker
free-space reserve. Capacity limits and untrusted staging ancestors fall back
to ordinary upload. Partial or corrupt cache files never count as hits.
When the dispatcher requests native reuse, a missing or incompatible
`rch-wkr git-archive-cache probe` stops transfer before source setup. Deploy a
matching worker binary in that case.
Cache files are excluded from artifact retrieval, including priority includes
and recovery. Workers without durable paired source/target ownership continue
to use ordinary archive uploads.

If transfers repeatedly report `BypassUnavailable`, run the following check
as the build user on the worker. Substitute the worker's effective
`remote_base` if it differs from the default.

```sh
rch-wkr git-archive-cache inspect-root /data/tmp/rch
```

The check opens existing directories without following symlinks or creating
paths. It reports the first blocking component and exits 74 on refusal. Each
ancestor must belong to root or the build user. Group or other write access
requires the sticky bit. A `TRUSTED` result covers only the inspected chain.
Check deeper source and target parents separately if needed. The job still
checks the actual roots, private cache, filesystem support and free space.
Older v1 workers can serve archives without supporting `inspect-root`.
Coordinate any staging changes with the operator because the base also
selects target pools and must match the worker's cleanup policy.

Clean-overlay execution also pins Cargo's `build.build-dir` to its assigned
target directory, overriding ambient and command-line Cargo configuration.
Explicit `--build-dir` options are refused. This placement applies to isolated
builds too, so disabling target reuse cannot inherit shared intermediates.
Managed placement currently supports built-in Cargo build commands and Clippy.
Other compiling Cargo subcommands, including Nextest and Zigbuild, are refused
in clean-overlay mode.

An interrupted pair retains its ownership marker and refuses further reuse,
even if its SSH lock connection disappears. Inspect the prior job before
recovering that pair, or use `RCH_DISABLE_TARGET_REUSE=1` for a fresh isolated
build. Non-Cargo Windows clean-overlay jobs also use isolated targets. The ownership
marker protects against process interruption; it is not a power-loss durability
guarantee.

Clean-overlay materializes the primary Git repository and explicitly bound
sibling repositories. In-repository Cargo workspace members are present in the
archive. Before Cargo starts, selected
manifests, configuration, symlinks, and command-line path overrides are checked
against the selected Git base and overlays. Escaping paths are refused with
`RCH-E413`; retained sibling directories on the worker cannot supply those
dependencies. To include a sibling Git repository, bind its revision explicitly:

```bash
rch exec --base HEAD --clean-overlay --no-overlay \
  --dependency-base ../dep=HEAD -- cargo test
```

Repeat `--dependency-base PATH=REV` for every external root, including transitive
dependencies. Each revision resolves to a commit before worker selection; dirty
files in those repositories are excluded. The selected repositories must be
siblings of the primary Git root. They are staged under one owned container,
preserving `../dep` references, and the execution receipt names each commit,
Git tree hash, and remote path. All roots share the same execution lease and
are retired together. Cross-repository symlinks and non-sibling layouts are
currently refused.

Manifest semantics follow the selected entrypoint's workspace members and local
dependency closure, including dev, build, target-specific, optional, inherited,
patched and replaced path dependencies. Unreferenced Cargo manifests remain
transferred fixture bytes; naming the same fixture as a member, dependency or
entrypoint activates the same containment and source checks. Workspace excludes
are literal directory prefixes; explicit members override them, while excluded
default members stay excluded. Exclusions never hide actual path dependencies.
Legacy Cargo dependency-table and package-table aliases retain these checks.
Workspace pointers in selected ancestor packages activate their captured root
too; absolute, absent, aliased or non-workspace targets refuse before Cargo.
Selected manifest-file symlinks are refused because resolving their bytes must
not change Cargo's relative source base; unreferenced aliases remain data.
All inventory paths/symlinks and selected Cargo configuration retain their
containment checks. File-based `--config`, configuration includes, and changes to Cargo's
working directory through `-C` or wrapper `--chdir` are refused. On the worker,
selected ancestor configuration within the primary Git root is allowed;
Cargo-home configuration and configuration above that root are refused before
Cargo starts, even if harmless. Cargo clean-overlay jobs require a Unix worker for this
check. These checks do not sandbox arbitrary file reads by build scripts.
The client re-fingerprints overlays after upload and refuses execution if their
contents changed during admission or transfer.

Do not batch several Cargo commands behind a shell wrapper such as
`rch exec -- bash -lc "cargo test ... && cargo test ..."`. Shell-wrapped
commands are classified as non-compilation for hook safety. Under
`RCH_REQUIRE_REMOTE=1`, RCH refuses that local fallback before executing the
shell and reports `RCH-E301`; without the env var, ordinary non-compilation
commands may still run locally. For several focused checks, run separate direct
`RCH_REQUIRE_REMOTE=1 rch exec -- cargo ...` invocations.

---

## Security Model

The first two points describe ordinary RCH build dispatch. Explicit
`rch exec --job` and configured [job rules](#opt-in-job-interception)
can authorize workloads outside the build classifier. Treat worker access
as permission to run project code, including build scripts and tests.
The optional shared canonical coordinator uses its own pinned mutual TLS
connection.

- Transport uses SSH.
- Worker commands are constrained to classified execution paths.
- Sensitive field masking and structured error taxonomy are built in.
- `rch update` requires a checksum and an authenticated archive signature.
  It checks a published `.minisig` against its pinned key (`69B3955C8D2E62A8`
  since 2.1.0, previously `1BBD79B28BF718D0`). It also verifies a published
  Sigstore bundle when `cosign` is installed. A failed check stops the update.
  The insecure `--skip-verify` override skips signatures and permits a missing
  checksum. It still checks a published checksum.
- `rch update --dry-run` selects the core archive for this platform and lists
  its checksum file. This checks release metadata only. The actual update
  downloads and verifies the bytes before replacing binaries.
- Hook path remains fail-open to avoid deadlocks/stalls.

For downloaded archives, [`install.sh`](install.sh) checks SHA-256 and
verifies an available Minisign signature against the pinned release key
when Minisign is installed. A bad signature fails verification. Set
`RCH_REQUIRE_SIGNATURE=true` or pass `--require-signature` to reject missing
verification as well. This check covers the archive. Review the installer
itself before executing it. Source builds use the checkout and Cargo's
dependency resolution.

The installer can build from the selected source tag if no suitable core
archive is available. A checksum mismatch or a failed signature check stops
the download path. With `--offline`, authenticate the local archive and any
companion RABS archive before handing them to the installer. The offline
path skips release lookups, signature and skill downloads, automatic fleet
sync and `doctor`. A local companion skill can still be copied. A running
daemon can contact configured workers independently. For a fresh staging
directory, use `--skip-daemon` to leave the daemon stopped.

Before activating RABS, the installer checks that each selected core binary
can run, reports its own name and agrees on the package version. Core
destinations must be regular files or unused names. The installer refuses
directories and symbolic links. Run `bash install.sh --verify-only --with-rabs`
to repeat the version and launcher checks without downloading a release.

On Linux GNU, you can test authenticated release archives in a temporary
home directory. Place the matching `rabs-*.tar.gz` beside the core archive,
or set `RCH_OFFLINE_RABS_TARBALL` to its path. This test runs the supplied
executables, checks all nine sidecar links, then verifies the active
generation in a fresh installer process.

```bash
RCH_INSTALL_E2E_ONLY=native-rabs RCH_INSTALL_E2E_ARCHIVE=/path/to/rch-release.tar.gz \
  bash scripts/e2e_install_test.sh
```

For a staged release, check the archives without executing their contents.
The default core targets are Linux x86-64, Linux ARM64 and macOS ARM64.
Add `--require-rabs` to require the Linux x86-64 GNU sidecar and its matching
core archive. The check verifies SHA-256, archive contents, the RABS target
architecture and wrapper unwind symbols. Verify release signatures separately.

```bash
bash scripts/check_release_assets.sh --dir artifacts --tag v2.1.44 --require-rabs
```

For an existing release, replace `--dir artifacts --tag v2.1.44` with
`--gh-release v2.1.44`. This uses `gh` to download the archives and checksum
files into a temporary directory and runs the same checks.

Operational recommendations:

1. Use workers you control.
2. Use dedicated SSH keys for worker access.
3. Keep workers patched and isolated.
4. Enable telemetry/alerting for production-like use.

---

## Limitations

- Designed around SSH-based Linux worker environments.
- Tooling assumptions are strongest for Rust and selected build/test commands.
- Remote performance gains depend on network + worker capacity + project shape.
- The fleet dashboard (`dashboard/`) needs Node and a static host (Vercel/Pages); its live path needs a Vercel Blob store and `rchd`'s `[api]` listener on a tailnet.
- The [public site](https://rch-tool.com) runs RCH’s classifier and hook preview in the browser. The [site build](site/README.md) checks the source revision and the JavaScript and WebAssembly digests for each demo before rendering.

---

## FAQ

### Does RCH block my command if the daemon/workers fail?
No. It fails open and allows local execution.

That is the ordinary best-effort case before launch. `--require-remote`,
required tools and requests for exact source receipts can require refusal.
If a durable command may already be running, consult the
[retry guidance](#when-a-retry-is-safe) before submitting it again.

### Why did a warm worker still run rustc?

The scheduler estimates locality from prior work. Cargo then checks its
own target fingerprints. RABS only sees compiler actions that reach its
wrapper, and it can require a verification execution for a matching key.
Check the daemon's build and policy, then the action key and serving
decision. A fast build alone cannot distinguish these paths.

### Why did a dry run and a later collection disagree?

A plan describes one snapshot. A pin acquired after the preview can protect
an entire dependency chain by the time the owner runs collection. Compare
the same store, mode, budget and explicit holds, then inspect the executed
sequence in `rch rabs gc history`. The number of rows printed is a separate
display limit.

### Can I force local or force remote per project?
Yes, via `.rch/config.toml` (`general.force_local` / `general.force_remote`).
To keep only `cargo run` local, use `compilation.cargo_run_local`.

### Is queue/cancel supported?
Yes. Use `rch queue` and `rch cancel`.

### Can I inspect why a command is or is not intercepted?
Yes. Use `rch diagnose "<command>"`.

---

## About Contributions

Please don't take this the wrong way, but I do not accept outside contributions for my projects. You can still open issues and PRs for discussion/proof-of-fix, but I review and re-implement changes independently.

---

## License

MIT License **with an OpenAI/Anthropic rider** — this is not ordinary
OSI MIT: no rights are granted to the restricted parties named in the
rider. See [LICENSE](LICENSE) for the exact, controlling terms
(SPDX: `LicenseRef-MIT-OpenAI-Anthropic-Rider`).
