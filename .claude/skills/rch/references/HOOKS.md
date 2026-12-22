# Hook Integration

## Contents

- [Execution Flow](#execution-flow)
- [Installation and Status (per agent)](#installation-and-status-per-agent)
- [Hook Protocol](#hook-protocol)
- [What Gets Intercepted](#what-gets-intercepted)
- [What the Hook Never Does](#what-the-hook-never-does)
- [Quick Hook Tests](#quick-hook-tests)
- [Performance, Safety, Self-Healing](#performance-safety-self-healing)

## Execution Flow

```text
Agent PreToolUse (Bash) -> rch-hook, or rch without a subcommand (JSON on stdin)
        |
        +-- non-Bash tool / non-compilation -> empty stdout (allow unchanged)
        +-- compilation -> allow with rewritten command: "rch exec -- <original>"
                            (a leading `cd X &&` is preserved: "cd X && rch exec -- cargo check")
        |
        v
rch exec runs: daemon selection -> sync -> remote execute -> artifacts back -> exit code
        (fail-open to local on any pre-execution failure unless strict remote)
```

The hook only *classifies* (sub-ms for non-compilation, low-ms for
compilation); the remote work happens in the rewritten `rch exec` process.
Scripts, CI and agents without an active hook are covered by the cargo shim
instead (Cargo only) — `SHIM.md`.

## Installation and Status (per agent)

```bash
rch hook install | status | test | uninstall      # Claude Code (~/.claude/settings.json)
rch agents list [--all]                            # detected agents + hook support level
rch agents status [<agent>]
rch agents install-hook claude-code|gemini-cli|codex-cli [--dry-run]
rch agents uninstall-hook <agent> [--dry-run]
```

| Agent (kebab id for `install-hook`) | `kind` / `agent` in JSON | Config path | Hook support |
|---|---|---|---|
| `claude-code` | `ClaudeCode` | `~/.claude/settings.json` | Full (PreToolUse) |
| `gemini-cli` | `GeminiCli` | `~/.gemini/settings.json` (`BeforeTool`) | Partial: rch registers the hook but can't tell whether Gemini runs it. Check it in Gemini `/hooks`. |
| `codex-cli` | `CodexCli` | `~/.codex/config.toml` or `hooks.json` | Partial: Codex runs the hook only after the user approves it in Codex `/hooks`; rch never does. `rch agents status codex --verify` shows what Codex 0.179.0 sees. |
| `continue-dev` | `ContinueDev` | `~/.continue/config.json` | Partial (installable) |
| `cursor`, `windsurf`, `aider`, `cline` | … | detection only / none | cannot install; use the shim |

(`agents status` / `hook status` JSON print the PascalCase `Debug` name on
both 1.0.58 and main, even though `AgentKind`'s serde rename is kebab-case; the
kebab ids are what the CLI *accepts*.)

Installed Claude Code entry:

```json
{ "hooks": { "PreToolUse": [ { "matcher": "Bash",
    "hooks": [ { "type": "command", "command": "/absolute/path/to/rch-hook" } ] } ] } }
```

`rch hook install` re-resolves the absolute path; re-run it after moving the
binary. Claude Code loads hooks at startup — restart the session after
installing. With `[self_healing] daemon_installs_hooks = true` (default) the
daemon re-installs a missing hook on start.

## Hook Protocol

Input on stdin:

```json
{"tool_name":"Bash","tool_input":{"command":"cargo build --release","description":"..."},"session_id":"optional"}
```

Output on stdout — one of:

1. **empty** → allow unchanged
2. rewrite:
   ```json
   {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",
     "updatedInput":{"command":"rch exec -- cargo build --release"}}}
   ```
3. deny (rare, policy-level):
   ```json
   {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}
   ```

Hook stdout is protocol-clean by construction: the exec result envelope is
never emitted on the hook path, and diagnostics go to stderr.

## What Gets Intercepted

Observed against 2.1.48 (`scripts/protocol_test.sh` reproduces). The rows marked † need
a release after 2.1.49; up to 2.1.49 those lines are left alone:

| Command | Result |
|---|---|
| `cargo build\|check\|clippy\|doc\|test\|nextest run\|bench\|run`, `rustc` | rewritten (`cargo run` included) |
| `RUST_BACKTRACE=1 cargo test`, `env X=1 cargo build` | rewritten with the env prefix preserved *inside* the command |
| `cd /data/projects/x && cargo check` | `cd … && rch exec -- cargo check` |
| `cargo build --release 2>&1 \| tee build.log`, `cargo build \| wc -l` | rewritten if the consumer is a benign pager (`tee head cat grep less more tail wc rg`); any other consumer or an input redirect → not intercepted |
| `cargo build 2>&1 \| grep error \| head`, `cargo test \| sed … \| cut -c1-200` † | rewritten: several stages are fine if each is a benign pager or one of `awk cut sed sort tr uniq` |
| `cargo build &` | rewritten (`rch exec -- cargo build &`) — backgrounding is *not* an exclusion |
| `cargo build && cargo test` | every build in the chain is rewritten |
| `cargo build ; cargo test`, `cargo build \|\| echo failed`, `cargo test && echo ok`, `cd x && cargo check 2>&1 \| tail -5`, several lines † | every build in the list gets its own `rch exec -- `; all other text stays as it is |
| a line with a heredoc, `( … )`, `{ …; }`, `$(…)`, backquotes, a loop, `if`, `case` or a function | **not intercepted** as a whole. The shim still catches `cargo` here, but not `bun`, `go` or `make` |
| `export PATH=/usr/bin; cargo build` | **not intercepted**: `rch` might not be found there. `export PATH="$HOME/bin:$PATH"` is fine |
| `export RUSTFLAGS=…; cargo build`, `source .env; cargo test`, `set -a; …` | **not intercepted**: the variable would not reach the worker. Write it in front of the build. In an `&&` chain that ends in a plain build it is still rewritten, and the variable is lost unless `[environment] allowlist` names it |
| `gcc/g++/clang/clang++`; `make`, `cmake --build`, `ninja`, `meson compile` | rewritten (no runtime requirement) |
| `bun test`, `bun typecheck`, `tsc` | rewritten; require a worker with Bun / Node — otherwise `rch exec` falls open with `[RCH] local (no workers with Bun installed)` |
| `go build\|test\|vet`, `nix build\|nix-build\|nix flake check\|nix develop -c …\|nix shell -c …` | rewritten if `execution.allowlist` has the tool. The default list does. A config file written by an older rch can lack `go`, `nix` or `tsc`; the command then runs locally with `[RCH] local (command 'go' not in execution.allowlist)`. Check with `rch config get execution.allowlist`. The runtime gate applies inside `rch exec` (`no workers with Go installed`) |
| `cargo fmt --check` | not compilation (local); admitted only via `rch exec --clean-overlay` |
| `cargo install\|clean\|metadata`, `bun install\|add\|remove\|run\|build\|dev\|x`, `nix run\|repl\|profile\|flake update\|store gc`, `nix-env`, `nix-shell` | never intercepted |
| `sh -c 'cargo …'`, `bash -c "cargo …"` | the inner command is classified and the shell wrapper is **dropped**: rewritten to `rch exec -- cargo …` |
| `bash -lc "cargo …"` (any extra flag before `-c`) | not compilation at the hook; the **shim** still catches the inner `cargo` when it resolves via PATH; a direct `rch exec -- bash -lc "cargo …"` is refused (`RCH-E301`) |
| `bun test --watch` and other watch forms | never intercepted |

Inline `RCH_*=…` prefixes are **part of the command text**, not the hook's
environment — `RCH_ENABLED=0 cargo build` is rewritten like any other build.
To keep a project's builds local, use `.rch/config.toml`
`[general] force_local = true`; the cargo shim honors it too. For one build, write
`RCH_SHIM_LOCAL_IDE=1` in front of it. The shim always runs that build locally; the
hook leaves the line alone in releases after 2.1.49 †, and up to 2.1.49 it rewrites a
single command and an `&&` chain anyway. Do not add `RCH_CARGO_WRAPPER_BYPASS=1`,
which the shim refuses.

## What the Hook Never Does

- Sets `--job`, `--clean-overlay`, `--source-content-receipt`, or `--json` on
  the rewritten `rch exec` — those are explicit operator/agent choices.
- Injects `[layer0]` Cargo profile settings (exec-only).
- Blocks a build: any classification/config/daemon failure allows local execution
  (unless the box/env is strict remote — then `rch exec` refuses, not the hook).

## Quick Hook Tests

```bash
printf '%s\n' '{"tool_name":"Bash","tool_input":{"command":"cargo build --release"}}' | rch
printf '%s\n' '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | rch      # empty stdout expected
rch hook test                                                                      # built-in integration test
scripts/protocol_test.sh "cd /data/projects/x && cargo check" "go test ./..."
RCH_LOG_LEVEL=debug rch hook test
RCH_LOG_LEVEL=debug rch diagnose "cargo test --workspace"
```

## Performance, Safety, Self-Healing

- Budgets: non-compilation decision < 1 ms, compilation decision < 5 ms
  (log warnings when exceeded).
- Hook-side daemon auto-start (`[self_healing] hook_starts_daemon`, cooldown
  30 s, lock at `${XDG_RUNTIME_DIR:-/tmp}/rch/hook_autostart.*`); disable per
  invocation with `--no-hook-auto-start` or `RCH_NO_SELF_HEALING=1`.
- Every fail-open is recorded in the incident ledger (`RCH_STATE_HOME`) and
  summarized in `rch status --remediation`.
