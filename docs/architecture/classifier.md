# 5-Tier Command Classifier

## Overview

The RCH classifier determines whether a command should be executed locally or remotely. It uses a 5-tier system optimized for fast rejection of non-compilation commands while accurately identifying compilation workloads.

**Design Goals:**
- 99% of commands are non-compilation; reject them in <0.1ms
- Compilation decisions must complete in <5ms
- Precision over recall: false positives are catastrophic, false negatives are acceptable
- Fail-open: on any error, allow local execution

## Tier Descriptions

### Tier 0: Instant Reject

**Latency:** ~0.01ms
**Purpose:** Reject empty or malformed commands immediately

- Empty command string → reject
- Non-Bash tool → pass through (only Bash commands are classified)

```rust
if command.is_empty() {
    return Classification::not_compilation("empty command");
}
```

### Tier 1: Structure Analysis

**Latency:** ~0.1ms
**Purpose:** Find the builds in a shell line that can run on a worker without changing the rest

`classify_command` answers for one command, including `cd x && cargo build`,
`bash -c "cargo build"`, a log redirect, `&` and a pipe into a pager such as `tail`.
`rch exec` and the daemon rely on it. The hook asks `classify_shell_line`, which also reads
lists joined by `;`, `&&`, `||`, `&` or line breaks and marks each build in them.

**Leaves alone:**
- A build whose output feeds a program that is no plain reader: `cargo build | sh`
- A build that reads local input: `cargo test < input.txt`, `cat input | cargo test`
- A whole line with a heredoc, subshell, group, substitution, loop, condition or function
- A list that replaces `PATH`, or exports a variable that would not reach the worker, before the build
- A line with `RCH_SHIM_LOCAL_IDE=1`, the Cargo shim's switch for one local build

**Rationale:** `rch exec -- X` gives the shell the output, exit status and files of `X`, so it can
stand in for `X` wherever the shell runs `X` as a command of its own. `split_shell_list` reads only
the syntax it fully understands and returns nothing for the rest, so a line it cannot read is never
changed. `real_shells_agree_on_original_and_rewritten_lines` runs original and rewritten lines in
bash and zsh and compares output, exit status, files and the programs that ran.

### Tier 2: SIMD Keyword Filter

**Latency:** ~0.2ms
**Purpose:** Fast-path rejection for commands that don't contain any compilation-related keywords

**Keywords scanned (SIMD-accelerated with memchr):**
```rust
pub static COMPILATION_KEYWORDS: &[&str] = &[
    "cargo", "rustc",
    "gcc", "g++", "clang", "clang++", "cc", "c++",
    "make", "cmake", "ninja", "meson",
    "bun",
];
```

If none of these keywords appear in the command, it's instantly rejected without further analysis.

**Example matches:**
- `cargo build` → contains "cargo" → continue to Tier 3
- `ls -la` → no keywords → reject
- `git status` → no keywords → reject

### Tier 3: Negative Pattern Check

**Latency:** ~0.5ms
**Purpose:** Reject commands that contain compilation keywords but shouldn't be intercepted

**NEVER_INTERCEPT patterns (58 patterns):**

| Category | Examples |
|----------|----------|
| **Package management** | `cargo install`, `bun install`, `bun add`, `bun remove` |
| **Source modification** | `cargo fmt`, `rustfmt` |
| **Local execution** | `bun run`, `bun dev`, `bun repl` |
| **Bundling** | `bun build` (creates local bundles) |
| **Package runners** | `bun x`, `bunx` (like npx) |
| **Version checks** | `cargo --version`, `rustc -V`, `gcc --version`, `make --version` |
| **Maintenance** | `cargo clean`, `make clean` |
| **Interactive** | `bun test --watch`, `bun typecheck --watch` |

```rust
for pattern in NEVER_INTERCEPT {
    if command.starts_with(pattern) {
        return Classification::not_compilation("never-intercept pattern");
    }
}
```

`cargo run` is a build, so it goes to a worker. The setting
`compilation.cargo_run_local` keeps it here; the hook and `rch exec` apply it
after classification.

Help and other tool information queries are decided in Tier 4, which parses
the arguments instead of matching a prefix. A query stays local wherever its
flag appears, and a real build that carries the same flag is still offloaded
(`bd-eh0nw.24`):

| Tool | Runs locally | Still a build |
|------|--------------|---------------|
| Cargo | `cargo test --help`, `cargo build -qh`, `cargo --help build`, `cargo -V test`, `cargo clippy -V` | `cargo test -- --help`, `cargo test -p h` |
| rustc | no input file: `rustc --print sysroot`, `rustc -vV`, `rustc --explain E0502`, `rustc -C help` | `rustc --print link-args main.rs` (compiles) |
| GCC/Clang | `--help`, `-###`, `-dumpmachine`, `-dumpversion`, `-print-*`, a bare `gcc -v` | `gcc -v -c hi.c`, `gcc -c hi.c -v` |
| make | `--help`, `-h`, `--version`, `-v` anywhere | `make -f --help` (a makefile named `--help`) |
| bun | `bun test --help`, `bun test -h` | `bun test -t --help` (a test-name pattern) |

The `cargo` shim makes the same Cargo decision before starting RCH and runs
these queries locally even when remote execution is required.

### Tier 4: Full Classification

**Latency:** ~5ms
**Purpose:** Definitively classify the command and assign confidence score

**Command normalization:** Strips wrapper commands to find the actual command:
- `time cargo build` → `cargo build`
- `sudo cargo check` → `cargo check`
- `env RUSTFLAGS="-C target-cpu=native" cargo build` → `cargo build`

This only decides what kind of command it is. The worker runs the command with `env`, `nice`,
`time` or `timeout` in front of it, as you typed it. A Rust build behind another wrapper (`sudo`,
`ionice`, `strace`, a shell), or behind an option of these four that RCH does not know, goes to no
worker: RCH cannot tell which toolchain such a wrapper starts, and a worker's default toolchain
could be a different one. The build runs here, or is refused if you forbid local runs. The message
starts with `client_toolchain_unresolved` and names the word. `rch admit` and `rch diagnose` give
the same reason. Such a refusal ends with exit 1 and `"disposition": "permanent"`: the same command
is refused every time, so change it instead of trying again.

**Classification kinds:**

| Kind | Pattern | Confidence |
|------|---------|------------|
| `CargoBuild` | `cargo build`, `cargo b` | 0.95 |
| `CargoTest` | `cargo test`, `cargo t` | 0.90 |
| `CargoCheck` | `cargo check`, `cargo c` | 0.90 |
| `CargoClippy` | `cargo clippy` | 0.90 |
| `CargoDoc` | `cargo doc` | 0.85 |
| `Rustc` | `rustc file.rs` | 0.85 |
| `Gcc` | `gcc`, `cc` | 0.85 |
| `Gpp` | `g++`, `c++` | 0.85 |
| `Clang` | `clang` | 0.85 |
| `Clangpp` | `clang++` | 0.85 |
| `Make` | `make`, `make target` | 0.85 |
| `CmakeBuild` | `cmake --build` | 0.85 |
| `Ninja` | `ninja` | 0.85 |
| `Meson` | `meson compile` | 0.85 |
| `BunTest` | `bun test` | 0.90 |
| `BunTypecheck` | `bun typecheck` | 0.90 |

**Confidence threshold:** Default is 0.85. Commands below threshold run locally.

## Classification Output

```rust
pub struct Classification {
    /// Whether this is a compilation command
    pub is_compilation: bool,

    /// The type of compilation (if applicable)
    pub kind: Option<CompilationKind>,

    /// Confidence score (0.0 - 1.0)
    pub confidence: f32,

    /// Human-readable reason for the classification
    pub reason: String,
}
```

## Performance Budget

| Tier | Target Latency | Panic Threshold | Memory |
|------|----------------|-----------------|--------|
| 0 | 0.01ms | 0.1ms | 0 |
| 1 | 0.1ms | 0.5ms | 0 |
| 2 | 0.2ms | 1ms | 0 |
| 3 | 0.5ms | 2ms | 0 |
| 4 | 5ms | 10ms | <100KB |
| **Total (compilation)** | <5ms | 10ms | <100KB |
| **Total (non-compilation)** | <1ms | 5ms | 0 |

## Edge Cases

### Wrapped Commands

Commands wrapped with common prefixes are unwrapped before classification:

```bash
# These are all classified as CargoBuild:
cargo build
time cargo build
sudo cargo build
env RUSTFLAGS="-C lto" cargo build
nice -n 10 cargo build
```

### Watch Modes

Watch modes are interactive and run locally:

```bash
bun test --watch    # NOT intercepted
bun test -w         # NOT intercepted
bun typecheck -w    # NOT intercepted
```

### Package Runners

Package runners execute arbitrary code and are not intercepted:

```bash
bun x eslint .      # NOT intercepted
bunx prettier       # NOT intercepted
```

## Testing the Classifier

```bash
# Test specific commands
rch diagnose --dry-run "cargo build --release"
rch diagnose --dry-run "bun test"
rch diagnose --dry-run "gcc main.c -o main"

# The result of each tier
rch --json diagnose --dry-run "cargo build --release" |
  jq '.data | {classification, tiers}'
```

## Extending the Classifier

To add support for a new build tool:

1. Add keyword to `COMPILATION_KEYWORDS` in `rch-common/src/patterns.rs`
2. Add any never-intercept patterns to `NEVER_INTERCEPT`
3. Add a new `CompilationKind` variant
4. Add classification logic in the Tier 4 section
5. Add comprehensive tests

Example for adding Meson support:

```rust
// In patterns.rs
pub static COMPILATION_KEYWORDS: &[&str] = &[
    // ... existing
    "meson",  // Add keyword
];

pub static NEVER_INTERCEPT: &[&str] = &[
    // ... existing
    "meson setup",     // Setup creates build directory
    "meson configure", // Configuration, not compilation
];

pub enum CompilationKind {
    // ... existing
    Meson,
}

// In classification logic
if cmd.starts_with("meson compile") {
    return Classification::compilation(
        CompilationKind::Meson,
        0.85,
        "meson compile command",
    );
}
```

## Related Documentation

- [ADR-001: Unix Socket IPC](../adr/001-unix-socket-ipc.md)
- [Transfer Pipeline](./transfer.md)
- [Worker Selection](./selection.md)
