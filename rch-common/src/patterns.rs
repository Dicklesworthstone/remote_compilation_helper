//! Command classification patterns for identifying compilation commands.
//!
//! Implements the 5-tier classification system:
//! - Tier 0: Instant reject (non-Bash, empty)
//! - Tier 1: Structure analysis (pipes, redirects, background)
//! - Tier 2: SIMD keyword filter
//! - Tier 3: Negative pattern check
//! - Tier 4: Full classification with confidence

#[cfg(feature = "schema")]
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::ops::Range;

// Tier name constants (avoid allocations on hot path).
const TIER_INSTANT_REJECT: &str = "instant_reject";
const TIER_STRUCTURE_ANALYSIS: &str = "structure_analysis";
const TIER_KEYWORD_FILTER: &str = "keyword_filter";
const TIER_NEVER_INTERCEPT: &str = "never_intercept";
const TIER_FULL_CLASSIFICATION: &str = "full_classification";

/// Keywords that indicate a potential compilation command.
/// Used for SIMD-accelerated quick filtering (Tier 2).
pub static COMPILATION_KEYWORDS: &[&str] = &[
    "cargo",
    // The standalone cargo-zigbuild binary (hyphenated) does NOT word-match
    // "cargo", so it needs its own Tier-2 keyword or it is rejected before
    // classify_full's `cargo-zigbuild` route ever runs.
    "cargo-zigbuild",
    "cargo-xwin",
    "rustc",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "make",
    "cmake",
    "ninja",
    "meson",
    "cc",
    "c++",
    "bun",
    "nextest",
    "nix",
    "nix-build",
    "go",
    "tsc",
    "npx",
];

/// Commands that should NEVER be intercepted, even if they contain compilation keywords.
/// These either modify local state or have dependencies on local execution.
pub static NEVER_INTERCEPT: &[&str] = &[
    // Cargo commands that modify local state or shouldn't be intercepted
    "cargo install",
    // `cargo publish` is checked in classify_cargo: only an explicit dry-run
    // with package verification enabled is a remote compilation command.
    "cargo login",
    "cargo fmt",
    "cargo fix",
    "cargo clean",
    "cargo new",
    "cargo init",
    "cargo add",
    "cargo remove",
    "cargo update",
    "cargo generate-lockfile",
    "cargo watch",
    "cargo --version",
    "cargo -V",
    // Compiler version checks. A bare `gcc -v` or `clang -v` is local through
    // c_family_information_query: as a prefix here it also kept a real compile
    // such as `gcc -v -c hi.c` local, while `gcc -c hi.c -v` was offloaded.
    "rustc --version",
    "rustc -V",
    "gcc --version",
    "clang --version",
    "make --version",
    "make -v",
    "cmake --version",
    // Bun package management - MUST NOT intercept (modifies local state)
    "bun install",
    "bun add",
    "bun remove",
    "bun link",
    "bun unlink",
    "bun pm",
    "bun init",
    "bun create",
    "bun upgrade",
    "bun completions",
    // Bun execution that shouldn't be intercepted
    "bun run",
    "bun build",
    "bun --help",
    "bun -h",
    "bun --version",
    "bun -v",
    // Bun dev/repl - require local interactivity
    "bun dev",
    "bun repl",
    // cargo-nextest commands that shouldn't be intercepted
    "cargo nextest list",    // Lists tests only, doesn't run them
    "cargo nextest archive", // Creates test archives
    "cargo nextest show",    // Shows config/setup info
    // Go commands that mutate local state, run programs, or are trivially fast.
    // Only `go build` / `go test` / `go vet` are offloadable (see classify_go).
    "go get",      // mutates go.mod / module cache
    "go mod",      // mutates go.mod / go.sum
    "go work",     // mutates go.work
    "go install",  // writes a binary into local GOBIN
    "go run",      // runs a program locally (may be interactive / long-lived)
    "go generate", // executes arbitrary local codegen
    "go fmt",      // rewrites local source files
    "go clean",    // mutates local caches
    "go env",      // trivial; also used to *set* local env
    "go doc",      // trivial lookup
    "go version",  // trivial
    "go tool",     // arbitrary tool execution
    "go list",     // metadata query; cheap, and agents parse it locally
    // TypeScript: version/init are trivial or mutate local state
    "tsc --version",
    "tsc -v",
    "tsc --init",
];

/// Result of command classification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct Classification {
    /// Whether this is a compilation command.
    pub is_compilation: bool,
    /// Confidence score (0.0-1.0).
    pub confidence: f64,
    /// The kind of compilation if detected.
    pub kind: Option<CompilationKind>,
    /// Reason for the classification decision.
    pub reason: Cow<'static, str>,
    /// For compound commands (e.g., "cd /path && cargo build"), this contains
    /// the prefix that should run before the compilation ("cd /path && ").
    /// None for simple commands.
    pub command_prefix: Option<String>,
    /// For compound commands, this contains the extracted compilation command
    /// (e.g., "cargo build --release"). None for simple commands where the
    /// entire input is the compilation command.
    pub extracted_command: Option<String>,
}

/// Decision outcome for a classification tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TierDecision {
    Pass,
    Reject,
}

/// Detailed result for a single classification tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct ClassificationTier {
    /// Tier index (0-4).
    pub tier: u8,
    /// Tier name.
    pub name: Cow<'static, str>,
    /// Decision for this tier.
    pub decision: TierDecision,
    /// Reason for the decision.
    pub reason: Cow<'static, str>,
}

/// Detailed classification results with per-tier decisions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct ClassificationDetails {
    /// Original command string.
    pub original: String,
    /// Normalized command string (wrappers stripped).
    pub normalized: String,
    /// Per-tier decisions.
    pub tiers: Vec<ClassificationTier>,
    /// Final classification result.
    pub classification: Classification,
}

impl Classification {
    /// Create a non-compilation classification.
    pub fn not_compilation(reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            is_compilation: false,
            confidence: 0.0,
            kind: None,
            reason: reason.into(),
            command_prefix: None,
            extracted_command: None,
        }
    }

    /// Create a compilation classification.
    pub fn compilation(
        kind: CompilationKind,
        confidence: f64,
        reason: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            is_compilation: true,
            confidence,
            kind: Some(kind),
            reason: reason.into(),
            command_prefix: None,
            extracted_command: None,
        }
    }

    /// Create a compilation classification for a compound command.
    /// The prefix contains everything before the compilation command (including the final "&&" or ";").
    /// The extracted_command is the actual compilation command to intercept.
    pub fn compound_compilation(
        kind: CompilationKind,
        confidence: f64,
        reason: impl Into<Cow<'static, str>>,
        prefix: String,
        extracted: String,
    ) -> Self {
        Self {
            is_compilation: true,
            confidence,
            kind: Some(kind),
            reason: reason.into(),
            command_prefix: Some(prefix),
            extracted_command: Some(extracted),
        }
    }

    /// Whether this is one `cargo run`, not part of a compound command.
    pub fn is_cargo_run(&self) -> bool {
        self.kind == Some(CompilationKind::CargoBuild) && self.reason == CARGO_RUN_REASON
    }

    /// What the hook puts in place of `command`, which got this classification.
    pub fn offloaded_command(&self, command: &str) -> String {
        if let (Some(prefix), Some(extracted)) = (&self.command_prefix, &self.extracted_command) {
            return format!("{prefix}{EXEC_REWRITE_PREFIX}{extracted}");
        }
        // A line break after the marker would end `rch exec --`, and the build
        // on the next line would run here.
        let start = command.trim_start();
        let command = if command[..command.len() - start.len()].contains('\n') {
            start
        } else {
            command
        };
        format!("{EXEC_REWRITE_PREFIX}{command}")
    }
}

/// Kind of compilation command detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CompilationKind {
    // Rust commands
    /// cargo build, cargo test, cargo check, etc.
    CargoBuild,
    CargoTest,
    CargoCheck,
    CargoClippy,
    CargoDoc,
    /// cargo nextest run - next-generation test runner
    CargoNextest,
    /// cargo bench - run benchmarks
    CargoBench,
    /// `cargo zigbuild` / `cargo-zigbuild zigbuild` — a cargo build that uses
    /// zig as the C compiler + cross-linker (`cargo-zigbuild`). It IS a Rust
    /// build (RequiredRuntime::Rust), but additionally needs `zig` +
    /// `cargo-zigbuild` on the worker and the requested `--target` rustup std.
    /// Unlike Go/Nix it PRODUCES a real binary under `target/<triple>/<profile>/`,
    /// so its artifacts must sync back (see artifact_patterns).
    CargoZigbuild,
    /// rustc invocation
    Rustc,

    // C/C++ commands
    /// GCC compilation
    Gcc,
    /// G++ compilation
    Gpp,
    /// Clang compilation
    Clang,
    /// Clang++ compilation
    Clangpp,

    // Build systems
    /// make build
    Make,
    /// cmake --build
    CmakeBuild,
    /// ninja build
    Ninja,
    /// meson compile
    Meson,

    // Bun commands
    /// bun test - Runs Bun's built-in test runner
    BunTest,
    /// bun typecheck - Runs TypeScript type checking
    BunTypecheck,

    // Go commands
    //
    // Builds require a proven output selection and durable completion.
    // Even ./... can select one main package and emit an implicit executable;
    // library/multiple-package builds retain their explicit no-file selection.
    /// `go build` (required files use staged retrieval; compile-only gates stream)
    GoBuild,
    /// `go test ./...`
    GoTest,
    /// `go vet ./...`
    GoVet,

    // TypeScript
    /// `tsc --noEmit` / `npx tsc --noEmit` (typecheck only; emitting runs stay local)
    Tsc,

    // Nix commands
    /// `nix build` / `nix-build` (derivation build), `nix flake check`
    /// (evaluate + build all outputs), and the non-interactive
    /// `nix develop -c <cmd>` / `nix shell -c <cmd>` forms.
    ///
    /// Nix outputs live in the worker's `/nix/store` behind a `result` symlink
    /// that is meaningless on a nix-less local host, so these run as
    /// streaming, no-artifact-return commands (exit status is the payload).
    NixBuild,

    // Explicit job admission
    /// Arbitrary non-compilation workload admitted explicitly via
    /// `rch exec --job` (sharded tests, fuzzing, benchmarks, mutation testing).
    ///
    /// NEVER produced by [`classify_command`] or the PreToolUse hook — the sole
    /// constructor is the explicit `--job` flag on `rch exec`, so the hook can
    /// never auto-delegate a command the classifier did not intercept. A job
    /// rides the normal selection/sync/execute/heartbeat/release rails, syncs
    /// no artifacts back automatically (exit status is the payload in this
    /// phase), and surfaces the remote exit status verbatim without
    /// toolchain/worker-environment reinterpretation.
    Job,
}

impl CompilationKind {
    /// Returns true if this is a test-related command.
    ///
    /// Test commands have special cache affinity behavior because test binaries
    /// (e.g., target/debug/deps/) are expensive to compile and benefit more
    /// from warm caches than regular builds.
    pub fn is_test_command(&self) -> bool {
        matches!(
            self,
            CompilationKind::CargoTest
                | CompilationKind::CargoNextest
                | CompilationKind::CargoBench
                | CompilationKind::BunTest
                | CompilationKind::GoTest
        )
    }

    /// Returns the base command name for allowlist matching (bd-785w).
    ///
    /// This is the primary executable name that should appear in the
    /// execution allowlist configuration.
    pub fn command_base(&self) -> &'static str {
        match self {
            // Rust commands
            CompilationKind::CargoBuild
            | CompilationKind::CargoTest
            | CompilationKind::CargoCheck
            | CompilationKind::CargoClippy
            | CompilationKind::CargoDoc
            | CompilationKind::CargoBench => "cargo",
            CompilationKind::CargoNextest => "cargo", // cargo nextest, base is still cargo
            // `cargo zigbuild` runs through cargo; the standalone `cargo-zigbuild`
            // binary is normalized to this kind too. Base "cargo" so it matches
            // the existing cargo allowlist entry.
            CompilationKind::CargoZigbuild => "cargo",
            CompilationKind::Rustc => "rustc",
            // C/C++ commands
            CompilationKind::Gcc => "gcc",
            CompilationKind::Gpp => "g++",
            CompilationKind::Clang => "clang",
            CompilationKind::Clangpp => "clang++",
            // Build systems
            CompilationKind::Make => "make",
            CompilationKind::CmakeBuild => "cmake",
            CompilationKind::Ninja => "ninja",
            CompilationKind::Meson => "meson",
            // Bun commands
            CompilationKind::BunTest | CompilationKind::BunTypecheck => "bun",
            // Nix commands. Both `nix build` and the legacy `nix-build` route
            // through this kind; the canonical allowlist base name is "nix".
            CompilationKind::NixBuild => "nix",
            // Go commands
            CompilationKind::GoBuild | CompilationKind::GoTest | CompilationKind::GoVet => "go",
            // TypeScript. Both `tsc` and `npx tsc` route through this kind; the
            // canonical allowlist base name is "tsc".
            CompilationKind::Tsc => "tsc",
            // Explicit job admission has no single executable base: a job's
            // argv[0] is arbitrary. The hook-path execution-allowlist gate can
            // never observe this kind (only `rch exec --job` constructs it), so
            // this token exists to keep the mapping total, not to match an
            // allowlist entry.
            CompilationKind::Job => "job",
        }
    }
}

/// Classify a shell command.
///
/// Implements the 5-tier classification system for maximum precision with
/// minimal latency on non-compilation commands.
///
/// Pure `&&` chains with a compilation command as the final segment are
/// accepted and rewritten to wrap only that final command. Other multi-command
/// strings are rejected by Tier 1 structure analysis to prevent unsafe partial
/// interception.
pub fn classify_command(cmd: &str) -> Classification {
    classify_command_inner(cmd, 0)
}

/// Fixed PATH executables probed for ordinary native build admission.
/// Compiler aliases are independent capabilities: usable `gcc` does not prove
/// that `cc`, `g++`, or `c++` can run on the same worker.
pub const NATIVE_BUILD_TOOLS: &[&str] = &[
    "gcc", "g++", "cc", "c++", "clang", "clang++", "make", "cmake", "ninja", "meson",
];

/// The fixed native executable a directly classified command actually invokes.
///
/// Do not normalize this word: `/opt/clang`, `PATH=... clang`, `sudo clang`,
/// compiler caches, and shell/timing wrappers are not proved by a PATH `clang`
/// probe. Those forms retain their explicit named-tool requirements. The hook
/// passes an extracted compilation command after rewriting a supported shell
/// wrapper; an opaque job is never reinterpreted here. The one accepted prefix
/// is the validated literal Cargo profile settings RCH itself forwards on all
/// commands; those settings cannot replace PATH or the invoked program.
#[must_use]
pub fn native_tool_for_command(command: &str) -> Option<&'static str> {
    let mut remaining = command.trim_start();
    let program = loop {
        let (word, rest) = split_wrapper_word(remaining)?;
        if let Some((key, value)) = word.split_once('=')
            && remaining.starts_with(word)
            && crate::config::env::cargo_profile_env_is_safe(key, value)
        {
            remaining = rest;
        } else {
            break word;
        }
    };
    let tool = NATIVE_BUILD_TOOLS
        .iter()
        .copied()
        .find(|tool| *tool == program)?;
    let classification = classify_command(command);
    (classification.is_compilation && classification.command_prefix.is_none()).then_some(tool)
}

/// Detect a command that *would* be a compilation command if it weren't for an
/// (unsafe / unhandled) pipe/redirect/background/subshell structure — i.e. one
/// that the classifier declines purely because of its shell structure rather
/// than because the underlying program is not a compiler (issue #24, item 3).
///
/// Returns the structural reason (e.g. "piped command", "subshell execution")
/// when the leading program token IS a known compilation tool but the command
/// is declined by Tier 1 structure analysis and holds no build that the hook
/// offloads. Returns `None` otherwise (so the hint is only surfaced for genuine
/// structure-driven declines, never for `ls | grep cargo` and friends).
///
/// Callers (the hook) can use this to emit an observable hint/warn when running
/// on an orchestrator with `force_remote = true`, so the silent local fallback
/// becomes visible.
pub fn declined_compilation_due_to_structure(cmd: &str) -> Option<&'static str> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    // If the hook already accepts (and will offload) it, there is no decline to
    // report.
    if classify_shell_line(trimmed).is_compilation {
        return None;
    }
    declined_compilation_due_to_structure_for_non_compilation(trimmed)
}

/// Fast path for callers that already classified `trimmed` as non-compilation.
#[must_use]
pub fn declined_compilation_due_to_structure_for_non_compilation(
    trimmed: &str,
) -> Option<&'static str> {
    if trimmed.is_empty() {
        return None;
    }
    // Only report when Tier 1 structure analysis is the reason AND the leading
    // program word is a recognized compilation tool.
    let reason = check_structure(trimmed)?;
    let normalized = normalize_command(trimmed);
    if starts_with_compilation_command(normalized.as_ref()) {
        Some(reason)
    } else {
        None
    }
}

/// Maximum recursion depth for multi-command splitting.
/// Depth 0 = top-level call that may split; depth 1 = sub-command (no further splitting).
#[allow(dead_code)] // Reserved for future multi-command classification
const MAX_CLASSIFY_DEPTH: u8 = 1;

/// Maximum command length for multi-command splitting (10 KB).
/// Commands longer than this skip splitting and are classified as a single command.
#[allow(dead_code)] // Reserved for future multi-command classification
const MAX_SPLIT_INPUT_LEN: usize = 10 * 1024;

fn classify_command_inner(cmd: &str, depth: u8) -> Classification {
    let cmd = cmd.trim();

    // Tier 0: Instant reject - empty command
    if cmd.is_empty() {
        return Classification::not_compilation("empty command");
    }

    // Tier 0.5: Compound command handling (only at depth 0)
    // For commands like "cd /path && cargo build", extract and classify the last segment.
    // We only handle && chains (not || or ;) at depth 0 to avoid complex rewriting.
    if depth == 0
        && cmd.len() < MAX_SPLIT_INPUT_LEN
        && let Some(result) = try_classify_compound_command(cmd)
    {
        return result;
    }

    // Tier 0.6: Wrapper / benign-suffix handling (only at depth 0).
    //
    // Handles the dominant agent invocation forms that would otherwise be
    // rejected by Tier 1 structure analysis and silently fall back to local
    // compilation (issue #24):
    //   - `bash -c "cargo test ..."` / `sh -c "cargo test ..."` (extract inner)
    //   - `cargo check --lib 2>&1 | head`  (pipe into a benign pager)
    //   - `cargo test ... > file 2>&1`     (benign stdout/stderr file redirect)
    //   - `cargo test ... &`               (backgrounding)
    //
    // We stay conservative: only the leading compilation command is offloaded,
    // and the benign trailing structure is re-attached to the offloaded
    // command's output stream (`rch exec -- <cmd> <suffix>`). We never offload
    // when the pipeline transforms the command's INPUT or chains another build.
    if depth == 0 && cmd.len() < MAX_SPLIT_INPUT_LEN {
        if let Some(result) = try_classify_wrapped_command(cmd) {
            return result;
        }
        if let Some(result) = try_classify_benign_suffix_command(cmd) {
            return result;
        }
    }

    // Tier 1: Structure analysis - reject complex shell structures
    if let Some(reason) = check_structure(cmd) {
        return Classification::not_compilation(reason);
    }

    // Normalize command for Tier 3 and 4
    let normalized_cow = normalize_command(cmd);
    let normalized = normalized_cow.as_ref();

    // Tier 2: quick check for compilation commands.
    //
    // This intentionally checks the normalized command word, not arbitrary
    // arguments. A Beads comment like `br comments add ... "cargo test ..."`
    // mentions compilation text, but it is not invoking a compiler.
    if !starts_with_compilation_command(normalized) {
        return Classification::not_compilation("no compilation keyword");
    }

    // Tier 3: Negative pattern check - never intercept these
    // Performance: use static string to avoid format! allocation on hot rejection path
    for pattern in NEVER_INTERCEPT {
        if let Some(rest) = normalized.strip_prefix(pattern) {
            // Ensure exact match or boundary match (e.g. "cargo clean" matches "cargo clean"
            // or "cargo clean ", but NOT "cargo cleanup")
            if rest.is_empty() || rest.starts_with(' ') {
                return Classification::not_compilation("matches never-intercept pattern");
            }
        }
    }

    // Tier 4: Full classification
    classify_full(normalized)
}

/// Try to classify a compound command (e.g., "cd /path && cargo build").
///
/// For && chains, we check if the LAST segment is a compilation command.
/// If so, we return a compound_compilation with the prefix (everything before
/// the compilation) and the extracted compilation command.
///
/// This allows commands like:
/// - "cd /path && cargo build" → prefix="cd /path && ", extracted="cargo build"
/// - "touch file && cargo test" → prefix="touch file && ", extracted="cargo test"
///
/// We only handle && chains, not || or ; for safety (those have different semantics).
/// We also reject commands with pipes, redirects, or subshells in ANY segment.
fn try_classify_compound_command(cmd: &str) -> Option<Classification> {
    // Quick check: must contain && but not other problematic operators
    if !cmd.contains("&&") {
        return None;
    }

    // Reject if command contains pipes, redirects, or subshells (anywhere)
    // These make command rewriting unsafe
    if cmd.contains('|') {
        return None; // Pipe or || chain
    }
    if has_file_redirect(cmd) {
        return None; // File redirects (but NOT fd-to-fd like 2>&1)
    }
    if cmd.contains('(') || cmd.contains('`') || cmd.contains("$(") {
        return None; // Subshells
    }
    if cmd.contains(';') {
        return None; // Only handle pure && chains for now
    }

    // Split on && (simple split, respects quotes via split_and_chain)
    let segments = split_and_chain(cmd)?;
    if segments.is_empty() {
        return None;
    }

    // Get the last segment and classify it
    let last_segment = segments.last()?.trim();
    if last_segment.is_empty() {
        return None;
    }

    // Classify the last segment at depth 1 (prevents infinite recursion)
    let last_classification = classify_command_inner(last_segment, 1);

    if !last_classification.is_compilation {
        return None;
    }

    if segments.len() == 1 {
        // No prefix, just the command itself
        return None;
    }

    // Build the prefix: every earlier segment, joined back with " && ".
    //
    // Issue #50: earlier segments that are themselves compilations are wrapped
    // with `rch exec -- ` here, so the hook's `{prefix}rch exec -- {extracted}`
    // rewrite offloads EVERY build in the chain. Previously only the final
    // segment was wrapped and `cargo build --release && cargo test` compiled
    // the first half locally on the dispatcher with no summary line at all.
    // Segments that do not classify (cd, touch, unsupported Go build modes, ...)
    // are re-emitted verbatim.
    let mut prefix = String::with_capacity(cmd.len() + segments.len() * EXEC_REWRITE_PREFIX.len());
    for segment in &segments[..segments.len() - 1] {
        if classify_command_inner(segment, 1).is_compilation {
            prefix.push_str(EXEC_REWRITE_PREFIX);
        }
        prefix.push_str(segment);
        prefix.push_str(" && ");
    }

    // Return compound classification
    Some(Classification::compound_compilation(
        last_classification.kind?,
        last_classification.confidence,
        "compound command with compilation suffix",
        prefix,
        last_segment.to_string(),
    ))
}

/// The rewrite the hook applies to an offloaded segment. Kept here so the
/// compound classifier and the hook agree byte-for-byte on the wrapped form.
const EXEC_REWRITE_PREFIX: &str = "rch exec -- ";

/// Commands of a shell list that *look* like a compilation
/// command but were not classified as one, and therefore stay local when the
/// list is rewritten by the hook (issue #50).
///
/// Example: `go build -buildmode=plugin ./cmd && cargo test` — native-library
/// outputs have no complete delivery contract, so the hook rewrites only
/// `cargo test`; this returns `["go build -buildmode=plugin ./cmd"]` so the hook
/// can report the local segment.
/// Returns an empty vector for anything that is not a plain list.
pub fn compound_local_compilation_segments(cmd: &str) -> Vec<String> {
    let trimmed = cmd.trim();
    if trimmed.len() >= MAX_SPLIT_INPUT_LEN {
        return Vec::new();
    }
    if let Some(pipelines) = split_shell_list(trimmed) {
        return pipelines
            .iter()
            .filter(|stages| pipeline_build(trimmed, stages).is_none())
            .flatten()
            .map(|stage| &trimmed[stage.clone()])
            .filter(|stage| starts_with_compilation_command(normalize_command(stage).as_ref()))
            .map(str::to_string)
            .collect();
    }
    // An `&&` chain may hold more than the list scanner reads, such as a group
    // in one of its commands.
    let Some(segments) = split_and_chain(trimmed) else {
        return Vec::new();
    };
    if segments.len() < 2 {
        return Vec::new();
    }
    segments[..segments.len() - 1]
        .iter()
        .filter(|segment| {
            !classify_command_inner(segment, 1).is_compilation
                && starts_with_compilation_command(normalize_command(segment).as_ref())
        })
        .map(|segment| (*segment).to_string())
        .collect()
}

/// Benign pager/sink commands that may sit on the right-hand side of a pipe
/// without transforming the build's *input*. Piping a compilation command's
/// output into one of these is safe to offload — the offloaded command's
/// output is simply re-piped into the same pager locally.
///
/// We intentionally keep this list small and conservative. Commands that
/// would alter exit status semantics in a surprising way, or that consume
/// and re-emit transformed data feeding a subsequent build, are excluded.
const BENIGN_PAGER_COMMANDS: &[&str] = &[
    "tee", "head", "cat", "grep", "less", "more", "tail", "wc", "rg",
];

/// Try to classify a `bash -c "<cmd>"` / `sh -c "<cmd>"` wrapper by extracting
/// and classifying the inner command (issue #24, item 2).
///
/// On success the inner command is offloaded directly (the shell wrapper is
/// dropped, since `rch exec -- <inner>` runs the same program). We mirror the
/// `cd X && ...` compound handling: the inner command is classified at depth 0
/// so it can itself be a compound / benign-suffix / further-wrapped command.
///
/// Conservative: we only handle the simple, single-quoted-string form
/// `bash -c "<inner>"` with no trailing tokens after the inner string and no
/// extra flags before `-c`. Anything more exotic falls through to Tier 1.
fn try_classify_wrapped_command(cmd: &str) -> Option<Classification> {
    let cmd = cmd.trim();

    // Match `bash -c` or `sh -c` (also /bin/bash, /usr/bin/sh, etc.) followed by
    // a single quoted argument that is the entire remainder of the command.
    let rest = strip_shell_dash_c_prefix(cmd)?;
    let rest = rest.trim_start();

    // The remainder must be a single quoted string and nothing else after it.
    let inner = extract_single_quoted_argument(rest)?;
    if inner.trim().is_empty() {
        return None;
    }

    // Classify the inner command at depth 0 so it can itself be compound or
    // carry a benign suffix (e.g. `bash -c "cd x && cargo test > log 2>&1"`).
    let inner_classification = classify_command_inner(&inner, 0);
    if !inner_classification.is_compilation {
        return None;
    }

    // Rebuild the command that should actually be offloaded. If the inner
    // command was itself compound/suffixed, prefer its rewritten form so the
    // prefix/suffix is preserved; otherwise the inner command is offloaded
    // verbatim.
    let (prefix, extracted) = match (
        &inner_classification.command_prefix,
        &inner_classification.extracted_command,
    ) {
        (Some(p), Some(e)) => (p.clone(), e.clone()),
        _ => (String::new(), inner.trim().to_string()),
    };

    Some(Classification::compound_compilation(
        inner_classification.kind?,
        inner_classification.confidence,
        "shell -c wrapper with compilation command",
        prefix,
        extracted,
    ))
}

/// Strip a leading `bash -c` / `sh -c` (with optional absolute path) and return
/// the remainder of the command. Returns `None` if the prefix does not match.
fn strip_shell_dash_c_prefix(cmd: &str) -> Option<&str> {
    // Split the leading whitespace-delimited words to inspect the shell + flag,
    // but return a slice of the ORIGINAL string for the remainder so quoting in
    // the inner argument is preserved.
    let trimmed = cmd.trim_start();
    let mut idx = 0;
    let bytes = trimmed.as_bytes();

    // Word 1: the shell executable.
    let word1_end = next_word_end(bytes, idx)?;
    let shell = &trimmed[idx..word1_end];
    if !shell_basename_is(shell, "bash") && !shell_basename_is(shell, "sh") {
        return None;
    }
    idx = skip_spaces(bytes, word1_end);

    // Word 2: must be exactly `-c`.
    let word2_end = next_word_end(bytes, idx)?;
    if &trimmed[idx..word2_end] != "-c" {
        return None;
    }
    idx = skip_spaces(bytes, word2_end);

    if idx >= trimmed.len() {
        return None;
    }
    Some(&trimmed[idx..])
}

/// Return true if `word`'s basename (after the last `/`) equals `name`.
fn shell_basename_is(word: &str, name: &str) -> bool {
    word.rsplit('/').next().map(|b| b == name).unwrap_or(false)
}

/// Index just past the end of the (unquoted) word starting at `start`.
/// Returns `None` if `start` is already at end of input.
fn next_word_end(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() || bytes[start].is_ascii_whitespace() {
        return None;
    }
    let mut i = start;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    Some(i)
}

/// Skip ASCII spaces/tabs starting at `start`, returning the next non-space index.
fn skip_spaces(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Extract the contents of a single `"..."` or `'...'` quoted argument that
/// spans the ENTIRE input (modulo surrounding whitespace). Returns `None` if
/// the input is not exactly one quoted string (e.g. it has trailing tokens, or
/// embedded unescaped quotes of the same kind that would terminate early).
fn extract_single_quoted_argument(s: &str) -> Option<String> {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let quote = bytes[0];
    if quote != b'"' && quote != b'\'' {
        return None;
    }

    let mut out = String::with_capacity(s.len());
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        // Backslash escaping only applies inside double quotes (POSIX).
        if quote == b'"' && b == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if b == quote {
            // Closing quote: everything after must be whitespace only.
            if s[i + 1..].trim().is_empty() {
                return Some(out);
            }
            return None;
        }
        out.push(b as char);
        i += 1;
    }
    // Unterminated quote.
    None
}

/// Try to classify a compilation command followed ONLY by a benign trailing
/// structure (issue #24, item 1):
///   - backgrounding: `cargo test ... &`
///   - benign stdout/stderr file redirect: `cargo test ... > file 2>&1`
///   - pipe into a benign pager: `cargo check --lib 2>&1 | head`
///
/// The leading command (everything before the first top-level structural
/// operator) is classified as a normal command. If it is a compilation
/// command, the benign suffix is re-attached to the offloaded command so the
/// shell re-applies it to `rch exec`'s output:
///   `cargo check --lib 2>&1 | head` → `rch exec -- cargo check --lib 2>&1 | head`
///
/// Conservative rejections (fall through to Tier 1):
///   - input redirects (`< file`) — transform the command's INPUT
///   - pipes into anything not on `BENIGN_PAGER_COMMANDS` (could chain a build
///     or transform data)
///   - any subshell / command substitution / `&&` / `||` / `;` chaining
///   - more than one pipe stage (keep it simple and safe)
fn try_classify_benign_suffix_command(cmd: &str) -> Option<Classification> {
    let cmd = cmd.trim();

    // This helper runs before the general Tier 1 structure check. Reject line
    // breaks here too, or a redirect/pipe on the first line can make a second
    // shell command look like part of an otherwise benign suffix.
    if cmd.bytes().any(|byte| matches!(byte, b'\n' | b'\r')) {
        return None;
    }

    // Bail out fast on chaining / subshell / capture / input-redirect forms;
    // those are handled (or rejected) elsewhere and are never "benign suffix".
    if cmd.contains("&&") || cmd.contains("||") || cmd.contains(';') {
        return None;
    }
    if cmd.contains('(') || cmd.contains('`') || cmd.contains("$(") {
        return None;
    }

    // Locate the first top-level (unquoted) structural boundary: a single `|`,
    // a standalone trailing `&`, or a file-redirect `>` / `<`.
    let boundary = find_first_structural_boundary(cmd)?;
    let (leading_raw, suffix_raw) = cmd.split_at(boundary.byte_pos);
    let leading = leading_raw.trim();
    let suffix = suffix_raw; // keep the operator + whatever follows
    if leading.is_empty() {
        return None;
    }

    // Validate the suffix is benign for this boundary kind.
    if !suffix_is_benign(boundary.kind, suffix) {
        return None;
    }

    // Classify the leading command at depth 1 so it is treated as a single
    // command (no further splitting / wrapper handling).
    let leading_classification = classify_command_inner(leading, 1);
    if !leading_classification.is_compilation {
        return None;
    }

    if matches!(boundary.kind, BoundaryKind::OutputRedirect)
        && !redirect_leaves_build_alone(leading_classification.kind?, suffix)
    {
        return None;
    }

    // Preserve the validated command verbatim. Rebuilding it with normalized
    // whitespace changes the meaning of adjacent file-descriptor redirects:
    // `cargo build 2>errors.txt` must not become `cargo build 2 >errors.txt`.
    let extracted = cmd.to_string();

    Some(Classification::compound_compilation(
        leading_classification.kind?,
        leading_classification.confidence,
        "compilation command with benign trailing redirect/pipe/background",
        String::new(),
        extracted,
    ))
}

/// Whether what follows a build's first output redirect changes the build.
fn redirect_leaves_build_alone(kind: CompilationKind, redirect: &str) -> bool {
    let target = redirect.trim_start_matches('>');
    match kind {
        // In `cargo clippy >log --fix`, --fix still belongs to Clippy.
        // Only attach a literal log destination and optional descriptor dup.
        CompilationKind::CargoClippy | CompilationKind::CargoDoc => split_wrapper_word(target)
            .is_some_and(|(_, remaining)| matches!(remaining, "" | "2>&1" | "1>&2")),
        // A redirect may precede Cargo flags. Keep the ordinary log
        // redirections, but never dispatch an explicit export hidden
        // behind one. The redirect destination itself is not an option.
        CompilationKind::CargoBuild | CompilationKind::CargoZigbuild => shell_words::split(target)
            .is_ok_and(|words| {
                !cargo_requests_artifact_dir(words.iter().skip(1).map(String::as_str))
            }),
        _ => true,
    }
}

/// Classify a command line as an agent types it into a shell: one command, or
/// a list joined by `;`, `&&`, `||`, `&` or line breaks (bd-ix9g6).
///
/// `rch exec -- X` stands in for `X`: same output, exit status and files. So a
/// marker in front of a build inside a list leaves the list's meaning alone,
/// and everything else is kept byte for byte. A pipe binds tighter than the
/// list operators, so a build may also feed readers such as `tail`.
///
/// Only the hook and its previews ask this. [`classify_command`] keeps its
/// answer for one command, which `rch exec` and the daemon rely on.
pub fn classify_shell_line(cmd: &str) -> Classification {
    let cmd = cmd.trim();
    // The two ways to tell the Cargo shim that a build belongs here. The hook
    // sees the line first and must not send that build away.
    if cmd.contains("RCH_SHIM_LOCAL_IDE=1")
        || (cmd.contains("RCH_CARGO_WRAPPER_BYPASS=1") && cmd.contains("RCH_REQUIRE_REMOTE=0"))
    {
        return Classification::not_compilation("the command asks for a local build");
    }
    let whole = classify_command(cmd);
    if cmd.len() >= MAX_SPLIT_INPUT_LEN
        || (whole.is_compilation && whole.command_prefix.is_none())
        || !cmd
            .bytes()
            .any(|byte| matches!(byte, b';' | b'&' | b'|' | b'\n'))
    {
        return whole;
    }
    let Some(pipelines) = split_shell_list(cmd) else {
        return whole;
    };

    let mut builds = Vec::new();
    let mut unseen_path = false;
    let mut path_replaced = false;
    let mut unsent_variable = false;
    let mut variable_lost = false;
    for stages in &pipelines {
        if let Some((kind, confidence)) = pipeline_build(cmd, stages) {
            path_replaced |= unseen_path;
            variable_lost |= unsent_variable;
            builds.push((stages[0].start, kind, confidence));
        } else {
            unseen_path |= stages
                .iter()
                .any(|stage| replaces_search_path(&cmd[stage.clone()]));
            unsent_variable |= stages
                .iter()
                .any(|stage| exports_unsent_variable(&cmd[stage.clone()]));
        }
    }
    if path_replaced {
        return Classification::not_compilation("PATH is replaced before the build");
    }
    if whole.is_compilation {
        return whole;
    }
    if variable_lost {
        return Classification::not_compilation(
            "a variable exported before the build would not reach the worker",
        );
    }
    let Some((last, kind, confidence)) = builds.pop() else {
        return whole;
    };

    let mut prefix = String::with_capacity(last + builds.len() * EXEC_REWRITE_PREFIX.len());
    let mut copied = 0;
    for (start, ..) in builds {
        prefix.push_str(&cmd[copied..start]);
        prefix.push_str(EXEC_REWRITE_PREFIX);
        copied = start;
    }
    prefix.push_str(&cmd[copied..last]);
    Classification::compound_compilation(
        kind,
        confidence,
        SHELL_LIST_REASON,
        prefix,
        cmd[last..].to_string(),
    )
}

const SHELL_LIST_REASON: &str = "build in a shell command list";

/// Whether this command sets `PATH` without keeping the old one. The build
/// after it finds its tools there, but the shell may no longer find `rch`.
fn replaces_search_path(command: &str) -> bool {
    command.split_ascii_whitespace().any(|word| {
        word.trim_start_matches(['"', '\''])
            .strip_prefix("PATH=")
            .is_some_and(|value| !value.contains("$PATH") && !value.contains("${PATH"))
    })
}

/// Whether this command may export a variable that `rch exec` does not send
/// along. The build would then run without it, and nothing would say so.
fn exports_unsent_variable(command: &str) -> bool {
    let Ok(words) = shell_words::split(command) else {
        return true;
    };
    let Some((name, arguments)) = words.split_first() else {
        return false;
    };
    let has_flag = |flag: char| {
        arguments
            .iter()
            .any(|word| word.starts_with('-') && word.contains(flag))
    };
    match name.as_str() {
        "export" => {}
        "declare" | "typeset" if has_flag('x') => {}
        "set" => return has_flag('a') || arguments.iter().any(|word| word == "allexport"),
        // Rustup's file only extends PATH.
        "source" | "." => return !arguments.iter().any(|file| file.ends_with(".cargo/env")),
        "eval" => return true,
        _ => return false,
    }
    arguments.iter().any(|word| {
        let (key, value) = word.split_once('=').unwrap_or((word, ""));
        let sent = key.starts_with("RCH_")
            || matches!(
                key,
                "PATH" | "CARGO_TARGET_DIR" | "RUSTUP_TOOLCHAIN" | "TMPDIR" | "TMP" | "TEMP"
            )
            || crate::config::env::cargo_profile_env_is_safe(key, value);
        !sent && !key.starts_with('-')
    })
}

/// More programs that agents put behind a build to shorten its output.
const TEXT_FILTERS: &[&str] = &["awk", "cut", "sed", "sort", "tr", "uniq"];

/// The build a pipeline starts with, if the marker may go in front of it: the
/// later stages only read its output, and its own redirects are log files.
fn pipeline_build(cmd: &str, stages: &[Range<usize>]) -> Option<(CompilationKind, f64)> {
    let (first, readers) = stages.split_first()?;
    let first = &cmd[first.clone()];
    let (build, redirect) = match find_first_structural_boundary(first) {
        None => (first, ""),
        Some(boundary) if boundary.kind == BoundaryKind::OutputRedirect => {
            first.split_at(boundary.byte_pos)
        }
        Some(_) => return None,
    };
    let classification = classify_command_inner(build, 1);
    let kind = classification.kind?;
    let only_reads = |stage: &Range<usize>| {
        let stage = &cmd[stage.clone()];
        let word = stage
            .split_whitespace()
            .find(|word| *word != "command")
            .unwrap_or("");
        let word = word.rsplit('/').next().unwrap_or(word);
        (BENIGN_PAGER_COMMANDS.contains(&word) || TEXT_FILTERS.contains(&word))
            && !suffix_has_disallowed_followup(stage)
    };
    (classification.is_compilation
        && (redirect.is_empty()
            || suffix_is_benign(BoundaryKind::OutputRedirect, redirect)
                && redirect_leaves_build_alone(kind, redirect))
        && readers.iter().all(only_reads))
    .then_some((kind, classification.confidence))
}

/// Words that open or continue a compound command, where text after `;` may
/// run many times, conditionally or never. `{` and `}` are such words too.
const SHELL_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "fi", "for", "foreach", "while", "until", "repeat", "select",
    "do", "done", "case", "esac", "function", "coproc", "{", "}",
];

#[derive(Default)]
struct ShellListScan {
    pipelines: Vec<Vec<Range<usize>>>,
    stages: Vec<Range<usize>>,
    stage: Option<Range<usize>>,
    word: Option<usize>,
    /// Inside `[[ … ]]`, where operators compare instead of separating.
    in_test: bool,
}

impl ShellListScan {
    fn end_word(&mut self, cmd: &str, end: usize) -> Option<()> {
        let Some(start) = self.word.take() else {
            return Some(());
        };
        let word = &cmd[start..end];
        if let Some(stage) = &mut self.stage {
            stage.end = end;
            self.in_test &= word != "]]";
        } else {
            if SHELL_KEYWORDS.contains(&word) {
                return None;
            }
            self.in_test = word == "[[";
            self.stage = Some(start..end);
        }
        Some(())
    }

    fn end_stage(&mut self) -> Option<()> {
        self.stages.push(self.stage.take()?);
        Some(())
    }

    fn end_pipeline(&mut self) -> Option<()> {
        self.end_stage()?;
        self.pipelines.push(std::mem::take(&mut self.stages));
        Some(())
    }
}

/// The pipelines of a shell command list, each as the byte ranges of its
/// stages, without comments and operators.
///
/// `None` for anything this does not fully understand: heredocs, subshells,
/// command and process substitution, functions, loops, conditions, groups,
/// unusual quoting and syntax errors. The caller then changes nothing.
fn split_shell_list(cmd: &str) -> Option<Vec<Vec<Range<usize>>>> {
    let bytes = cmd.as_bytes();
    let mut scan = ShellListScan::default();
    // Set by an operator that must be followed by another command.
    let mut dangling = false;
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let next = bytes.get(at + 1).copied();
        let mut width = 1;
        match byte {
            b' ' | b'\t' => scan.end_word(cmd, at)?,
            b'#' if scan.word.is_none() => {
                width = bytes[at..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .unwrap_or(bytes.len() - at);
            }
            b'\n' => {
                scan.end_word(cmd, at)?;
                if scan.in_test {
                    return None;
                }
                // A blank line, or one that an operator continues, ends nothing.
                if scan.stage.is_some() {
                    scan.end_pipeline()?;
                    dangling = false;
                }
            }
            b'<' | b'>' => {
                scan.end_word(cmd, at)?;
                if scan.in_test || next == Some(b'(') || (byte, next) == (b'<', Some(b'<')) {
                    return None;
                }
                if matches!(next, Some(b'&' | b'>')) || (byte, next) == (b'>', Some(b'|')) {
                    width = 2;
                }
                scan.stage.get_or_insert(at..at).end = at + width;
            }
            b'&' if next == Some(b'>') => {
                scan.end_word(cmd, at)?;
                if scan.in_test {
                    return None;
                }
                width = 2;
                scan.stage.get_or_insert(at..at).end = at + width;
            }
            b';' | b'&' | b'|' => {
                scan.end_word(cmd, at)?;
                if scan.in_test {
                    return None;
                }
                match (byte, next) {
                    // `;;`, `;&` and `;|` belong to `case`.
                    (b';', Some(b';' | b'&' | b'|')) => return None,
                    (b'&', Some(b'&')) | (b'|', Some(b'|')) => {
                        scan.end_pipeline()?;
                        dangling = true;
                        width = 2;
                    }
                    (b'|', _) => {
                        scan.end_stage()?;
                        dangling = true;
                        // `|&` pipes standard error too.
                        width += usize::from(next == Some(b'&'));
                    }
                    _ => {
                        scan.end_pipeline()?;
                        dangling = false;
                    }
                }
            }
            b'(' | b')' | b'`' | b'\r' => return None,
            b'\\' => {
                width = 2;
                match next? {
                    b'\r' => return None,
                    // A continued line: neither a blank nor part of a word.
                    b'\n' => {}
                    _ => {
                        scan.word.get_or_insert(at);
                    }
                }
            }
            b'\'' => {
                scan.word.get_or_insert(at);
                width = 2 + bytes[at + 1..].iter().position(|byte| *byte == b'\'')?;
            }
            b'"' => {
                scan.word.get_or_insert(at);
                width = double_quoted_len(&bytes[at..])?;
            }
            b'$' => {
                scan.word.get_or_insert(at);
                width = expansion_len(&bytes[at..])?;
                // `$'…'` and `$"…"` have quoting rules of their own.
                if matches!(next, Some(b'\'' | b'"')) {
                    return None;
                }
            }
            _ => {
                scan.word.get_or_insert(at);
            }
        }
        at += width;
    }
    scan.end_word(cmd, cmd.len())?;
    if scan.in_test {
        return None;
    }
    if scan.stage.is_some() {
        scan.end_pipeline()?;
    } else if dangling {
        return None;
    }
    Some(scan.pipelines)
}

/// Length of the `"…"` that `bytes` starts with, unless it runs a command.
fn double_quoted_len(bytes: &[u8]) -> Option<usize> {
    let mut at = 1;
    loop {
        at += match bytes.get(at)? {
            b'"' => return Some(at + 1),
            b'`' => return None,
            b'\\' => 2,
            b'$' => expansion_len(&bytes[at..])?,
            _ => 1,
        };
    }
}

/// Length of what is certainly part of the `$` expansion that `bytes` starts
/// with: all of a plain `${…}`, else the `$` alone. `None` for `$(…)` and for
/// braces that hold quotes, operators or another expansion's braces.
fn expansion_len(bytes: &[u8]) -> Option<usize> {
    match bytes.get(1) {
        Some(b'(') => None,
        Some(b'{') => {
            let end = bytes.iter().position(|byte| *byte == b'}')?;
            let plain = !bytes[2..end]
                .iter()
                .any(|byte| b"\"'\\`(){<>;|&\r\n".contains(byte));
            plain.then_some(end + 1)
        }
        _ => Some(1),
    }
}

/// Kind of structural boundary found at the top level of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundaryKind {
    /// A single `|` pipe.
    Pipe,
    /// A standalone trailing `&` (backgrounding).
    Background,
    /// A `>` / `>>` output file redirect.
    OutputRedirect,
    /// A `<` input file redirect (always rejected for offload).
    InputRedirect,
}

struct StructuralBoundary {
    byte_pos: usize,
    kind: BoundaryKind,
}

/// Find the first top-level (unquoted) structural boundary in `cmd`, skipping
/// fd-to-fd redirects like `2>&1` / `>&2` which are NOT boundaries (they belong
/// to the preceding command and are safe to offload inline).
fn find_first_structural_boundary(cmd: &str) -> Option<StructuralBoundary> {
    let bytes = cmd.as_bytes();
    let len = bytes.len();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if in_single || in_double {
            i += 1;
            continue;
        }

        match b {
            b'|' => {
                // `||` is chaining and is handled/rejected by the caller's guard,
                // but be defensive.
                if i + 1 < len && bytes[i + 1] == b'|' {
                    return None;
                }
                return Some(StructuralBoundary {
                    byte_pos: i,
                    kind: BoundaryKind::Pipe,
                });
            }
            b'&' => {
                // `&&` is chaining (rejected by caller). A standalone `&` is
                // backgrounding. `2>&1` / `>&2` are fd dups: prev byte is `>`.
                if i + 1 < len && bytes[i + 1] == b'&' {
                    return None;
                }
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                if prev == b'>' {
                    // part of an fd-to-fd redirect, not a boundary
                    i += 1;
                    continue;
                }
                return Some(StructuralBoundary {
                    byte_pos: i,
                    kind: BoundaryKind::Background,
                });
            }
            b'>' => {
                // Skip fd-to-fd redirects `>&` (e.g. 2>&1) — not a boundary.
                if i + 1 < len && bytes[i + 1] == b'&' {
                    i += 2;
                    if i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    continue;
                }
                // `>(` process substitution — leave for Tier 1 to reject.
                if i + 1 < len && bytes[i + 1] == b'(' {
                    return None;
                }
                return Some(StructuralBoundary {
                    byte_pos: i,
                    kind: BoundaryKind::OutputRedirect,
                });
            }
            b'<' => {
                if i + 1 < len && bytes[i + 1] == b'(' {
                    return None;
                }
                return Some(StructuralBoundary {
                    byte_pos: i,
                    kind: BoundaryKind::InputRedirect,
                });
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Validate that the trailing structure (operator + remainder) is benign for
/// offloading, given the kind of the first boundary.
fn suffix_is_benign(kind: BoundaryKind, suffix: &str) -> bool {
    // The suffix must not itself contain a further top-level boundary that we
    // haven't validated (e.g. `> log | tee x` or `| head | build`). We allow at
    // most ONE structural stage by requiring that, after the first boundary,
    // the remainder has no additional unquoted boundary — EXCEPT fd-to-fd dups.
    match kind {
        BoundaryKind::InputRedirect => false,
        BoundaryKind::Background => {
            // `cmd &` — only valid if `&` is the LAST meaningful token.
            // Reject `cmd & other` (a second command after backgrounding).
            let after = suffix.trim_start_matches('&').trim();
            after.is_empty()
        }
        BoundaryKind::OutputRedirect => {
            // `> file 2>&1`, `>> file`, `> a.log` — must not contain a further
            // pipe / background / input redirect / chaining.
            !suffix_has_disallowed_followup(suffix)
        }
        BoundaryKind::Pipe => {
            // `| <pager> ...` — the RHS command word must be a benign pager and
            // there must be no further pipe stage or chaining.
            let rhs = suffix.trim_start_matches('|').trim();
            if rhs.is_empty() {
                return false;
            }
            let rhs_cmd = rhs.split_whitespace().next().unwrap_or("");
            let rhs_base = rhs_cmd.rsplit('/').next().unwrap_or(rhs_cmd);
            if !BENIGN_PAGER_COMMANDS.contains(&rhs_base) {
                return false;
            }
            !suffix_has_disallowed_followup(rhs)
        }
    }
}

/// Returns true if `s` contains ANY further disallowed top-level structural
/// operator (a pipe, backgrounding, or input redirect) anywhere after the
/// initial benign stage. Output redirects (`> file`, `2>&1`) are allowed to
/// repeat (e.g. `> out.log 2>&1`), but a pipe/background/input redirect mixed
/// into the suffix means it is more than a single benign stage and must not be
/// offloaded.
///
/// We scan the WHOLE string (not just the first boundary) so forms like
/// `> a.log < in.txt` — where the dangerous `< in.txt` follows a benign `>` —
/// are correctly rejected.
fn suffix_has_disallowed_followup(s: &str) -> bool {
    let mut rest = s;
    loop {
        match find_first_structural_boundary(rest) {
            Some(b) => {
                if matches!(
                    b.kind,
                    BoundaryKind::Pipe | BoundaryKind::Background | BoundaryKind::InputRedirect
                ) {
                    return true;
                }
                // Benign output redirect: advance past it and keep scanning the
                // remainder for any disallowed operator.
                let next = b.byte_pos + 1;
                if next >= rest.len() {
                    return false;
                }
                rest = &rest[next..];
            }
            None => return false,
        }
    }
}

/// Split a command on && only (simpler than split_multi_command).
/// Returns None if no && found.
fn split_and_chain(cmd: &str) -> Option<Vec<&str>> {
    if !cmd.contains("&&") {
        return None;
    }

    let mut segments = Vec::new();
    let mut current_start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = cmd.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        if escaped {
            escaped = false;
            i += 1;
            continue;
        }

        // POSIX: backslash is LITERAL inside single quotes; only honor it as an
        // escape when not in a single-quoted span, or the next `'` is wrongly
        // swallowed and the quote stays "open", hiding an exposed operator
        // (bd-review-singlequote-escape).
        if b == b'\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }

        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single
            && !in_double
            && b == b'&'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'&'
        {
            let segment = &cmd[current_start..i];
            let trimmed = segment.trim();
            if !trimmed.is_empty() {
                segments.push(trimmed);
            }
            current_start = i + 2;
            i += 1; // Skip second '&'
        }

        i += 1;
    }

    // Add final segment
    let final_segment = &cmd[current_start..];
    let trimmed = final_segment.trim();
    if !trimmed.is_empty() {
        segments.push(trimmed);
    }

    if segments.len() > 1 {
        Some(segments)
    } else {
        None
    }
}

/// Split a multi-command string on `&&`, `||`, and `;` while respecting quotes.
///
/// Returns `None` if no multi-command operators are found.
/// Returns `Some(segments)` where each segment is a trimmed sub-command.
#[allow(dead_code)] // May be used for future enhancements
fn split_multi_command(cmd: &str) -> Option<Vec<&str>> {
    // Quick check: if no operators, return None early
    if !cmd.contains("&&") && !cmd.contains("||") && !cmd.contains(';') {
        return None;
    }

    let mut segments = Vec::new();
    let mut current_start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];

        if escaped {
            escaped = false;
            i += 1;
            continue;
        }

        // POSIX: backslash is LITERAL inside single quotes (see
        // bd-review-singlequote-escape); only treat it as an escape elsewhere.
        if c == '\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }

        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            // Check for operators
            if c == ';' {
                let segment = &cmd[current_start..byte_index(&chars, i)];
                let trimmed = segment.trim();
                if !trimmed.is_empty() {
                    segments.push(trimmed);
                }
                current_start = byte_index(&chars, i + 1);
            } else if c == '&' && i + 1 < chars.len() && chars[i + 1] == '&' {
                let segment = &cmd[current_start..byte_index(&chars, i)];
                let trimmed = segment.trim();
                if !trimmed.is_empty() {
                    segments.push(trimmed);
                }
                current_start = byte_index(&chars, i + 2);
                i += 1; // Skip second '&'
            } else if c == '|' && i + 1 < chars.len() && chars[i + 1] == '|' {
                let segment = &cmd[current_start..byte_index(&chars, i)];
                let trimmed = segment.trim();
                if !trimmed.is_empty() {
                    segments.push(trimmed);
                }
                current_start = byte_index(&chars, i + 2);
                i += 1; // Skip second '|'
            }
        }

        i += 1;
    }

    // Add final segment
    let final_segment = &cmd[current_start..];
    let trimmed = final_segment.trim();
    if !trimmed.is_empty() {
        segments.push(trimmed);
    }

    // Only return Some if we actually split something
    if segments.len() > 1 {
        Some(segments)
    } else {
        None
    }
}

/// Convert char index to byte index for string slicing.
#[allow(dead_code)] // Reserved for future multi-command classification
fn byte_index(chars: &[char], char_idx: usize) -> usize {
    chars.iter().take(char_idx).map(|c| c.len_utf8()).sum()
}

/// Classify a multi-command string by evaluating each sub-command independently.
///
/// Returns compilation if ANY sub-command is compilation (highest confidence wins).
/// Returns non-compilation only if ALL sub-commands are non-compilation.
#[allow(dead_code)] // Reserved for future multi-command classification
fn classify_multi_command(segments: &[&str], depth: u8) -> Classification {
    let mut best_compilation: Option<Classification> = None;

    for &segment in segments {
        let result = classify_command_inner(segment, depth + 1);
        if result.is_compilation {
            let dominated = match &best_compilation {
                Some(prev) => result.confidence > prev.confidence,
                None => true,
            };
            if dominated {
                best_compilation = Some(result);
            }
        }
    }

    if let Some(compilation) = best_compilation {
        return compilation;
    }

    Classification::not_compilation("no sub-command is compilation")
}

/// The tier trace of [`classify_shell_line`], for diagnostics.
pub fn classify_shell_line_detailed(cmd: &str) -> ClassificationDetails {
    let mut details = classify_command_detailed(cmd);
    let line = classify_shell_line(cmd);
    if line == details.classification {
        return details;
    }
    // Tier 0 passed: an empty command gets the same answer from both.
    details.tiers.truncate(1);
    if line.is_compilation {
        push_accepted_structure(&mut details.tiers, SHELL_LIST_REASON, line.reason.clone());
    } else {
        details.tiers.push(ClassificationTier {
            tier: 1,
            name: Cow::Borrowed(TIER_STRUCTURE_ANALYSIS),
            decision: TierDecision::Reject,
            reason: line.reason.clone(),
        });
    }
    details.normalized = line
        .extracted_command
        .clone()
        .unwrap_or_else(|| cmd.trim().to_string());
    details.classification = line;
    details
}

/// The tiers of a build that was found inside a shell structure.
fn push_accepted_structure(
    tiers: &mut Vec<ClassificationTier>,
    structure_reason: &'static str,
    reason: Cow<'static, str>,
) {
    for (tier, name, reason) in [
        (1, TIER_STRUCTURE_ANALYSIS, Cow::Borrowed(structure_reason)),
        (
            2,
            TIER_KEYWORD_FILTER,
            Cow::Borrowed("keyword present in extracted command"),
        ),
        (
            3,
            TIER_NEVER_INTERCEPT,
            Cow::Borrowed("extracted command passed never-intercept checks"),
        ),
        (4, TIER_FULL_CLASSIFICATION, reason),
    ] {
        tiers.push(ClassificationTier {
            tier,
            name: Cow::Borrowed(name),
            decision: TierDecision::Pass,
            reason,
        });
    }
}

/// Classify a shell command with detailed tier decisions for diagnostics.
pub fn classify_command_detailed(cmd: &str) -> ClassificationDetails {
    let original = cmd.to_string();
    let cmd = cmd.trim();
    let mut tiers = Vec::new();

    // Tier 0: Instant reject - empty command
    if cmd.is_empty() {
        let classification = Classification::not_compilation("empty command");
        tiers.push(ClassificationTier {
            tier: 0,
            name: Cow::Borrowed(TIER_INSTANT_REJECT),
            decision: TierDecision::Reject,
            reason: Cow::Borrowed("empty command"),
        });
        return ClassificationDetails {
            original,
            normalized: cmd.to_string(),
            tiers,
            classification,
        };
    }

    tiers.push(ClassificationTier {
        tier: 0,
        name: Cow::Borrowed(TIER_INSTANT_REJECT),
        decision: TierDecision::Pass,
        reason: Cow::Borrowed("command present"),
    });

    // Tier 0.5: Compound / wrapper / benign-suffix handling, mirroring
    // classify_command_inner(). Without this branch, diagnostics could reject a
    // command such as `cd /repo && cargo build`, `bash -c "cargo test"`, or
    // `cargo check 2>&1 | head` while the hook classifier accepts and offloads
    // it (issue #24).
    if cmd.len() < MAX_SPLIT_INPUT_LEN
        && let Some((classification, structure_reason)) = try_classify_compound_command(cmd)
            .map(|c| (c, "safe compound command with compilation suffix"))
            .or_else(|| {
                try_classify_wrapped_command(cmd)
                    .map(|c| (c, "shell -c wrapper with compilation command"))
            })
            .or_else(|| {
                try_classify_benign_suffix_command(cmd).map(|c| {
                    (
                        c,
                        "compilation command with benign trailing redirect/pipe/background",
                    )
                })
            })
    {
        let normalized = classification
            .extracted_command
            .clone()
            .unwrap_or_else(|| cmd.to_string());

        push_accepted_structure(&mut tiers, structure_reason, classification.reason.clone());

        return ClassificationDetails {
            original,
            normalized,
            tiers,
            classification,
        };
    }

    // Tier 1: Structure analysis
    if let Some(reason) = check_structure(cmd) {
        let classification = Classification::not_compilation(reason);
        tiers.push(ClassificationTier {
            tier: 1,
            name: Cow::Borrowed(TIER_STRUCTURE_ANALYSIS),
            decision: TierDecision::Reject,
            reason: Cow::Borrowed(reason),
        });
        return ClassificationDetails {
            original,
            normalized: cmd.to_string(),
            tiers,
            classification,
        };
    }

    tiers.push(ClassificationTier {
        tier: 1,
        name: Cow::Borrowed(TIER_STRUCTURE_ANALYSIS),
        decision: TierDecision::Pass,
        reason: Cow::Borrowed("no pipes/redirects/backgrounding"),
    });

    // Normalize command for Tier 2, 3, and 4.
    let normalized_cow = normalize_command(cmd);
    let normalized = normalized_cow.as_ref();

    // Tier 2: command-word compilation filter.
    if !starts_with_compilation_command(normalized) {
        let classification = Classification::not_compilation("no compilation keyword");
        tiers.push(ClassificationTier {
            tier: 2,
            name: Cow::Borrowed(TIER_KEYWORD_FILTER),
            decision: TierDecision::Reject,
            reason: Cow::Borrowed("no compilation keyword"),
        });
        return ClassificationDetails {
            original,
            normalized: normalized.to_string(),
            tiers,
            classification,
        };
    }

    tiers.push(ClassificationTier {
        tier: 2,
        name: Cow::Borrowed(TIER_KEYWORD_FILTER),
        decision: TierDecision::Pass,
        reason: Cow::Borrowed("keyword present"),
    });

    // Tier 3: Negative pattern check - never intercept these
    for pattern in NEVER_INTERCEPT {
        if let Some(rest) = normalized.strip_prefix(pattern)
            && (rest.is_empty() || rest.starts_with(' '))
        {
            let reason: Cow<'static, str> =
                Cow::Owned(format!("matches never-intercept: {pattern}"));
            let classification = Classification::not_compilation(reason.clone());
            tiers.push(ClassificationTier {
                tier: 3,
                name: Cow::Borrowed(TIER_NEVER_INTERCEPT),
                decision: TierDecision::Reject,
                reason,
            });
            return ClassificationDetails {
                original,
                normalized: normalized.to_string(),
                tiers,
                classification,
            };
        }
    }

    tiers.push(ClassificationTier {
        tier: 3,
        name: Cow::Borrowed(TIER_NEVER_INTERCEPT),
        decision: TierDecision::Pass,
        reason: Cow::Borrowed("no never-intercept match"),
    });

    // Tier 4: Full classification
    let classification = classify_full(normalized);
    let decision = if classification.is_compilation {
        TierDecision::Pass
    } else {
        TierDecision::Reject
    };
    tiers.push(ClassificationTier {
        tier: 4,
        name: Cow::Borrowed(TIER_FULL_CLASSIFICATION),
        decision,
        reason: classification.reason.clone(),
    });

    ClassificationDetails {
        original,
        normalized: normalized.to_string(),
        tiers,
        classification,
    }
}

/// Whether a `-flag VALUE` form for `wrapper` consumes the following token as
/// its value (so the value isn't mistaken for the wrapped command word).
/// Only the space-separated forms are listed; `=`-joined and space-attached
/// forms (`--adjustment=10`, `-n10`) carry their value in the same token.
fn wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    match wrapper {
        "env" => matches!(flag, "-u" | "--unset"),
        "nice" => matches!(flag, "-n" | "--adjustment"),
        "ionice" => matches!(
            flag,
            "-c" | "--class" | "-n" | "--classdata" | "-p" | "--pid"
        ),
        "taskset" => matches!(flag, "-c" | "--cpu-list" | "-p" | "--pid"),
        "chrt" => matches!(flag, "-p" | "--pid"),
        "timeout" => matches!(flag, "-s" | "--signal" | "-k" | "--kill-after"),
        _ => false,
    }
}

/// Heuristic: does `token` look like a `timeout` duration (`60`, `1.5h`, `30s`)
/// or a `chrt` priority (`10`)? Used to decide whether to skip a positional
/// value token without ever eating a real command word.
fn looks_like_duration_or_priority(token: &str) -> bool {
    token.chars().next().is_some_and(|c| c.is_ascii_digit())
}

/// Read a wrapper argument without splitting a fully quoted token. `rch exec`
/// quotes literal flags such as `-f%U` when rebuilding its shell command.
/// Mixed/unterminated quoting is left unrecognized rather than guessing where
/// the wrapped command starts.
pub(crate) fn split_wrapper_word(input: &str) -> Option<(&str, &str)> {
    let input = input.trim_start();
    let first = input.chars().next()?;
    if matches!(first, '\'' | '"') {
        let end = input[1..].find(first)? + 1;
        let word = &input[1..end];
        let rest = &input[end + 1..];
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return None;
        }
        // Escaped quotes and expansions need shell parsing; do not interpret
        // them as literal flag names here.
        if first == '"' && word.contains(['\\', '$', '`']) {
            return None;
        }
        Some((word, rest.trim_start()))
    } else {
        let (word, rest) = input.split_once(char::is_whitespace).unwrap_or((input, ""));
        if word.contains(['\'', '"', '\\']) {
            return None;
        }
        Some((word, rest.trim_start()))
    }
}

/// Preserve env prefixes whose working directory or argv cannot be tied to
/// the invocation directory used for sources, dependencies, and artifacts.
/// Parse literal argv because mixed quoting such as `--chdir='some dir'` is
/// valid even though the lightweight wrapper scanner leaves it unrecognized.
fn env_prefix_changes_execution_context(input: &str) -> bool {
    let Ok(words) = shell_words::split(input) else {
        return true;
    };
    let literal = |word: &str| !word.contains(['$', '`', '*', '?', '[', '{', '}']);
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if !word.starts_with('-') {
            let assignment = word
                .split_once('=')
                .is_some_and(|(key, _)| crate::ssh_utils::is_valid_env_key(key));
            if !assignment && !literal(word) {
                return true;
            }
            break;
        }
        // Expansion or globbing can introduce extra env options. Inspect only
        // the prefix and its operands; compiler arguments retain their syntax.
        if !literal(word) {
            return true;
        }
        if word.starts_with("--") {
            let option = word.split_once('=').map_or(word.as_str(), |(name, _)| name);
            // GNU long options accept unambiguous abbreviations. Split-string
            // can introduce further chdir options, so its argv also needs a
            // context-aware parser before it can be delegated.
            if ["--chdir", "--split-string"]
                .iter()
                .any(|candidate| candidate.starts_with(option))
            {
                return true;
            }
            if ["--unset", "--argv0"]
                .iter()
                .any(|candidate| candidate.starts_with(option))
            {
                if !word.contains('=') && !words.next().is_some_and(|value| literal(value)) {
                    return true;
                }
                continue;
            }
            if [
                "--ignore-environment",
                "--debug",
                "--null",
                "--default-signal",
                "--ignore-signal",
                "--block-signal",
                "--list-signal-handling",
            ]
            .iter()
            .any(|candidate| candidate.starts_with(option))
            {
                continue;
            }
            // An unknown value-taking flag could hide a later chdir option
            // behind an operand that happens to look like a compiler.
            return true;
        }

        let mut short_options = word[1..].chars().peekable();
        while let Some(option) = short_options.next() {
            match option {
                'i' | 'v' | '0' => {}
                'C' | 'S' => return true,
                'u' | 'a' => {
                    // The remaining letters belong to the option's value:
                    // `-uC` unsets C; it does not change directory.
                    if short_options.peek().is_none()
                        && !words.next().is_some_and(|value| literal(value))
                    {
                        return true;
                    }
                    break;
                }
                _ => return true,
            }
        }
    }
    false
}

/// Normalize a command by stripping common wrappers (sudo, time, env, etc.)
pub fn normalize_command(cmd: &str) -> Cow<'_, str> {
    let mut result = cmd.trim();

    // Strip common command prefixes/wrappers
    // Note: We match the command name, then ensure it's followed by whitespace
    let wrappers = [
        "sudo", "env", "time", "timeout", "nice", "ionice", "chrt", "strace", "ltrace", "perf",
        "taskset", "numactl",
    ];

    loop {
        let mut changed = false;
        for wrapper in wrappers {
            if let Some(rest) = result.strip_prefix(wrapper) {
                // Must be followed by whitespace or end of string
                // (e.g., "sudo" matches "sudo ls", but not "sudoku"; "time"
                // must not swallow "timeout" — guarded by this whitespace check)
                if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                    result = rest.trim_start();
                    changed = true;
                    if wrapper == "env" && env_prefix_changes_execution_context(result) {
                        return Cow::Borrowed(cmd);
                    }

                    // Strip flags that might follow the wrapper (e.g., "time -v", "sudo -E").
                    // We heuristically strip any token starting with '-' until we find a non-flag.
                    // For value-taking flags (e.g. `nice -n 10`, `taskset -c 0-3`, `env -u VAR`)
                    // we must ALSO consume the following value token, or it is left as the
                    // command word and a real `cargo build` is misclassified as non-compilation
                    // (silent local fallback). Space-attached forms (`-n10`, `--adjustment=10`)
                    // carry their value in the same token and need no extra consume.
                    while let Some((flag, rest_after_flag)) = split_wrapper_word(result) {
                        if !flag.starts_with('-') {
                            break;
                        }
                        result = rest_after_flag;

                        if wrapper_flag_takes_value(wrapper, flag) {
                            let Some((_value, rest_after_value)) = split_wrapper_word(result)
                            else {
                                break;
                            };
                            result = rest_after_value;
                        }
                    }

                    // Positional value wrappers: `timeout <duration> cmd` and
                    // `chrt <prio> cmd` carry a bare (non-flag) value token before
                    // the command. Skip exactly one such token when it looks like a
                    // duration/priority (leading digit), so we never eat the real
                    // command word (e.g. `timeout cargo build` keeps `cargo build`).
                    if matches!(wrapper, "timeout" | "chrt")
                        && let Some((first, after_first)) = result.split_once(char::is_whitespace)
                        && !first.starts_with('-')
                        && looks_like_duration_or_priority(first)
                    {
                        result = after_first.trim_start();
                    }
                }
            }
        }

        // Handle env VAR=val syntax
        // Logic: if result starts with VAR=val (potentially quoted), strip it.
        // We need to parse the first token respecting quotes.
        let chars = result.chars();
        let mut token_len = 0;
        let mut in_quote = None; // None, Some('\''), Some('"')
        let mut escaped = false;
        let mut has_equals = false;
        let mut has_space = false;

        for c in chars {
            if escaped {
                escaped = false;
                token_len += c.len_utf8();
                continue;
            }

            if c == '\\' {
                escaped = true;
                token_len += c.len_utf8();
                continue;
            }

            if let Some(q) = in_quote {
                if c == q {
                    in_quote = None;
                } else if c == '=' {
                    has_equals = true;
                }
                token_len += c.len_utf8();
            } else if c == '"' || c == '\'' {
                in_quote = Some(c);
                token_len += c.len_utf8();
            } else if c.is_whitespace() {
                has_space = true;
                break;
            } else {
                if c == '=' {
                    has_equals = true;
                }
                token_len += c.len_utf8();
            }
        }

        if has_equals && in_quote.is_none() && has_space {
            // It was a complete token with an equals sign followed by space.
            // We assume it's an env var and strip it.
            result = result[token_len..].trim_start();
            changed = true;
        }

        // Strip absolute paths: /usr/bin/cargo -> cargo
        // We assume the command is the first word
        if result.starts_with('/') {
            if let Some(space_idx) = result.find(' ') {
                let cmd_part = &result[..space_idx];
                if let Some(last_slash) = cmd_part.rfind('/') {
                    // Result becomes substring starting after the last slash of the command word
                    result = &result[last_slash + 1..];
                    changed = true;
                }
            } else {
                // Single word command
                if let Some(last_slash) = result.rfind('/') {
                    result = &result[last_slash + 1..];
                    changed = true;
                }
            }
        }

        if !changed {
            break;
        }
    }

    if result.eq(cmd) {
        Cow::Borrowed(cmd)
    } else {
        Cow::Owned(result.to_string())
    }
}

/// Check if a command contains file redirects (NOT fd-to-fd redirects like `2>&1`).
///
/// Returns true for file redirects: `> file`, `>> file`, `2> file`, `&> file`
/// Returns false for fd-to-fd redirects: `2>&1`, `>&2`, `1>&2`
/// Also returns true for input redirects: `< file`
///
/// This is used by `try_classify_compound_command` which needs a quick text-level
/// check before doing more expensive parsing.
fn has_file_redirect(cmd: &str) -> bool {
    let bytes = cmd.as_bytes();
    let len = bytes.len();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;

    while i < len {
        let b = bytes[i];

        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        // POSIX: backslash is LITERAL inside single quotes; only honor it as an
        // escape when not in a single-quoted span, or the next `'` is wrongly
        // swallowed and the quote stays "open", hiding an exposed operator
        // (bd-review-singlequote-escape).
        if b == b'\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        match b {
            b'\'' if !in_double => {
                in_single = !in_single;
            }
            b'"' if !in_single => {
                in_double = !in_double;
            }
            b'>' if !in_single && !in_double => {
                // Check if this is a fd-to-fd redirect (N>&M or >&N)
                if i + 1 < len && bytes[i + 1] == b'&' {
                    // >&N or N>&M — fd-to-fd, skip
                    i += 2; // skip > and &
                    // skip optional digit
                    if i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    continue;
                }
                // >( is process substitution, not a file redirect per se,
                // but it's caught by the subshell check separately
                if i + 1 < len && bytes[i + 1] == b'(' {
                    i += 1;
                    continue;
                }
                return true; // File redirect: > file, >> file, N> file
            }
            b'<' if !in_single && !in_double => {
                // <( is process substitution, caught separately
                if i + 1 < len && bytes[i + 1] == b'(' {
                    i += 1;
                    continue;
                }
                return true; // Input redirect: < file
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Check command structure for patterns that shouldn't be intercepted.
///
/// Performance: single-pass O(n) state machine instead of 11+ separate scans.
/// This is critical because structure analysis runs on EVERY command.
///
/// Detection priority (matches original behavior):
/// 1. Embedded newlines (security - command injection)
/// 2. Standalone & (backgrounding)
/// 3. Single | pipe (not ||)
/// 4. Subshell ( or >( or <(
/// 5. Output redirection >
/// 6. Input redirection <
/// 7. Semicolon ;
/// 8. && chaining
/// 9. || chaining
/// 10. Subshell capture $( or backtick
fn check_structure(cmd: &str) -> Option<&'static str> {
    let bytes = cmd.as_bytes();
    let len = bytes.len();

    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    // Track what we find (in priority order, lower = higher priority)
    // Using Option to track if found, with priority encoded by check order
    let mut found_backgrounded = false;
    let mut found_piped = false;
    let mut found_subshell = false;
    let mut found_output_redirect = false;
    let mut found_input_redirect = false;
    let mut found_semicolon = false;
    let mut found_and_chain = false;
    let mut found_or_chain = false;
    let mut found_subshell_capture = false;

    let mut i = 0;
    while i < len {
        let b = bytes[i];

        // Handle escape sequences
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        // POSIX: backslash is LITERAL inside single quotes; only honor it as an
        // escape when not in a single-quoted span, or the next `'` is wrongly
        // swallowed and the quote stays "open", hiding an exposed operator
        // (bd-review-singlequote-escape).
        if b == b'\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }

        // Handle quote state transitions
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }

        // Skip quoted content
        if in_single || in_double {
            i += 1;
            continue;
        }

        // Check for problematic characters/patterns (unquoted)
        match b {
            // Embedded newlines - return immediately (highest priority, security issue)
            b'\n' | b'\r' => return Some("contains embedded newline"),

            // Ampersand: check for && vs standalone &
            b'&' => {
                if i + 1 < len && bytes[i + 1] == b'&' {
                    found_and_chain = true;
                    i += 1; // Skip second &
                } else {
                    // Check for redirection patterns like 2>&1 or &>
                    let prev = if i > 0 { bytes[i - 1] } else { 0 };
                    let next = if i + 1 < len { bytes[i + 1] } else { 0 };
                    if prev != b'>' && next != b'>' {
                        found_backgrounded = true;
                    }
                }
            }

            // Pipe: check for || vs single |
            b'|' => {
                if i + 1 < len && bytes[i + 1] == b'|' {
                    found_or_chain = true;
                    i += 1; // Skip second |
                } else {
                    found_piped = true;
                }
            }

            // Subshell/process substitution
            b'(' => found_subshell = true,

            // Output redirection (>( is process substitution, caught by ( check)
            // fd-to-fd redirects like 2>&1, >&2 are safe to intercept
            b'>' => {
                if i + 1 < len && bytes[i + 1] == b'(' {
                    found_subshell = true;
                } else if i + 1 < len && bytes[i + 1] == b'&' {
                    // Pattern: N>&M or >&N (fd-to-fd redirect) — safe, skip
                    // e.g. 2>&1, 1>&2, >&2
                    // Skip the '&' and any following digit
                    i += 1; // skip '&'
                    if i + 1 < len && bytes[i + 1].is_ascii_digit() {
                        i += 1; // skip digit after &
                    }
                } else if i + 1 < len && bytes[i + 1] == b'>' {
                    // Append redirect >> (to file) — NOT safe
                    found_output_redirect = true;
                    i += 1; // skip second >
                } else {
                    found_output_redirect = true;
                }
            }

            // Input redirection (<( is process substitution, caught by ( check)
            b'<' => {
                if i + 1 < len && bytes[i + 1] == b'(' {
                    found_subshell = true;
                } else {
                    found_input_redirect = true;
                }
            }

            // Semicolon chaining
            b';' => found_semicolon = true,

            // Backtick subshell capture
            b'`' => found_subshell_capture = true,

            // Dollar sign: check for $( subshell capture
            b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                found_subshell_capture = true;
            }

            _ => {}
        }

        i += 1;
    }

    // Return in priority order (matches original check_structure behavior)
    if found_backgrounded {
        return Some("backgrounded command");
    }
    // Pipe check: only if not ||
    if found_piped && !found_or_chain {
        return Some("piped command");
    }
    if found_subshell {
        return Some("subshell execution");
    }
    if found_output_redirect {
        return Some("output redirected");
    }
    if found_input_redirect {
        return Some("input redirected");
    }
    if found_semicolon {
        return Some("chained command (;)");
    }
    if found_and_chain {
        return Some("chained command (&&)");
    }
    if found_or_chain {
        return Some("chained command (||)");
    }
    if found_subshell_capture {
        return Some("subshell capture");
    }

    None
}

/// Check whether the invoked command word is one of the compilation tools.
///
/// The keyword filter runs before full classification, so it must be cheap but
/// cannot treat arbitrary arguments as commands. `normalize_command` strips
/// wrappers and environment assignments before this helper is called.
fn starts_with_compilation_command(cmd: &str) -> bool {
    let cmd = cmd.trim_start();
    COMPILATION_KEYWORDS
        .iter()
        .any(|keyword| command_word_matches(cmd, keyword))
}

fn command_word_matches(cmd: &str, keyword: &str) -> bool {
    let Some(rest) = cmd.strip_prefix(keyword) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(char::is_whitespace)
}

/// Bare positional target tokens of a `make`/`ninja` command.
///
/// Skips the program name, option flags (`-x`, `--long`, combined `-j8`), the
/// value token consumed by any flag in `value_flags`, and `VAR=value`
/// assignments. This lets the maintenance-target check match WHOLE tokens
/// (`clean`, `install`, …) instead of a substring anywhere in the command, so
/// real builds like `make CFLAGS=-Iinstall/include`, `make TARGET=cleanup`,
/// `ninja build/clean_obj.o`, and `make -C install` / `ninja -C clean` (a
/// directory argument, not the target) are no longer misclassified as
/// maintenance.
fn positional_build_targets<'a>(cmd: &'a str, value_flags: &[&str]) -> Vec<&'a str> {
    let mut targets = Vec::new();
    let toks: Vec<&str> = cmd.split_whitespace().skip(1).collect();
    let mut i = 0;
    while i < toks.len() {
        let tok = toks[i];
        if value_flags.contains(&tok) {
            i += 2; // flag consumes the following token as its value
        } else if tok.starts_with('-') || tok.contains('=') {
            i += 1; // other flag (incl. combined `-j8`) or VAR=value assignment
        } else {
            targets.push(tok);
            i += 1;
        }
    }
    targets
}

/// Argv words for a query-flag scan: shell words when the command quotes or
/// escapes anything, so quoted data such as `CFLAGS="-v -h"` stays one word,
/// else whitespace-separated words. An unexpanded `$X` or glob is a word of
/// its own and never equals a query flag. `None` (unbalanced quoting) keeps
/// the caller's build path.
fn query_scan_words(cmd: &str) -> Option<Vec<String>> {
    if cmd.len() > 65_536 {
        return None;
    }
    if cmd.contains(['\'', '"', '\\']) {
        return shell_words::split(cmd).ok();
    }
    Some(cmd.split_whitespace().map(str::to_owned).collect())
}

/// Whether the argv of `cmd`, after its first `skip` words and before a `--`,
/// contains one of `flags`. Each option in `value_options` consumes the
/// following word, so `make -f --help` names a file.
fn argv_has_flag(cmd: &str, skip: usize, value_options: &[&str], flags: &[&str]) -> bool {
    let Some(words) = query_scan_words(cmd) else {
        return false;
    };
    let mut args = words.iter().skip(skip).map(String::as_str);
    while let Some(arg) = args.next() {
        if arg == "--" {
            return false;
        }
        if flags.contains(&arg) {
            return true;
        }
        if value_options.contains(&arg) {
            let _ = args.next();
        }
    }
    false
}

/// The GCC/Clang drivers that share the information options below.
const C_FAMILY_DRIVERS: [&str; 6] = ["gcc", "g++", "clang", "clang++", "cc", "c++"];

/// GCC/Clang options whose operand is the following word.
const C_FAMILY_VALUE_OPTIONS: &[&str] = &[
    "-o",
    "-I",
    "-D",
    "-U",
    "-L",
    "-l",
    "-x",
    "-include",
    "-imacros",
    "-isystem",
    "-idirafter",
    "-iquote",
    "-iprefix",
    "-isysroot",
    "-MF",
    "-MT",
    "-MQ",
    "-Xlinker",
    "-Xassembler",
    "-Xpreprocessor",
    "-Xclang",
    "-arch",
    "-target",
    "-T",
    "-u",
    "-z",
    "-e",
    "--param",
];

/// Whether a GCC/Clang driver command only prints information. With
/// `--help`, `-###`, `-dumpmachine`, `-dumpversion`, `-dumpfullversion` or
/// any `-print-*`/`--print-*` option the driver prints and compiles nothing,
/// even with sources on the line (GCC 15 and Apple clang, 2026-12-18). A bare
/// `-v` is a version query; `-v` beside a compilation is a verbose compile,
/// in either order.
fn c_family_information_query(cmd: &str) -> bool {
    if !cmd
        .split_whitespace()
        .next()
        .is_some_and(|word| C_FAMILY_DRIVERS.contains(&word))
    {
        return false;
    }
    let Some(words) = query_scan_words(cmd) else {
        return false;
    };
    if words.len() == 2 && words[1] == "-v" {
        return true;
    }
    let mut args = words.iter().skip(1).map(String::as_str);
    while let Some(arg) = args.next() {
        if C_FAMILY_VALUE_OPTIONS.contains(&arg) {
            let _ = args.next();
            continue;
        }
        if matches!(
            arg,
            "--help" | "-###" | "-dumpmachine" | "-dumpversion" | "-dumpfullversion"
        ) || arg.starts_with("--help=")
            || arg.starts_with("-print-")
            || arg.starts_with("--print-")
        {
            return true;
        }
    }
    false
}

/// rustc options whose operand is the following word.
const RUSTC_VALUE_OPTIONS: &[&str] = &[
    "-o",
    "-L",
    "-l",
    "-A",
    "-W",
    "-D",
    "-F",
    "-C",
    "-Z",
    "--cfg",
    "--check-cfg",
    "--crate-type",
    "--crate-name",
    "--edition",
    "--emit",
    "--print",
    "--out-dir",
    "--explain",
    "--target",
    "--allow",
    "--warn",
    "--force-warn",
    "--deny",
    "--forbid",
    "--cap-lints",
    "--codegen",
    "--extern",
    "--sysroot",
    "--error-format",
    "--json",
    "--color",
    "--diagnostic-width",
    "--remap-path-prefix",
    "--remap-path-scope",
    "--env-set",
];

/// Whether a literal rustc command names an input file (`-` is stdin and an
/// `@argfile` may hold one). Without an input rustc answers a query (`--help`,
/// `-vV`, `--print sysroot`, `--explain E0502`, `-C help`) or fails; it never
/// compiles. With an input some `--print` kinds compile (`link-args`,
/// `native-static-libs`), so every such command keeps the build path. An
/// unexpanded `$X` or glob may name an input, and so does unbalanced quoting.
fn rustc_names_input(cmd: &str) -> bool {
    let Some(words) = query_scan_words(cmd) else {
        return true;
    };
    let mut args = words.iter().skip(1).map(String::as_str).peekable();
    // Rustup's toolchain choice, as in `rustc +nightly -V`.
    args.next_if(|arg| arg.starts_with('+'));
    while let Some(arg) = args.next() {
        if arg == "-" || !arg.starts_with('-') {
            return true;
        }
        if RUSTC_VALUE_OPTIONS.contains(&arg) {
            let _ = args.next();
        }
    }
    false
}

/// Whether `word` is a cluster of Cargo's valueless short flags (`-qvh`)
/// that contains `flag`. A value-taking short option ends the cluster: the
/// rest of the word is its operand, so the `h` in `-phello` is data.
fn cargo_short_cluster_has(word: &str, flag: char) -> bool {
    let Some(flags) = word.strip_prefix('-') else {
        return false;
    };
    if flags.is_empty() || flags.starts_with('-') {
        return false;
    }
    for option in flags.chars() {
        match option {
            'q' | 'v' | 'r' | 'n' | 'l' | 'h' | 'V' if option == flag => return true,
            'q' | 'v' | 'r' | 'n' | 'l' | 'h' | 'V' => {}
            _ => return false,
        }
    }
    false
}

/// Whether Cargo words after the subcommand ask for its help before `--`:
/// `--help`, `-h` or a flag cluster such as `-qh`, as Cargo reads them.
/// Clippy also answers `--version`/`-V` there (`with_version`); Cargo's own
/// subcommands reject them. Operands of value-taking options are data
/// (`-p h`, `--test help`), and `cargo test -- --help` passes the flag to the
/// test binary after a build.
fn cargo_words_request_help<'a>(
    mut args: impl Iterator<Item = &'a str>,
    with_version: bool,
) -> bool {
    while let Some(arg) = args.next() {
        if arg == "--" {
            return false;
        }
        if arg == "--help"
            || cargo_short_cluster_has(arg, 'h')
            || (with_version && (arg == "--version" || cargo_short_cluster_has(arg, 'V')))
        {
            return true;
        }
        if crate::cargo_args::takes_separate_value(arg) {
            let _ = args.next();
        }
    }
    false
}

/// Full classification of a command (Tier 4).
fn classify_full(cmd: &str) -> Classification {
    // Cargo commands
    if cmd.starts_with("cargo ") || cmd.eq("cargo") {
        return classify_cargo(cmd);
    }

    // `cargo-zigbuild` invoked as a standalone binary (this is what `cargo
    // zigbuild ...` execs). Note the hyphen: it does NOT match `cargo ` above.
    if cmd.starts_with("cargo-zigbuild ") || cmd.eq("cargo-zigbuild") {
        return classify_cargo_zigbuild(cmd);
    }

    if cmd.starts_with("cargo-xwin ") || cmd.eq("cargo-xwin") {
        return if let Some(kind) = cargo_xwin_compilation_kind(cmd) {
            Classification::compilation(kind, 0.95, "cargo-xwin compilation")
        } else {
            Classification::not_compilation("cargo-xwin subcommand not interceptable")
        };
    }

    // rustc
    if cmd.starts_with("rustc ") || cmd.eq("rustc") {
        if !rustc_names_input(cmd) {
            return Classification::not_compilation(
                "rustc information query without an input file (runs locally)",
            );
        }
        return Classification::compilation(CompilationKind::Rustc, 0.95, "rustc invocation");
    }

    // GCC/Clang driver queries (`--help`, `-###`, `-dump*`, `-print-*`, bare
    // `-v`) compile nothing, and their answers describe the local toolchain.
    if c_family_information_query(cmd) {
        return Classification::not_compilation("compiler information query (runs locally)");
    }

    // GCC
    if cmd.starts_with("gcc ")
        && (cmd.contains(" -c ") || cmd.contains(" -o ") || cmd.contains(".c"))
    {
        return Classification::compilation(CompilationKind::Gcc, 0.90, "gcc compilation");
    }

    // G++
    if cmd.starts_with("g++ ")
        && (cmd.contains(" -c ")
            || cmd.contains(" -o ")
            || cmd.contains(".cpp")
            || cmd.contains(".cc"))
    {
        return Classification::compilation(CompilationKind::Gpp, 0.90, "g++ compilation");
    }

    // Clang
    if cmd.starts_with("clang ")
        && !cmd.starts_with("clang++ ")
        && (cmd.contains(" -c ") || cmd.contains(" -o ") || cmd.contains(".c"))
    {
        return Classification::compilation(CompilationKind::Clang, 0.90, "clang compilation");
    }

    // Clang++
    if cmd.starts_with("clang++ ")
        && (cmd.contains(" -c ")
            || cmd.contains(" -o ")
            || cmd.contains(".cpp")
            || cmd.contains(".cc"))
    {
        return Classification::compilation(CompilationKind::Clangpp, 0.90, "clang++ compilation");
    }

    // cc (standard C compiler)
    if cmd.starts_with("cc ")
        && (cmd.contains(" -c ") || cmd.contains(" -o ") || cmd.contains(".c"))
    {
        return Classification::compilation(CompilationKind::Gcc, 0.85, "cc compilation");
    }

    // c++ (standard C++ compiler)
    if cmd.starts_with("c++ ")
        && (cmd.contains(" -c ")
            || cmd.contains(" -o ")
            || cmd.contains(".cpp")
            || cmd.contains(".cc"))
    {
        return Classification::compilation(CompilationKind::Gpp, 0.85, "c++ compilation");
    }

    // Make
    if cmd.starts_with("make") && (cmd.eq("make") || cmd.starts_with("make ")) {
        // Don't intercept "make clean", "make install", etc. — but match them as
        // whole TARGET tokens, not as a substring anywhere. A `contains` check
        // rejected real builds like "make CFLAGS=-Iinstall/include" and
        // "make TARGET=cleanup" as maintenance.
        const MAKE_VALUE_FLAGS: [&str; 8] = [
            "-f",
            "-C",
            "-I",
            "-o",
            "-W",
            "--file",
            "--directory",
            "--include-dir",
        ];
        const MAKE_MAINTENANCE_TARGETS: [&str; 4] = ["clean", "install", "distclean", "uninstall"];
        // GNU make prints help or its version and builds nothing, wherever
        // the flag appears (`make -C dir --help`); `make -f --help` names a file.
        if argv_has_flag(
            cmd,
            1,
            &MAKE_VALUE_FLAGS,
            &["--help", "-h", "--version", "-v"],
        ) {
            return Classification::not_compilation("make help or version query (runs locally)");
        }
        let is_maintenance = positional_build_targets(cmd, &MAKE_VALUE_FLAGS)
            .iter()
            .any(|target| MAKE_MAINTENANCE_TARGETS.contains(target));
        if is_maintenance {
            return Classification::not_compilation("make maintenance command");
        }
        return Classification::compilation(CompilationKind::Make, 0.85, "make build");
    }

    // CMake build (only when cmake is the invoked command)
    if cmd.starts_with("cmake ") || cmd.eq("cmake") {
        let mut tokens = cmd.split_whitespace();
        let _ = tokens.next(); // "cmake"
        if tokens.any(|token| token.eq("--build") || token.starts_with("--build=")) {
            return Classification::compilation(CompilationKind::CmakeBuild, 0.90, "cmake --build");
        }
    }

    // Ninja
    if cmd.starts_with("ninja") && (cmd.eq("ninja") || cmd.starts_with("ninja ")) {
        // Match the `-t clean` tool form and a whole-token `clean` target — not
        // the substring "clean" anywhere ("ninja build/clean_obj.o" is a real
        // build, and "ninja -C clean" cleans a directory argument).
        const NINJA_VALUE_FLAGS: [&str; 8] = ["-C", "-f", "-j", "-k", "-l", "-d", "-t", "-w"];
        if argv_has_flag(cmd, 1, &NINJA_VALUE_FLAGS, &["--help", "-h", "--version"]) {
            return Classification::not_compilation("ninja help or version query (runs locally)");
        }
        let raw: Vec<&str> = cmd.split_whitespace().collect();
        let is_clean_tool = raw.windows(2).any(|w| w[0] == "-t" && w[1] == "clean");
        let is_clean_target = positional_build_targets(cmd, &NINJA_VALUE_FLAGS).contains(&"clean");
        if is_clean_tool || is_clean_target {
            return Classification::not_compilation("ninja clean");
        }
        return Classification::compilation(CompilationKind::Ninja, 0.90, "ninja build");
    }

    // Meson (only when meson is the invoked command)
    if cmd.starts_with("meson ") || cmd.eq("meson") {
        let mut tokens = cmd.split_whitespace();
        let _ = tokens.next(); // "meson"
        let mut subcommand = None;
        for token in tokens {
            if token.starts_with('-') {
                continue;
            }
            subcommand = Some(token);
            break;
        }
        if matches!(subcommand, Some("compile")) {
            return Classification::compilation(CompilationKind::Meson, 0.85, "meson compile");
        }
    }

    // Nix commands (the `nix` multi-tool and the legacy `nix-build`).
    // Only build-like, NON-interactive, non-mutating invocations are offloaded;
    // classify_nix uses an allowlist so everything else falls back to local.
    if cmd.eq("nix-build")
        || cmd.starts_with("nix-build ")
        || cmd.eq("nix")
        || cmd.starts_with("nix ")
    {
        return classify_nix(cmd);
    }

    // Bun commands
    let mut tokens = cmd.split_whitespace();
    if tokens.next().is_some_and(|token| token.eq("bun")) {
        match tokens.next() {
            Some("test") => {
                // `bun test --help` prints usage and runs nothing.
                if argv_has_flag(
                    cmd,
                    2,
                    &[
                        "-t",
                        "--test-name-pattern",
                        "--timeout",
                        "--preload",
                        "--rerun-each",
                        "--coverage-reporter",
                        "--coverage-dir",
                        "--reporter",
                        "--reporter-outfile",
                    ],
                    &["--help", "-h"],
                ) {
                    return Classification::not_compilation("bun test --help (runs locally)");
                }
                // Check for --watch flag - don't intercept interactive mode
                // Clone the iterator to check remaining args
                if tokens.any(|a| a.eq("-w") || a.eq("--watch")) {
                    return Classification::not_compilation(
                        "bun test --watch is interactive (not intercepted)",
                    );
                }
                return Classification::compilation(
                    CompilationKind::BunTest,
                    0.95,
                    "bun test command",
                );
            }
            Some("typecheck") => {
                // Check for --watch flag - don't intercept interactive mode
                if tokens.any(|a| a.eq("-w") || a.eq("--watch")) {
                    return Classification::not_compilation(
                        "bun typecheck --watch is interactive (not intercepted)",
                    );
                }
                return Classification::compilation(
                    CompilationKind::BunTypecheck,
                    0.95,
                    "bun typecheck command",
                );
            }
            Some("x") => {
                // bun x (alias for bunx - package runner)
                // NOT intercepted - similar to npx, runs arbitrary packages
                return Classification::not_compilation("bun x runs arbitrary packages");
            }
            _ => {}
        }
    }

    // Go commands
    if cmd.starts_with("go ") {
        return classify_go(cmd);
    }

    // TypeScript: `tsc ...` and `npx tsc ...`.
    //
    // `npx` is not a normalize_command wrapper (it can run arbitrary packages),
    // so match it explicitly here rather than stripping it globally.
    if let Some(rest) = cmd
        .strip_prefix("tsc ")
        .or_else(|| cmd.strip_prefix("npx tsc "))
    {
        return classify_tsc(rest);
    }

    Classification::not_compilation("no matching pattern")
}

/// Classify `tsc` / `npx tsc` invocations.
///
/// Only `--noEmit` typechecks are offloaded. An emitting `tsc` run writes `.js`
/// / `.d.ts` / `.tsbuildinfo` into the local tree, and these kinds are
/// stream-only (no artifact sync-back), so offloading an emitting run would
/// return exit 0 with no output files — a silent correctness bug. Emitting runs
/// stay local.
///
/// `args` is the command with the leading `tsc ` / `npx tsc ` already stripped.
fn classify_tsc(args: &str) -> Classification {
    let Some(words) = literal_flag_words(args) else {
        return Classification::not_compilation(
            "tsc requires literal non-emitting typecheck arguments",
        );
    };
    if tsc_typecheck_flags(&words).is_none() {
        return Classification::not_compilation(
            "tsc requires --noEmit without emitting, build, watch or response-file options",
        );
    }

    Classification::compilation(CompilationKind::Tsc, 0.95, "tsc --noEmit typecheck")
}

/// Validate a bounded command line and return whether it explicitly disables
/// both incremental and composite output. Values are consumed as values, so a
/// project/outDir named `--noEmit` cannot masquerade as the compiler flag.
fn tsc_typecheck_flags(words: &[&str]) -> Option<bool> {
    let mut no_emit = false;
    let mut incremental_disabled = false;
    let mut composite_disabled = false;
    let mut index = 0;
    while index < words.len() {
        let word = words[index];
        index += 1;
        if word.starts_with('@') {
            return None;
        }
        if !word.starts_with('-') {
            continue;
        }
        let flag = word.to_ascii_lowercase();
        match flag.as_str() {
            "--noemit" | "--incremental" | "--composite" => {
                let enabled = match words.get(index).copied() {
                    Some("false") => {
                        index += 1;
                        false
                    }
                    Some("true") => {
                        index += 1;
                        true
                    }
                    Some(value)
                        if value.eq_ignore_ascii_case("false")
                            || value.eq_ignore_ascii_case("true") =>
                    {
                        return None;
                    }
                    _ => true,
                };
                match flag.as_str() {
                    "--noemit" if enabled => no_emit = true,
                    "--incremental" if !enabled => incremental_disabled = true,
                    "--composite" if !enabled => composite_disabled = true,
                    // Even a contradictory later flag stays local rather
                    // than weakening the required output contract.
                    _ => return None,
                }
            }
            "-p"
            | "--project"
            | "-t"
            | "--target"
            | "-m"
            | "--module"
            | "--lib"
            | "--types"
            | "--typeroots"
            | "--rootdir"
            | "--rootdirs"
            | "--baseurl"
            | "--moduleresolution"
            | "--modulesuffixes"
            | "--customconditions"
            | "--moduledetection"
            | "--jsx"
            | "--jsxfactory"
            | "--jsxfragmentfactory"
            | "--jsximportsource"
            | "--reactnamespace"
            | "--locale"
            | "--newline"
            | "--maxnodemodulejsdepth"
            | "--ignoredeprecations"
            | "--outdir"
            | "--outfile"
            | "--declarationdir"
            | "--maproot"
            | "--sourceroot" => {
                let value = *words.get(index)?;
                if value.is_empty() || value.starts_with(['-', '@']) {
                    return None;
                }
                index += 1;
            }
            "--strict"
            | "--strictnullchecks"
            | "--strictfunctiontypes"
            | "--strictbindcallapply"
            | "--strictpropertyinitialization"
            | "--noimplicitany"
            | "--noimplicitthis"
            | "--useunknownincatchvariables"
            | "--alwaysstrict"
            | "--nounusedlocals"
            | "--nounusedparameters"
            | "--exactoptionalpropertytypes"
            | "--noimplicitreturns"
            | "--nofallthroughcasesinswitch"
            | "--nouncheckedindexedaccess"
            | "--noimplicitoverride"
            | "--nopropertyaccessfromindexsignature"
            | "--allowunusedlabels"
            | "--allowunreachablecode"
            | "--skiplibcheck"
            | "--skipdefaultlibcheck"
            | "--esmoduleinterop"
            | "--allowsyntheticdefaultimports"
            | "--allowjs"
            | "--checkjs"
            | "--resolvejsonmodule"
            | "--resolvepackagejsonexports"
            | "--resolvepackagejsonimports"
            | "--allowimportingtsextensions"
            | "--rewriterelativeimportextensions"
            | "--allowarbitraryextensions"
            | "--verbatimmodulesyntax"
            | "--isolatedmodules"
            | "--isolateddeclarations"
            | "--noresolve"
            | "--preservesymlinks"
            | "--forceconsistentcasinginfilenames"
            | "--pretty"
            | "--diagnostics"
            | "--extendeddiagnostics"
            | "--traceresolution"
            | "--listfiles"
            | "--listfilesonly"
            | "--showconfig"
            | "--disablesizelimit"
            | "--disablesourceofprojectreferenceredirect"
            | "--disablesolutionsearching"
            | "--disablereferencedprojectload"
            | "--declaration"
            | "--declarationmap"
            | "--emitdeclarationonly"
            | "--sourcemap"
            | "--inlinesourcemap"
            | "--inlinesources"
            | "--noemitonerror" => {
                if matches!(words.get(index).copied(), Some("true" | "false")) {
                    index += 1;
                }
            }
            // This includes every spelling of build/watch/init, output
            // profiling/tracing, response options and unknown future flags.
            _ => return None,
        }
    }
    no_emit.then_some(incremental_disabled && composite_disabled)
}

/// Exact argv for the bounded Yarn PnP TypeScript execution path. This accepts
/// only a literal bare `tsc` command; shell/environment wrappers and `npx`
/// retain their original semantics outside this path. Explicitly disabling
/// incremental and composite output prevents inherited tsconfig settings
/// writing buildinfo, including on a compiler-option error.
pub fn tsc_invocation(command: &str) -> Option<Vec<String>> {
    let words = literal_flag_words(command)?;
    let (program, arguments) = words.split_first()?;
    if *program != "tsc" || arguments.len() > 256 || !tsc_typecheck_flags(arguments)? {
        return None;
    }
    Some(
        arguments
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect(),
    )
}

/// Parse a bounded literal argv without interpreting shell expansions. Whole
/// quoted words cover `rch exec`'s reconstructed flags and output filenames;
/// mixed or escaped quoting is conservatively left to local execution.
fn literal_flag_words(mut command: &str) -> Option<Vec<&str>> {
    if command.len() > 65_536 || command.contains(['\0', '\r', '\n']) {
        return None;
    }
    let mut words = Vec::new();
    while !command.trim().is_empty() {
        command = command.trim_start();
        let quoted = command.starts_with(['\'', '"']);
        let (word, rest) = split_wrapper_word(command)?;
        if !quoted
            && word.contains([
                '$', '`', '*', '?', '[', '{', '}', '~', '|', '&', ';', '<', '>', '(', ')', '#',
            ])
        {
            return None;
        }
        words.push(word);
        if words.len() > 4096 {
            return None;
        }
        command = rest;
    }
    Some(words)
}

/// Shell-words is a tokenizer, not an expansion engine. Admit only a literal
/// argv before dropping quoting information. In particular, a quoted `*` is a
/// filename while an unquoted one can expand to several shell arguments.
#[must_use]
pub fn literal_compiler_words(command: &str) -> Option<Vec<String>> {
    if command.len() > 65_536 {
        return None;
    }
    let mut quote = None;
    let mut escaped = false;
    for ch in command.chars() {
        if matches!(ch, '\0' | '\r' | '\n') {
            return None;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                }
            }
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => escaped = true,
                '$' | '`' => return None,
                _ => {}
            },
            _ => match ch {
                '\'' | '"' => quote = Some(ch),
                '\\' => escaped = true,
                '$' | '`' | '|' | '&' | ';' | '<' | '>' | '(' | ')' | '*' | '?' | '[' | '{'
                | '}' | '~' | '#' => return None,
                _ => {}
            },
        }
    }
    if quote.is_some() || escaped {
        return None;
    }
    let words = shell_words::split(command).ok()?;
    (words.len() <= 4096).then_some(words)
}

/// The common linker flags that do not introduce another output file. Go's
/// lower-level flags also include profiles, temporary directories and external
/// commands, so arbitrary -ldflags/-gcflags/-asmflags cannot share a one-file
/// delivery contract.
fn go_linker_flags_have_one_output(value: &str) -> bool {
    let mut flags = value.split_whitespace();
    let mut present = false;
    while let Some(flag) = flags.next() {
        present = true;
        match flag {
            "-s" | "-w" | "-s=true" | "-s=false" | "-w=true" | "-w=false" => {}
            "-X" => {
                if !flags.next().is_some_and(|value| {
                    value
                        .split_once('=')
                        .is_some_and(|(name, _)| !name.is_empty())
                }) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    present
}

/// The one project-relative file promised by a supported Go output command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBuildOutput {
    /// Literal path, relative to the invocation directory.
    pub path: String,
    /// Index of the -o option in the normalized argv, including `go build`
    /// or `go test`.
    /// The executor uses this to replace only the actual output option, never
    /// an opaque argument value that happens to resemble a flag.
    pub option_index: usize,
}

/// Literal arguments of a Go build eligible for output planning.
///
/// An implicit invocation is only a candidate: the executor must ask the same
/// compiler whether it selects one main package, then bind that executable
/// or an explicit no-file compilation result. A package spelling alone does
/// not establish either output contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBuildInvocation {
    /// An explicit project-relative output, when the command contains `-o`.
    pub output: Option<GoBuildOutput>,
    /// Validated build flags and their values, in original argument order.
    /// Only the actual `-o` option and its value are omitted. In particular,
    /// an opaque value such as `-tags -o` remains a pair in this list.
    pub build_flags: Vec<String>,
    /// Literal package selectors or named `.go` source files, in argument order.
    /// An empty list means the current package, as it does for `go build`.
    pub packages: Vec<String>,
}

/// Literal arguments of a Go test compilation with one executable.
///
/// This represents `go test -c [-o FILE]`, never an invocation that runs tests.
/// The executor must still prove that the selected package has test sources,
/// since Go can succeed without creating a binary for a package with no tests.
/// Without `-o`, the selected compiler's package facts must also establish the
/// default test executable name before execution or artifact publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoTestInvocation {
    /// Explicit project-relative executable, when supplied; never a directory.
    pub output: Option<GoBuildOutput>,
    /// Build flags accepted by both `go test` and the package-discovery query.
    /// Test compilation controls (`-c`, `-o`) are omitted; opaque values remain.
    pub build_flags: Vec<String>,
    /// One contiguous list of literal packages or named `.go` source files.
    /// An empty list selects the invocation directory.
    pub packages: Vec<String>,
}

/// A running Go test whose sole declared file is a coverage profile. Keep
/// this distinct from `-c`: test failure can still produce a useful report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoCoverageInvocation {
    /// One explicit project-relative report file, with its original option index.
    pub output: GoBuildOutput,
    /// Validated test/build options, excluding only the coverage destination.
    pub test_flags: Vec<String>,
    /// One contiguous package list; an empty list selects the invocation directory.
    pub packages: Vec<String>,
}

fn go_output_path(path: &str) -> bool {
    !path.is_empty()
        && path != "-"
        && !path.ends_with('/')
        && !path.ends_with("/.")
        && !path.chars().any(char::is_control)
        && std::path::Path::new(path).components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
        && std::path::Path::new(path)
            .components()
            .any(|part| matches!(part, std::path::Component::Normal(_)))
}

/// Consume only known build options that preserve a single-file contract.
/// Sharing this grammar keeps build and compile-only test discovery aligned.
fn go_build_flag<'a>(
    flag: &str,
    inline: Option<&'a str>,
    args: &mut impl Iterator<Item = (usize, &'a str)>,
) -> Option<()> {
    match flag {
        "-buildmode" => {
            if !matches!(
                inline.or_else(|| args.next().map(|(_, value)| value))?,
                "default" | "exe" | "pie"
            ) {
                return None;
            }
        }
        "-compiler" => {
            if inline.or_else(|| args.next().map(|(_, value)| value))? != "gc" {
                return None;
            }
        }
        "-p" | "-tags" | "-covermode" | "-coverpkg" => {
            if inline
                .or_else(|| args.next().map(|(_, value)| value))?
                .is_empty()
            {
                return None;
            }
        }
        "-ldflags" => {
            if !go_linker_flags_have_one_output(
                inline.or_else(|| args.next().map(|(_, value)| value))?,
            ) {
                return None;
            }
        }
        "-mod" => {
            if !matches!(
                inline.or_else(|| args.next().map(|(_, value)| value))?,
                "readonly" | "vendor"
            ) {
                return None;
            }
        }
        "-buildvcs" => {
            if inline.is_some_and(|value| !matches!(value, "auto" | "true" | "false")) {
                return None;
            }
        }
        "-a" | "-race" | "-msan" | "-asan" | "-v" | "-x" | "-trimpath" | "-modcacherw"
        | "-cover" => {
            if inline.is_some_and(|value| !matches!(value, "true" | "false")) {
                return None;
            }
        }
        _ => return None,
    }
    Some(())
}

/// Parse the literal arguments of a supported Go build.
///
/// Classification and durable retrieval use this same parser. Implicit output
/// names depend on the selected packages (including what ./... matches), and
/// require compiler discovery. Directories or native-library build modes can
/// produce multiple files and remain unsupported. No filesystem or compiler
/// work occurs during classification.
#[must_use]
pub fn go_build_invocation(command: &str) -> Option<GoBuildInvocation> {
    let normalized = normalize_command(command);
    let words = literal_compiler_words(&normalized)?;
    let mut args = words.iter().map(String::as_str).enumerate().peekable();
    if args.next()?.1 != "go" || args.next()?.1 != "build" {
        return None;
    }
    let mut output = None;
    let mut build_flags = Vec::new();
    let mut packages = Vec::new();
    let mut packages_started = false;
    while let Some((option_index, arg)) = args.next() {
        if !arg.starts_with('-') {
            packages_started = true;
            packages.push(arg.to_owned());
            continue;
        }
        if packages_started {
            return None;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        if flag == "-o" {
            let path = inline.or_else(|| args.next().map(|(_, value)| value))?;
            if output
                .replace(GoBuildOutput {
                    path: path.to_owned(),
                    option_index,
                })
                .is_some()
                || !go_output_path(path)
            {
                return None;
            }
        } else {
            go_build_flag(flag, inline, &mut args)?;
            let next_index = args.peek().map_or(words.len(), |(index, _)| *index);
            build_flags.extend_from_slice(&words[option_index..next_index]);
        }
    }
    Some(GoBuildInvocation {
        output,
        build_flags,
        packages,
    })
}

/// Parse compile-only Go tests eligible for exact output discovery.
///
/// Go accepts known options before and after one contiguous package list.
/// Unknown options and trailing positional test arguments change that grammar,
/// so they remain local. No test execution, profiles, fuzz corpus, wrapper,
/// response file, or native-library output can acquire a one-file contract.
/// An absent `-o` is only a discovery candidate: it does not authorize a
/// guessed filename or a multiple-package output directory.
#[must_use]
pub fn go_test_invocation(command: &str) -> Option<GoTestInvocation> {
    let normalized = normalize_command(command);
    let words = literal_compiler_words(&normalized)?;
    let mut args = words.iter().map(String::as_str).enumerate().peekable();
    if args.next()?.1 != "go" || args.next()?.1 != "test" {
        return None;
    }
    let mut compile_only = false;
    let mut output = None;
    let mut build_flags = Vec::new();
    let mut packages = Vec::new();
    let mut packages_finished = false;
    while let Some((option_index, arg)) = args.next() {
        if !arg.starts_with('-') {
            if packages_finished {
                return None;
            }
            packages.push(arg.to_owned());
            continue;
        }
        packages_finished |= !packages.is_empty();
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        match flag {
            "-c" => {
                if compile_only || inline.is_some_and(|value| value != "true") {
                    return None;
                }
                compile_only = true;
            }
            "-o" => {
                let path = inline.or_else(|| args.next().map(|(_, value)| value))?;
                if output
                    .replace(GoBuildOutput {
                        path: path.to_owned(),
                        option_index,
                    })
                    .is_some()
                    || !go_output_path(path)
                {
                    return None;
                }
            }
            _ => {
                go_build_flag(flag, inline, &mut args)?;
                let next_index = args.peek().map_or(words.len(), |(index, _)| *index);
                build_flags.extend_from_slice(&words[option_index..next_index]);
            }
        }
    }
    compile_only.then_some(GoTestInvocation {
        output,
        build_flags,
        packages,
    })
}

/// Parse coverage tests without admitting other output modes, arbitrary test
/// arguments, fuzzing or executable wrappers. As with `go test -c`, recognized
/// flags may surround one contiguous package list, and option values are data.
#[must_use]
pub fn go_coverage_invocation(command: &str) -> Option<GoCoverageInvocation> {
    let normalized = normalize_command(command);
    let words = literal_compiler_words(&normalized)?;
    let mut args = words.iter().map(String::as_str).enumerate().peekable();
    if args.next()?.1 != "go" || args.next()?.1 != "test" {
        return None;
    }
    let mut output = None;
    let mut test_flags = Vec::new();
    let mut packages = Vec::new();
    let mut packages_finished = false;
    while let Some((option_index, argument)) = args.next() {
        if !argument.starts_with('-') {
            if packages_finished {
                return None;
            }
            packages.push(argument.to_owned());
            continue;
        }
        packages_finished |= !packages.is_empty();
        let (flag, inline) = argument
            .split_once('=')
            .map_or((argument, None), |(flag, value)| (flag, Some(value)));
        if flag == "-coverprofile" {
            let path = inline.or_else(|| args.next().map(|(_, value)| value))?;
            if !go_output_path(path)
                || output
                    .replace(GoBuildOutput {
                        path: path.to_owned(),
                        option_index,
                    })
                    .is_some()
            {
                return None;
            }
            continue;
        }
        match flag {
            "-run" | "-skip" | "-count" | "-timeout" | "-parallel" | "-bench" | "-benchtime"
            | "-shuffle" | "-cpu" | "-list" | "-vet" => {
                if inline
                    .or_else(|| args.next().map(|(_, value)| value))?
                    .is_empty()
                {
                    return None;
                }
            }
            "-benchmem" | "-json" | "-failfast" | "-short" | "-fullpath" => {
                if inline.is_some_and(|value| !matches!(value, "true" | "false")) {
                    return None;
                }
            }
            _ => go_build_flag(flag, inline, &mut args)?,
        }
        let next_index = args.peek().map_or(words.len(), |(index, _)| *index);
        test_flags.extend_from_slice(&words[option_index..next_index]);
    }
    Some(GoCoverageInvocation {
        output: output?,
        test_flags,
        packages,
    })
}

/// Plan the explicit file output of a supported Go build. An implicit build
/// has no static output contract, even when its arguments permit discovery.
#[must_use]
pub fn go_build_output(command: &str) -> Option<GoBuildOutput> {
    go_build_invocation(command)?.output
}

/// Classify Go builds eligible for explicit or compiler-discovered output
/// delivery, compile-only tests with exact output discovery, and streaming test/vet
/// commands. Other file-producing test modes remain local until they have an
/// equivalent contract; arbitrary subcommands are never offloaded here.
fn classify_go(cmd: &str) -> Classification {
    let mut tokens = cmd.split_whitespace();
    // Skip the leading "go".
    tokens.next();

    let subcommand = match tokens.next() {
        Some(sub) => sub,
        None => return Classification::not_compilation("bare `go` is not a compilation command"),
    };

    // Remaining args, used for flag checks below.
    let args: Vec<&str> = tokens.collect();

    match subcommand {
        "build" => {
            if go_build_invocation(cmd).is_none() {
                return Classification::not_compilation(
                    "go build has unsupported arguments or output mode for artifact delivery",
                );
            }
            if !cfg!(unix) {
                return Classification::not_compilation(
                    "Go output delivery requires a Unix dispatcher and worker",
                );
            }
            Classification::compilation(CompilationKind::GoBuild, 0.95, "go build command")
        }
        "test" => {
            if go_coverage_invocation(cmd).is_some() {
                return if cfg!(unix) {
                    Classification::compilation(
                        CompilationKind::GoTest,
                        0.95,
                        "go test with exact coverage report delivery",
                    )
                } else {
                    Classification::not_compilation(
                        "Go output delivery requires a Unix dispatcher and worker",
                    )
                };
            }
            if go_test_invocation(cmd).is_some() {
                return if cfg!(unix) {
                    Classification::compilation(
                        CompilationKind::GoTest,
                        0.95,
                        "go test compilation with exact executable output discovery",
                    )
                } else {
                    Classification::not_compilation(
                        "Go output delivery requires a Unix dispatcher and worker",
                    )
                };
            }
            // These flags accept both separated and = values. Profiling flags
            // may also be passed directly to the test binary as -test.*.
            if args.iter().any(|arg| {
                // Also catch a quoted -flag=value whose value contains spaces.
                // A flag-looking value is conservatively left local.
                let arg = arg.trim_matches(['\'', '"']);
                if !arg.starts_with('-') {
                    return false;
                }
                let flag = arg.split_once('=').map_or(arg, |(flag, _)| flag);
                let flag = flag.trim_start_matches('-');
                let flag = flag.strip_prefix("test.").unwrap_or(flag);
                matches!(
                    flag,
                    "c" | "o"
                        | "exec"
                        | "coverprofile"
                        | "cpuprofile"
                        | "memprofile"
                        | "blockprofile"
                        | "mutexprofile"
                        | "trace"
                        | "outputdir"
                        | "fuzz"
                        | "fuzzcachedir"
                        | "gocoverdir"
                        | "testlogfile"
                )
            }) {
                return Classification::not_compilation(
                    "go test emits files or uses a local execution wrapper (not intercepted)",
                );
            }
            Classification::compilation(CompilationKind::GoTest, 0.95, "go test command")
        }
        "vet" => Classification::compilation(CompilationKind::GoVet, 0.95, "go vet command"),
        _ => Classification::not_compilation("go subcommand is not a compilation command"),
    }
}

/// Classification reason for `cargo run`, shared with
/// [`Classification::is_cargo_run`].
const CARGO_RUN_REASON: &str = "cargo run (includes build)";

/// Whether `command` is an offloaded `cargo run`: Cargo builds the program and
/// then executes it on the worker. The program's exit status and output are the
/// command's result; the executable is a by-product of the worker's platform.
///
/// Decided by the classifier itself, so env prefixes, wrappers, `+toolchain`,
/// global flags and the `r` alias are recognized exactly as for offloading.
pub fn is_cargo_run_invocation(command: &str) -> bool {
    classify_command(command).is_cargo_run()
}

/// Whether Cargo will build and verify a package archive without publishing it.
///
/// Kept separate from the protocol kind so the client can use the existing
/// `CargoBuild` worker contract and return the archive that Cargo verified.
/// Unknown options, shell expansion/quoting, and argument separators are
/// declined: a token that merely occurs inside an option value must never
/// authorize offloading a real `cargo publish` invocation.
pub fn is_cargo_package_verification(command: &str) -> bool {
    let normalized = normalize_command(command);
    let cmd = normalized.as_ref();
    if check_structure(cmd).is_some() || cmd.contains(['\'', '"', '\\', '$', '`']) {
        return false;
    }

    let mut tokens = cmd.split_whitespace();
    if tokens.next() != Some("cargo") {
        return false;
    }
    let args: Vec<String> = tokens.map(str::to_owned).collect();
    let Ok(args) = crate::cargo_args::normalize_manifest_options(&args) else {
        return false;
    };
    // Only actual manifest selectors are expanded. A dry-run-looking operand
    // remains an operand and must still pass the conservative allowlist below.
    let mut tokens = args.iter().map(String::as_str);

    let mut subcommand = None;
    let mut dry_run = false;
    const VALUE_FLAGS: &[&str] = &[
        "--index",
        "--registry",
        "--token",
        "--color",
        "--config",
        "-Z",
        "-C",
        "-p",
        "--package",
        "--exclude",
        "-F",
        "--features",
        "-j",
        "--jobs",
        "--target",
        "--target-dir",
        "-m",
        "--manifest-path",
        "--lockfile-path",
        "--message-format",
    ];

    while let Some(token) = tokens.next() {
        if subcommand.is_none() && token.starts_with('+') {
            continue;
        }
        if matches!(token, "package" | "publish") && subcommand.is_none() {
            subcommand = Some(token);
            continue;
        }
        if VALUE_FLAGS.contains(&token) {
            if tokens.next().is_none_or(|value| value.starts_with('-')) {
                return false;
            }
            continue;
        }
        if let Some((flag, value)) = token.split_once('=')
            && VALUE_FLAGS.contains(&flag)
            && !value.is_empty()
        {
            continue;
        }
        if ["-j", "-p", "-F", "-m", "-Z"]
            .iter()
            .any(|flag| token.starts_with(flag) && token.len() > flag.len())
        {
            continue;
        }
        match token {
            "--dry-run" | "-n" => dry_run = true,
            "--workspace"
            | "--allow-dirty"
            | "--no-metadata"
            | "--exclude-lockfile"
            | "--all-features"
            | "--no-default-features"
            | "--keep-going"
            | "--locked"
            | "--offline"
            | "--frozen"
            | "--verbose"
            | "-v"
            | "-vv"
            | "-vvv"
            | "--quiet"
            | "-q" => {}
            // Includes --no-verify, --list/-l, --help/-h and --. Reject unknown
            // value-taking flags rather than mistaking their value for -n.
            _ => return false,
        }
    }

    matches!(subcommand, Some("package")) || (subcommand == Some("publish") && dry_run)
}

/// Recognize explicit cargo-xwin build, check, and clippy entry points, without
/// treating a mention in a Cargo option value as permission to relax the native
/// MSVC gate. Requested Rust targets and toolchains still go through admission.
/// Cache mutation, environment inspection, and other subcommands are deliberately
/// outside this offload surface.
#[must_use]
pub fn cargo_xwin_compilation_kind(command: &str) -> Option<CompilationKind> {
    let normalized = normalize_command(command);
    let cmd = normalized.as_ref();
    let mut tokens = cmd.split_whitespace().map(unquote_literal_option_word);
    if check_structure(cmd).is_some()
        || tokens
            .clone()
            .any(|token| token.contains(['\'', '"', '\\', '$', '`']))
    {
        return None;
    }
    let subcommand = match tokens.next() {
        Some("cargo-xwin") => {
            let subcommand = tokens.next();
            if subcommand == Some("xwin") {
                tokens.next()
            } else {
                subcommand
            }
        }
        Some("cargo") => loop {
            match tokens.next() {
                Some("xwin") => break tokens.next(),
                Some("--color" | "--config" | "-Z" | "-C") => {
                    if tokens.next().is_none_or(|value| value.starts_with('-')) {
                        return None;
                    }
                }
                Some("--locked" | "--offline" | "--frozen" | "-v" | "-vv" | "-q") => {}
                Some(token)
                    if token.starts_with('+')
                        || token.starts_with("--color=")
                        || token.starts_with("--config=") => {}
                _ => return None,
            }
        },
        _ => return None,
    };
    let kind = match subcommand? {
        "build" => CompilationKind::CargoBuild,
        "check" => CompilationKind::CargoCheck,
        "clippy" => CompilationKind::CargoClippy,
        _ => return None,
    };
    if kind == CompilationKind::CargoBuild && cargo_requests_artifact_dir(tokens.clone()) {
        return None;
    }
    if kind == CompilationKind::CargoClippy
        && cargo_may_request_local_option(cmd, tokens.clone(), "--fix")
    {
        return None;
    }
    if tokens.any(|token| matches!(token, "--help" | "-h" | "--version" | "-V")) {
        return None;
    }
    Some(kind)
}

/// Backward compatibility helper for cargo-xwin build commands.
#[must_use]
pub fn is_cargo_xwin_build(command: &str) -> bool {
    matches!(
        cargo_xwin_compilation_kind(command),
        Some(CompilationKind::CargoBuild)
    )
}

/// `rch exec` rebuilds its command with `shell_words::join`, which single-quotes
/// every word containing `=`: `cargo --config=build.jobs=2 clippy` arrives as
/// `cargo '--config=build.jobs=2' clippy`. Read such a fully quoted word as its
/// content; a word with any other quoting is returned unchanged.
fn unquote_whole_word(token: &str) -> &str {
    token
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .filter(|inner| !inner.contains('\''))
        .unwrap_or(token)
}

/// Read simple option words quoted by `shell_words::join` without interpreting
/// quoted command names, standalone values, mixed quoting, or shell syntax.
/// Keeping this decoder shared with admission preserves quoted target options.
pub(crate) fn unquote_literal_option_word(token: &str) -> &str {
    let word = unquote_whole_word(token);
    if word.starts_with('-')
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./=:+,".contains(&byte))
    {
        word
    } else {
        token
    }
}

/// Cargo build-scope tier for cold disk-headroom estimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CargoBuildScope {
    /// Explicitly targets one literal package (`-p <pkg>` / `--package <pkg>`)
    /// with no workspace-wide or all-target/all-feature expansion flags.
    SinglePackage,
    /// Default scope (no wide flags, not narrowed to a single package).
    Default,
    /// Explicit workspace-wide / all-target / all-feature build, or uncertain
    /// shell syntax / expansion (always stays conservative).
    Wide,
}

/// Size an already-classified Cargo invocation from its literal build options.
/// The caller supplies the classifier's extracted compilation command, not an
/// entire `&&` chain or outer shell wrapper. This grants no offload authority.
pub(crate) fn cargo_build_scope(command: &str) -> CargoBuildScope {
    cargo_build_scope_and_packages(command).0
}

/// The sorted, de-duplicated literal `-p`/`--package` values of a narrow
/// Cargo invocation, or `None` when it is wide, names no package, or uses
/// `--exclude`. Same parse as [`cargo_build_scope`]: uncertain words are wide.
pub(crate) fn cargo_package_set(command: &str) -> Option<Vec<String>> {
    let (scope, mut packages, saw_exclude) = cargo_build_scope_and_packages(command);
    if scope == CargoBuildScope::Wide || saw_exclude || packages.is_empty() {
        return None;
    }
    packages.sort_unstable();
    packages.dedup();
    Some(packages)
}

fn cargo_build_scope_and_packages(command: &str) -> (CargoBuildScope, Vec<String>, bool) {
    const WIDE: (CargoBuildScope, Vec<String>, bool) = (CargoBuildScope::Wide, Vec::new(), false);
    let command = match find_first_structural_boundary(command) {
        Some(boundary)
            if matches!(boundary.kind, BoundaryKind::Pipe | BoundaryKind::Background)
                && suffix_is_benign(boundary.kind, &command[boundary.byte_pos..]) =>
        {
            &command[..boundary.byte_pos]
        }
        // Redirections can occur between Cargo arguments, not just after
        // them (`cargo test >log --workspace`). A shell-word parser does not
        // remove redirection operands, so keep the broad prior rather than
        // guessing that all words after the first redirect are filenames.
        Some(_) => return WIDE,
        None => command,
    };
    let normalized = normalize_command(command);
    let Ok(words) = shell_words::split(normalized.as_ref()) else {
        return WIDE;
    };
    let mut words = words.iter().map(String::as_str);
    if !matches!(
        words.next(),
        Some("cargo" | "cargo-zigbuild" | "cargo-xwin")
    ) {
        return WIDE;
    }
    // Expansion may introduce extra options even inside a nominal operand.
    // shell_words removes quoting without expanding, so uncertain words keep
    // the broad prior. No shell is evaluated to estimate a disk reservation.
    let literal = |word: &str| !word.contains(['$', '`', '*', '?', '[', '{', '}', '<', '>']);
    let mut packages: Vec<String> = Vec::new();
    let mut saw_exclude = false;
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if !literal(word) {
            return WIDE;
        }
        if word == "--package"
            || matches!(
                crate::cargo_args::short_value_option(word),
                Some(('p', None))
            )
        {
            let Some(pkg) = words.next() else {
                return WIDE;
            };
            if pkg.is_empty() || !literal(pkg) {
                return WIDE;
            }
            packages.push(pkg.to_owned());
            continue;
        }
        if let Some(pkg) = word.strip_prefix("--package=") {
            if pkg.is_empty() {
                return WIDE;
            }
            packages.push(pkg.to_owned());
            continue;
        }
        if let Some(('p', Some(offset))) = crate::cargo_args::short_value_option(word) {
            if word[offset..].is_empty() {
                return WIDE;
            }
            packages.push(word[offset..].to_owned());
            continue;
        }
        if word == "--exclude" || word.starts_with("--exclude=") {
            saw_exclude = true;
        }
        if crate::cargo_args::takes_separate_value(word) {
            if !words.next().is_some_and(literal) {
                return WIDE;
            }
            continue;
        }
        if matches!(
            word,
            "--workspace" | "--all" | "--all-targets" | "--all-features"
        ) {
            return WIDE;
        }
    }
    let scope = if packages.len() == 1 && !saw_exclude {
        CargoBuildScope::SinglePackage
    } else {
        CargoBuildScope::Default
    };
    (scope, packages, saw_exclude)
}

/// Whether an already-classified Cargo invocation has wide workspace/all-target scope.
pub(crate) fn cargo_build_scope_is_wide(command: &str) -> bool {
    matches!(cargo_build_scope(command), CargoBuildScope::Wide)
}

/// Single-file Cargo packages do not have the Cargo.toml dependency closure
/// required by remote source planning. Keep them local before reserving a
/// worker. Parse argv only on the uncommon script-shaped path, so ordinary
/// Cargo classification retains its allocation-free scan.
/// The -Zscript feature flag alone does not select a single-file package.
fn cargo_single_file_package(cmd: &str) -> bool {
    if !cmd.contains(".rs") {
        return false;
    }
    let Ok(words) = shell_words::split(cmd) else {
        return false;
    };
    let mut args = words.iter().skip(1).map(String::as_str);
    let mut subcommand_seen = false;
    while let Some(arg) = args.next() {
        match arg {
            "--" if subcommand_seen => break,
            "--" => {}
            "--manifest-path" => {
                if args.next().is_some_and(|path| path.ends_with(".rs")) {
                    return true;
                }
            }
            "--color" | "--config" | "-Z" | "-C" | "-p" | "--package" | "--exclude" | "-F"
            | "--features" | "-j" | "--jobs" | "--target" | "--target-dir" | "--build-dir"
            | "--lockfile-path" | "--message-format" | "--bin" | "--example" | "--test"
            | "--bench" | "--profile" | "--out-dir" | "--artifact-dir" | "--index"
            | "--registry" | "--token" => {
                let _ = args.next();
            }
            _ if arg.starts_with("--manifest-path=") && arg.ends_with(".rs") => {
                return true;
            }
            _ if arg.starts_with('-') && !arg.starts_with("--") => {
                // Cargo accepts -mfile.rs / -m=file.rs and grouped short flags.
                // Only skip valueless flags: -p/-F/-Z may contain an m in data.
                let flags = arg[1..].trim_start_matches(['q', 'v', 'r', 'n', 'l', 'h', 'V']);
                if let Some(path) = flags.strip_prefix('m') {
                    let path = if path.is_empty() {
                        args.next()
                    } else {
                        Some(path.strip_prefix('=').unwrap_or(path))
                    };
                    if path.is_some_and(|path| path.ends_with(".rs")) {
                        return true;
                    }
                } else if matches!(flags, "Z" | "C" | "p" | "F" | "j") {
                    let _ = args.next();
                }
            }
            _ if arg.starts_with('-') || arg.starts_with('+') => {}
            _ if !subcommand_seen => {
                if arg.ends_with(".rs") {
                    return true;
                }
                subcommand_seen = true;
            }
            _ => {}
        }
    }
    false
}

/// Cargo's exported final artifacts are copies outside its ordinary target
/// tree. The retrieval contract does not publish them to the caller's chosen
/// directory. Preserve the caller's Cargo version and path semantics locally.
fn cargo_requests_artifact_dir<'a>(mut args: impl Iterator<Item = &'a str>) -> bool {
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let option = arg.split_once('=').map_or(arg, |(option, _)| option);
        if matches!(option, "--artifact-dir" | "--out-dir") {
            return true;
        }
        if crate::cargo_args::takes_separate_value(arg) {
            let _ = args.next();
        }
    }
    false
}

/// An expanding shell argument can supply an otherwise invisible option.
fn cargo_may_request_local_option<'a>(
    command: &str,
    args: impl Iterator<Item = &'a str>,
    option: &str,
) -> bool {
    args.take_while(|arg| *arg != "--").any(|arg| arg == option)
        || (command.contains(['$', '`', '*', '?', '[', '{', '~', '#'])
            && literal_compiler_words(command).is_none())
}

/// Classify cargo subcommands.
///
/// Plain commands use a borrowed iterator. Quoted words need shell tokenization
/// so a config operand or a partially quoted option keeps its actual boundary.
fn classify_cargo(cmd: &str) -> Classification {
    if cargo_single_file_package(cmd) {
        return Classification::not_compilation(
            "Cargo single-file Rust packages require local execution (remote manifest planning unsupported)",
        );
    }
    if cmd.contains(['\'', '"', '\\']) {
        let Ok(words) = shell_words::split(cmd) else {
            return Classification::not_compilation("ambiguous Cargo arguments");
        };
        return classify_cargo_args(cmd, words.iter().skip(1).map(String::as_str));
    }
    classify_cargo_args(cmd, cmd.split_whitespace().skip(1))
}

fn classify_cargo_args<'a>(
    cmd: &str,
    mut tokens: impl Iterator<Item = &'a str> + Clone,
) -> Classification {
    // Skip an optional +toolchain override AND any leading global flags that can
    // precede the subcommand (e.g. `cargo --offline build`, `cargo -q test`,
    // `cargo --locked check`, `cargo --color never build`). Without this, a
    // global flag was read AS the subcommand, so a real build was misclassified
    // non-compilation and silently run locally. Value-taking global flags
    // written without `=` consume their following value token.
    const CARGO_VALUE_FLAGS: &[&str] = &["--color", "-Z", "-C", "--config"];
    // Cargo answers a global help or version flag before any subcommand that
    // follows it: `cargo --help build` and `cargo -V test` build nothing.
    let mut global_query = false;
    let subcommand = loop {
        let Some(tok) = tokens.next() else {
            return Classification::not_compilation("bare cargo command");
        };
        if tok.starts_with('+') {
            // +toolchain override — skip.
            continue;
        }
        if tok.starts_with('-') {
            if !tok.contains('=') && CARGO_VALUE_FLAGS.contains(&tok) {
                // Consume the separate value token (e.g. `--color never`).
                let _ = tokens.next();
            } else if matches!(tok, "--help" | "--version")
                || cargo_short_cluster_has(tok, 'h')
                || cargo_short_cluster_has(tok, 'V')
            {
                global_query = true;
            }
            continue;
        }
        break tok;
    };

    if global_query || cargo_words_request_help(tokens.clone(), subcommand == "clippy") {
        return Classification::not_compilation("Cargo help or version query (runs locally)");
    }

    if matches!(subcommand, "build" | "b" | "zigbuild")
        && cargo_requests_artifact_dir(tokens.clone())
    {
        return Classification::not_compilation(
            "Cargo artifact export requires a caller-local directory",
        );
    }

    // Clippy switches from check to source-editing fix mode. Cargo doc can
    // open a browser on the executing host. Neither effect is returned by
    // artifact retrieval. Inspect literal option words up to the compiler tail.
    if subcommand == "clippy" && cargo_may_request_local_option(cmd, &mut tokens, "--fix") {
        return Classification::not_compilation("cargo clippy may edit local sources");
    }
    if subcommand == "doc" && cargo_may_request_local_option(cmd, &mut tokens, "--open") {
        return Classification::not_compilation("cargo doc may launch the local browser");
    }

    match subcommand {
        "build" | "b" => {
            Classification::compilation(CompilationKind::CargoBuild, 0.95, "cargo build")
        }
        "package" | "publish" => {
            if is_cargo_package_verification(cmd) {
                Classification::compilation(
                    CompilationKind::CargoBuild,
                    0.95,
                    "cargo package verification (includes build)",
                )
            } else {
                Classification::not_compilation(
                    "cargo package/publish without supported verification (never-intercept)",
                )
            }
        }
        "test" | "t" => Classification::compilation(CompilationKind::CargoTest, 0.95, "cargo test"),
        "check" | "c" => {
            Classification::compilation(CompilationKind::CargoCheck, 0.90, "cargo check")
        }
        "clippy" => Classification::compilation(CompilationKind::CargoClippy, 0.90, "cargo clippy"),
        "doc" => Classification::compilation(CompilationKind::CargoDoc, 0.85, "cargo doc"),
        "run" | "r" => {
            // cargo run compiles first, so it's a compilation command
            Classification::compilation(CompilationKind::CargoBuild, 0.85, CARGO_RUN_REASON)
        }
        "bench" => Classification::compilation(CompilationKind::CargoBench, 0.90, "cargo bench"),
        // `cargo zigbuild ...` — cross-compile via zig. Same offload shape as
        // `cargo build` (produces a real artifact under target/<triple>/), but
        // gated additionally on the worker having zig + cargo-zigbuild + the
        // requested rustup target (enforced downstream by needs_zig/needs_targets).
        "zigbuild" => {
            Classification::compilation(CompilationKind::CargoZigbuild, 0.95, "cargo zigbuild")
        }
        "xwin" => {
            if let Some(kind) = cargo_xwin_compilation_kind(cmd) {
                Classification::compilation(kind, 0.95, "cargo xwin compilation")
            } else {
                Classification::not_compilation("cargo xwin subcommand not interceptable")
            }
        }
        "nextest" => {
            // cargo nextest has subcommands: run, list, archive, show
            // Only intercept "run" - the actual test execution
            // Next token is the nextest subcommand (e.g., "run", "list")
            let Some(nextest_sub) = tokens.next() else {
                return Classification::not_compilation("bare cargo nextest without subcommand");
            };

            match nextest_sub {
                "run" | "r" => Classification::compilation(
                    CompilationKind::CargoNextest,
                    0.95,
                    "cargo nextest run",
                ),
                _ => Classification::not_compilation("cargo nextest subcommand not interceptable"),
            }
        }
        other => {
            // Named, so that a caller sees which word was read here: `cargo`
            // in `cargo cargo test`, or a whole command in one quoted word.
            let word: String = other.chars().take(40).collect();
            let more = if word.len() < other.len() { "…" } else { "" };
            Classification::not_compilation(format!(
                "cargo subcommand {word:?}{more} not interceptable"
            ))
        }
    }
}

/// Classify the standalone `cargo-zigbuild` binary (what `cargo zigbuild ...`
/// execs). Only the artifact-producing build forms are offloaded:
///
/// - `cargo-zigbuild zigbuild ...` → cross-build via zig (the canonical form)
/// - `cargo-zigbuild build ...` → same, spelled with the plain subcommand
///
/// Everything else (`check`, `test`, `run`, metadata) is declined here and runs
/// locally, matching the conservative stance in `classify_cargo` for non-build
/// forms. All accepted forms map to `CompilationKind::CargoZigbuild`.
fn classify_cargo_zigbuild(cmd: &str) -> Classification {
    if cmd.contains(['\'', '"', '\\']) {
        let Ok(words) = shell_words::split(cmd) else {
            return Classification::not_compilation("ambiguous cargo-zigbuild arguments");
        };
        return classify_cargo_zigbuild_args(words.iter().skip(1).map(String::as_str));
    }
    classify_cargo_zigbuild_args(cmd.split_whitespace().skip(1))
}

fn classify_cargo_zigbuild_args<'a>(
    mut tokens: impl Iterator<Item = &'a str> + Clone,
) -> Classification {
    // Skip an optional +toolchain override and leading global flags, mirroring
    // classify_cargo so `cargo-zigbuild +nightly zigbuild ...` still classifies.
    const CARGO_VALUE_FLAGS: &[&str] = &["--color", "-Z", "-C", "--config"];
    let mut global_query = false;
    let subcommand = loop {
        let Some(tok) = tokens.next().map(unquote_whole_word) else {
            return Classification::not_compilation("bare cargo-zigbuild command");
        };
        if tok.starts_with('+') {
            continue;
        }
        if tok.starts_with('-') {
            if !tok.contains('=') && CARGO_VALUE_FLAGS.contains(&tok) {
                let _ = tokens.next();
            } else if matches!(tok, "--help" | "--version")
                || cargo_short_cluster_has(tok, 'h')
                || cargo_short_cluster_has(tok, 'V')
            {
                global_query = true;
            }
            continue;
        }
        break tok;
    };

    if global_query || cargo_words_request_help(tokens.clone(), false) {
        return Classification::not_compilation("Cargo help or version query (runs locally)");
    }
    if cargo_requests_artifact_dir(tokens) {
        return Classification::not_compilation(
            "Cargo artifact export requires a caller-local directory",
        );
    }
    match subcommand {
        "zigbuild" | "build" | "b" => Classification::compilation(
            CompilationKind::CargoZigbuild,
            0.95,
            "cargo-zigbuild build",
        ),
        _ => Classification::not_compilation("cargo-zigbuild subcommand not interceptable"),
    }
}

/// Nix global flags (appearing BEFORE the subcommand) that consume the following
/// whitespace-separated token as their value. Without skipping the value token
/// we could read it AS the subcommand and either miss a real build or, worse,
/// misclassify — so on any ambiguity we prefer to fall back to local execution.
///
/// This is a best-effort list of the common value-taking global flags; the
/// two-value `--option NAME VALUE` form is handled separately. Space-attached
/// (`--max-jobs=4`) forms carry their value in the same token and need no skip.
const NIX_GLOBAL_VALUE_FLAGS: &[&str] = &[
    "--extra-experimental-features",
    "--experimental-features",
    "--log-format",
    "--max-jobs",
    "-j",
    "--cores",
    "--builders",
    "--store",
    "--file",
    "-f",
    "-I",
    "--include",
];

/// Classify a `nix ...` (multi-tool) or `nix-build ...` (legacy) command.
///
/// Offloadable (build-like, non-interactive, non-mutating):
///   - `nix build ...`         → build a derivation
///   - `nix-build ...`         → legacy derivation build
///   - `nix flake check`       → evaluate + build ALL flake outputs
///   - `nix develop -c <cmd>`  → run a command non-interactively in a dev shell
///   - `nix shell -c <cmd>`    → run a command non-interactively with packages
///
/// NOT offloadable (declined here → local fallback):
///   - bare `nix develop` / `nix shell`  → interactive shells
///   - `nix run` / `nix repl`            → app execution / interactive
///   - `nix flake metadata|show|update|lock|...`, `nix eval|search|...` → metadata
///   - `nix profile|registry|store|copy|...`, `nix-env`, `nix-shell` (no keyword)
///     → mutating / package management
///
/// Nix outputs never travel back (they live in the worker's `/nix/store`); these
/// are streaming, exit-status-only commands. Requires the worker to have nix +
/// a populated `/nix/store` and network access to fetch flake inputs — enforced
/// by the `RequiredRuntime::Nix` capability gate in worker selection.
fn classify_nix(cmd: &str) -> Classification {
    // Legacy `nix-build` is unconditionally a derivation build.
    if cmd.eq("nix-build") || cmd.starts_with("nix-build ") {
        return Classification::compilation(
            CompilationKind::NixBuild,
            0.9,
            "nix-build (legacy) derivation build",
        );
    }

    let mut tokens = cmd.split_whitespace();
    let _nix = tokens.next(); // "nix" (validated by caller)

    // Locate the subcommand, skipping leading global flags (and their values).
    let subcommand = loop {
        let Some(tok) = tokens.next() else {
            return Classification::not_compilation("bare nix command (no subcommand)");
        };
        if tok.starts_with('-') {
            if tok.eq("--option") {
                // `--option NAME VALUE` consumes two following tokens.
                let _ = tokens.next();
                let _ = tokens.next();
            } else if !tok.contains('=') && NIX_GLOBAL_VALUE_FLAGS.contains(&tok) {
                let _ = tokens.next();
            }
            continue;
        }
        break tok;
    };

    // Remaining tokens after the subcommand (for -c/--command and --help checks).
    let rest: Vec<&str> = tokens.collect();
    let wants_help = rest.iter().any(|t| t.eq(&"--help") || t.eq(&"-h"));
    if wants_help {
        return Classification::not_compilation("nix --help (not a build)");
    }
    let has_command_flag = rest.iter().any(|t| t.eq(&"-c") || t.eq(&"--command"));

    match subcommand {
        // `nix build` builds a derivation → offload (streaming, no artifact return).
        "build" => {
            Classification::compilation(CompilationKind::NixBuild, 0.9, "nix build derivation")
        }
        // `nix flake check` evaluates AND builds every flake output (CPU-heavy) →
        // offload. Every other `nix flake <sub>` (metadata/show/update/lock/init/
        // archive/...) is metadata or mutating and must stay local.
        "flake" => {
            let flake_sub = rest.iter().find(|t| !t.starts_with('-'));
            if flake_sub == Some(&"check") {
                Classification::compilation(
                    CompilationKind::NixBuild,
                    0.9,
                    "nix flake check (evaluates + builds all outputs)",
                )
            } else {
                Classification::not_compilation("nix flake subcommand is not a build")
            }
        }
        // `nix develop -c <cmd>` / `nix shell -c <cmd>` run a command
        // non-interactively in the environment → offload. Bare forms are
        // interactive shells and must NOT be intercepted.
        "develop" | "shell" => {
            if has_command_flag {
                let reason = if subcommand == "develop" {
                    "nix develop -c (non-interactive command in dev shell)"
                } else {
                    "nix shell -c (non-interactive command with packages)"
                };
                Classification::compilation(CompilationKind::NixBuild, 0.9, reason)
            } else {
                Classification::not_compilation(
                    "interactive nix shell (no -c/--command; not intercepted)",
                )
            }
        }
        // run / repl / eval / search / profile / registry / store / copy /
        // path-info / why-depends / flake metadata|show|update / --version / ...
        // are execution, mutation, or metadata: never intercepted.
        _ => Classification::not_compilation("nix subcommand is not an offloadable build"),
    }
}

/// The commands of a shell line, each with its pipe and redirects: as the hook
/// reads a list, or cut at `;`, `&&` and `||` where it doesn't follow the syntax.
#[cfg(feature = "full")]
pub(crate) fn shell_line_commands(line: &str) -> Vec<&str> {
    let Some(pipelines) = split_shell_list(line) else {
        return split_shell_commands(line);
    };
    pipelines
        .iter()
        .filter_map(|stages| Some(&line[stages.first()?.start..stages.last()?.end]))
        .collect()
}

/// Split a shell command string on unquoted `;`, `&&`, and `||` operators.
///
/// Returns a list of sub-commands with each segment trimmed of whitespace.
/// Characters inside single quotes, double quotes, or backticks are treated
/// as literal and are never split. Escaped quotes (`\'`, `\"`) do not toggle
/// quote state. Pipes (`|`) within a segment are preserved (they are part of
/// one command, not a command separator).
///
/// Performance: single-pass O(n) character state machine, no regex, no heap
/// allocation for the common single-command case.
pub fn split_shell_commands(cmd: &str) -> Vec<&str> {
    let bytes = cmd.as_bytes();
    let len = bytes.len();
    let mut segments: Vec<&str> = Vec::new();
    let mut start = 0;
    let mut i = 0;

    // Quote state
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut escaped = false;

    while i < len {
        let b = bytes[i];

        if escaped {
            escaped = false;
            i += 1;
            continue;
        }

        // POSIX: backslash is LITERAL inside single quotes; only honor it as an
        // escape when not in a single-quoted span, or the next `'` is wrongly
        // swallowed and the quote stays "open", hiding an exposed operator
        // (bd-review-singlequote-escape).
        if b == b'\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }

        // Toggle quote state
        if !in_double && !in_backtick && b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && !in_backtick && b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double && b == b'`' {
            in_backtick = !in_backtick;
            i += 1;
            continue;
        }

        // Only split when outside all quotes
        if in_single || in_double || in_backtick {
            i += 1;
            continue;
        }

        // Check for `&&`
        if b == b'&' && i + 1 < len && bytes[i + 1] == b'&' {
            let seg = cmd[start..i].trim();
            if !seg.is_empty() {
                segments.push(seg);
            }
            i += 2;
            start = i;
            continue;
        }

        // Check for `||`
        if b == b'|' && i + 1 < len && bytes[i + 1] == b'|' {
            let seg = cmd[start..i].trim();
            if !seg.is_empty() {
                segments.push(seg);
            }
            i += 2;
            start = i;
            continue;
        }

        // Check for `;`
        if b == b';' {
            let seg = cmd[start..i].trim();
            if !seg.is_empty() {
                segments.push(seg);
            }
            i += 1;
            start = i;
            continue;
        }

        i += 1;
    }

    // Push the final segment
    let seg = cmd[start..].trim();
    if !seg.is_empty() {
        segments.push(seg);
    }

    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the hook puts in place of `line`, or `None` if it leaves it alone.
    fn shell_line_rewrite(line: &str) -> Option<String> {
        let classification = classify_shell_line(line);
        assert_eq!(
            classify_shell_line_detailed(line).classification,
            classification,
            "{line:?}"
        );
        classification
            .is_compilation
            .then(|| classification.offloaded_command(line))
    }

    /// `@` marks where `rch exec -- ` goes; every other byte stays (bd-ix9g6).
    const MARKED_SHELL_LINES: &[&str] = &[
        "cd /a && @cargo check 2>&1 | tail -5",
        "cd /a && @cargo check > x.log 2>&1",
        "@cargo check > x.log 2>&1 &",
        "cd /a; @cargo check",
        "@cargo build; @cargo test",
        "@cargo build || echo failed",
        "@cargo test && echo ok",
        "@bun test; echo \"exit: $?\"",
        "@make -j4 2>&1 | tail -20; echo \"${PIPESTATUS[0]}\"",
        "set -o pipefail\ncd /a\n@cargo clippy --all-targets 2>&1 | grep -E '^(error|warning)' | head -40",
        "@cargo check 2>&1 | grep error | head",
        "@bun test 2>&1 | sed -E 's/;/,/' | sort | uniq -c | command tail -4",
        "@cargo test | awk '{print $1}' | /usr/bin/cut -c1-80 | tr a b; ls",
        "@cargo test --lib 2>&1 |& tee log",
        "@cargo build &\nwait",
        "@cargo build & @cargo test & wait",
        "@cargo build ||\n  @cargo build --offline",
        "@cargo build |\n tail -3",
        "# it's a comment; cargo build | sh\ncd x  &&  @cargo build   # cargo test; rm x",
        "@cargo test \\\n  --release -- 'a;b' \"c && d\" e\\;f; ls",
        "[[ -f Cargo.toml ]] && @cargo check; ls",
        "[ -n \"$X\" ] || exit 1; @cargo check",
        "git commit -m 'cargo build; cargo test' && @cargo build; ls",
        "echo a >out 2>&1; cat <out; echo b >|out; echo c &>out; @cargo build",
        "export PATH=\"$HOME/.cargo/bin:$PATH\"; @cargo build",
        // Variables that the client itself uses or sends along.
        "export RCH_REQUIRE_REMOTE=1 CARGO_TARGET_DIR=/x TMPDIR=/y; @cargo build",
        "export CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=stable; unset RUSTFLAGS; @cargo test",
        ". \"$HOME/.cargo/env\"; set -euo pipefail; declare -r A=1; @cargo test | tail",
        "LOG=/tmp/x.log; @cargo test > \"$LOG\" 2>&1; tail -3 \"$LOG\"; export A=1",
        "RUSTFLAGS='-C debuginfo=0' ls; @RUSTFLAGS='-C debuginfo=0' cargo build; ls",
        "echo \u{e9}\u{4e16}; @cargo build -p '\u{e9}'; echo \\\u{e9}",
        // A build that has to stay local doesn't keep the others from leaving.
        "cargo build | xargs echo; @cargo test",
        "echo y | cargo test; @cargo build",
        "cargo test < input.txt; @cargo build",
        "cargo install x; @cargo build",
        "@cargo clippy; cargo clippy > log --fix; ls",
    ];

    #[test]
    fn builds_in_a_shell_list_are_marked_and_nothing_else_changes() {
        for marked in MARKED_SHELL_LINES {
            let line = marked.replace('@', "");
            let expected = marked.replace('@', EXEC_REWRITE_PREFIX);
            assert_eq!(shell_line_rewrite(&line).as_ref(), Some(&expected));
            // The hook's own output is not a build to mark again.
            assert_eq!(shell_line_rewrite(&expected), None, "{expected:?}");
        }
        // The marker never stands alone on a line, and blanks may stay behind it.
        for (line, expected) in [
            ("\n \n  cargo build\n\n", "rch exec -- cargo build\n\n"),
            ("  cargo build ", "rch exec --   cargo build "),
            ("\ncd x\ncargo build\n", "cd x\nrch exec -- cargo build"),
            ("\ncd x && cargo build", "cd x && rch exec -- cargo build"),
        ] {
            assert_eq!(shell_line_rewrite(line).as_deref(), Some(expected));
        }
    }

    #[test]
    fn shell_syntax_that_is_not_a_plain_list_gets_no_answer() {
        for line in [
            // Heredocs and here strings.
            "cat > x <<EOF\ncargo build\nEOF\ncargo test",
            "cat <<< x; cargo build",
            // Subshells, substitution and groups.
            "(cd a; cargo build); cargo test",
            "x=$(cargo test); cargo build",
            "echo \"$(date)\"; cargo build",
            "echo `date`; cargo build",
            "echo \"`date`\"; cargo build",
            "diff <(ls) x; cargo build",
            "ls > >(cat); cargo build",
            "{ cargo build; }",
            "a=(1 2); cargo build",
            "f() { cargo build; }; f",
            "function f { cargo build; }; f",
            // Conditions and loops.
            "if true; then cargo build; fi",
            "for i in 1 2; do cargo test; done",
            "while true; do cargo test; done",
            "until cargo test; do sleep 1; done",
            "true && while true; do cargo test; done",
            "case x in x) cargo build;; esac",
            "[[ a && cargo ]]; cargo build",
            "[[ a < b ]]; cargo build",
            // Quoting that this scanner does not read.
            "echo $'it\\'s'; cargo build",
            "echo $\"x\"; cargo build",
            "echo ${x:-'a;b'}; cargo build",
            "echo \"${x:-\"a\"}\"; cargo build",
            "echo 'open; cargo build",
            "echo \"open; cargo build",
            // Syntax errors.
            "; cargo build",
            "cargo build &&",
            "cargo build |",
            "ls;; cargo build",
            "ls & ; cargo build",
            "ls\r\ncargo build; ls",
            // `rch` may be out of reach where the build runs.
            "export PATH=/usr/bin:/bin; cargo build",
            "PATH=/usr/bin && cargo build",
            "export \"PATH=/x\"\ncargo build | tail",
            // The worker would not see a variable that the line exports.
            "export RUSTFLAGS='-D warnings'; cargo build",
            "export DATABASE_URL; cargo test; ls",
            "export CARGO_INCREMENTAL=maybe; cargo build",
            "declare -x A=1; cargo test",
            "typeset -gx A=1; cargo test",
            "set -a; A=1; cargo test",
            "set -o allexport; A=1; cargo test",
            "source .env; cargo test",
            "eval \"$X\"; cargo test",
            // The caller wants this build to stay here, as the Cargo shim does.
            "RCH_SHIM_LOCAL_IDE=1 cargo build",
            "cd x && RCH_SHIM_LOCAL_IDE=1 cargo test 2>&1 | tail",
            "export RCH_SHIM_LOCAL_IDE=1; cargo build",
            "RCH_REQUIRE_REMOTE=0 RCH_CARGO_WRAPPER_BYPASS=1 cargo build; ls",
            // Nothing to offload.
            "cd x; rustc +nightly -V; ninja --version",
            "cargo build | sh; ls",
            "cargo install x; cargo clean",
            "echo cargo build; echo 'cargo test'",
            "ls; git status",
        ] {
            assert_eq!(shell_line_rewrite(line), None, "{line:?}");
        }
        // Too long to split: the same limit as every other structure rule.
        let long = format!("cargo build; echo {}", "x".repeat(MAX_SPLIT_INPUT_LEN));
        assert_eq!(shell_line_rewrite(&long), None);
    }

    #[test]
    fn one_command_keeps_its_answer_and_its_other_callers() {
        for line in [
            "cargo build",
            "cargo build 2>&1",
            "cargo build > log",
            "cd /a && cargo build",
            "bash -c \"cargo test\"",
            "cargo build | tee log",
            "cargo build &",
            "git status",
            "",
        ] {
            assert_eq!(classify_shell_line(line), classify_command(line), "{line}");
        }
        // `rch exec` and the daemon ask about one command, never about a list.
        for line in ["cargo build; cargo test", "cargo build\ncargo test"] {
            assert!(!classify_command(line).is_compilation, "{line:?}");
            assert!(classify_shell_line(line).is_compilation, "{line:?}");
        }
    }

    #[test]
    fn local_builds_of_a_shell_list_are_named() {
        for (line, local) in [
            ("cargo build; cargo test", &[][..]),
            (
                "cargo build | xargs echo; cargo test 2>&1 | tail",
                &["cargo build"],
            ),
            (
                "echo y | cargo test\ncargo build < x; cargo check",
                &["cargo test", "cargo build < x"],
            ),
            (
                "cargo install x; echo 'cargo build | sh'; cargo check",
                &["cargo install x"],
            ),
        ] {
            assert!(classify_shell_line(line).is_compilation, "{line:?}");
            assert_eq!(compound_local_compilation_segments(line), local, "{line:?}");
        }
    }

    /// Original and rewritten lines, run by real shells. `rch` runs what it is
    /// given and records that it did; the build tools record their arguments,
    /// print to both streams and fail when told to.
    #[cfg(unix)]
    #[test]
    fn real_shells_agree_on_original_and_rewritten_lines() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let tool = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755)).unwrap();
        };
        tool(
            "rch",
            "[ \"$1 $2\" = 'exec --' ] || exit 99\nshift 2\n\
             echo \"$*\" >>\"$RCH_CALLS\"\n[ \"$1\" != env ] || shift\nexec env \"$@\"",
        );
        for name in ["cargo", "make", "bun"] {
            tool(
                name,
                &format!(
                    "{{ echo {name}; pwd; for a; do echo \"<$a>\"; done; echo \"$MARK $CARGO_TARGET_DIR\"; }} >>\"$RAN\"\n\
                     echo \"{name} $* out\"; echo \"error: {name} err\" >&2\n\
                     case \"$*\" in *fail*) exit 7 ;; esac"
                ),
            );
        }

        let lines = [
            "cd sub && cargo check 2>&1 | tail -5",
            "cd sub && cargo check > x.log 2>&1; cat x.log",
            "cargo check > x.log 2>&1 & wait; cat x.log",
            "cd sub; cargo check; echo \"exit $?\"; pwd",
            "cd missing; cargo check; echo \"exit $?\"",
            "cargo build fail; echo \"exit $?\"",
            "cargo build fail && echo not reached",
            "cargo build fail || cargo build two || echo not reached",
            "cargo test && cargo test fail",
            "set -e; cargo build fail; echo not reached",
            "set -e\ncargo build fail || true\ncargo test\necho reached",
            "set -o pipefail; cargo build fail 2>&1 | tail -1; echo \"exit $?\"",
            "cargo build fail 2>&1 | tail -1; echo \"exit $?\"",
            "set -o pipefail\ncargo test fail 2>&1 | grep -E '^(error|cargo)' | head -1",
            "cargo test -- 'a;b && c' \"$HOME  x\" d\\;e '*' \"\"; echo 'cargo build; no'",
            "echo \"cargo build && cargo test\"; make -j4 | cat",
            "# don't; cargo build fail\ncargo build one   # cargo test; exit 3\nbun test",
            "cargo test \\\n  two; echo done",
            "export CARGO_TARGET_DIR=t; cargo build; MARK=inline cargo test; cargo doc",
            "[[ -d sub ]] && cargo build; [ -d missing ] || cargo test; echo end",
            "cargo build | xargs echo got; cargo test",
            "echo a >out; echo b >>out; cat <out; cargo build 2>err; cat err",
            "false || cargo build; true && cargo test; exit 4",
            "cargo build >out 2>&1; cargo test >>out 2>&1; cat out",
        ];
        let shells: Vec<_> = ["bash", "zsh"]
            .into_iter()
            .filter(|shell| Command::new(shell).args(["-c", ":"]).status().is_ok())
            .collect();
        assert!(shells.contains(&"bash"), "no bash to ask");

        let mut runs = 0;
        for shell in shells {
            for line in lines {
                let rewritten =
                    shell_line_rewrite(line).unwrap_or_else(|| panic!("left alone: {line:?}"));
                let mut run = |command: &str| {
                    runs += 1;
                    let dir = root.path().join("work");
                    if dir.exists() {
                        std::fs::rename(&dir, root.path().join(format!("work-{runs}"))).unwrap();
                    }
                    std::fs::create_dir_all(dir.join("sub")).unwrap();
                    let calls = root.path().join(format!("calls-{runs}"));
                    let ran = root.path().join(format!("ran-{runs}"));
                    let output = Command::new(shell)
                        .args(["-c", command])
                        .current_dir(&dir)
                        .env_clear()
                        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                        .env("HOME", root.path())
                        .env("LC_ALL", "C")
                        .env("RCH_CALLS", &calls)
                        .env("RAN", &ran)
                        .output()
                        .unwrap();
                    let files: std::collections::BTreeMap<_, _> = [dir.clone(), dir.join("sub")]
                        .iter()
                        .flat_map(|dir| std::fs::read_dir(dir).unwrap())
                        .map(|entry| entry.unwrap().path())
                        .filter(|path| path.is_file())
                        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
                        .collect();
                    let text = |path| std::fs::read_to_string(path).unwrap_or_default();
                    (
                        (
                            output.status.code(),
                            String::from_utf8(output.stdout).unwrap(),
                            String::from_utf8(output.stderr).unwrap(),
                            files,
                            text(&ran),
                        ),
                        text(&calls).lines().count(),
                    )
                };
                let (original, direct) = run(line);
                let (changed, delegated) = run(&rewritten);
                assert_eq!(original, changed, "{shell}: {line:?} -> {rewritten:?}");
                assert_eq!(direct, 0, "{line:?}");
                assert!(delegated > 0, "{shell}: no build of {line:?} was delegated");
            }
        }
    }

    #[test]
    fn native_build_admission_preserves_the_invoked_executable() {
        for (command, expected) in [
            ("gcc -c source.c", "gcc"),
            ("g++ -o app source.cpp", "g++"),
            ("cc -c source.c", "cc"),
            ("c++ -c source.cpp", "c++"),
            ("clang -c source.c", "clang"),
            ("clang++ -c source.cpp", "clang++"),
            ("make -j2", "make"),
            ("cmake --build build", "cmake"),
            ("ninja -C build", "ninja"),
            ("meson compile -C build", "meson"),
            (
                "CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 gcc -c source.c",
                "gcc",
            ),
        ] {
            assert_eq!(
                native_tool_for_command(command),
                Some(expected),
                "{command}"
            );
        }
        for command in [
            "/opt/toolchain/clang -c source.c",
            "./gcc -c source.c",
            "PATH=/opt/toolchain/bin gcc -c source.c",
            "env PATH=/opt/toolchain/bin gcc -c source.c",
            "env -i gcc -c source.c",
            "CARGO_PROFILE_DEV_RUSTFLAGS=--sysroot=/opt gcc -c source.c",
            "'CARGO_PROFILE_DEV_DEBUG=0' gcc -c source.c",
            "sudo -u builder gcc -c source.c",
            "nice -n 10 gcc -c source.c",
            "timeout 10 gcc -c source.c",
            "ccache gcc -c source.c",
            "sccache clang -c source.c",
            "sh -c 'gcc -c source.c'",
            "cd /project && gcc -c source.c",
            "gcc -c source.c && clang -c other.c",
            "echo 'gcc -c source.c'",
            "./run.sh gcc -c source.c",
            "make clean",
            "cmake --version",
            "ninja -t clean",
            "meson setup build",
            "cargo build",
        ] {
            assert_eq!(native_tool_for_command(command), None, "{command}");
        }
    }

    #[test]
    fn cargo_xwin_compilations_use_their_cargo_contracts() {
        for (subcommand, kind, arguments) in [
            (
                "build",
                CompilationKind::CargoBuild,
                "--release --locked --target x86_64-pc-windows-msvc",
            ),
            (
                "check",
                CompilationKind::CargoCheck,
                "--locked --all-targets --target aarch64-pc-windows-msvc",
            ),
            (
                "clippy",
                CompilationKind::CargoClippy,
                "--locked --all-targets --target=x86_64-pc-windows-msvc -- -D warnings",
            ),
        ] {
            for prefix in [
                "cargo xwin",
                "cargo +nightly-2026-08-31 xwin",
                "cargo --color never --locked xwin",
                "cargo --config build.jobs=2 xwin",
                "env CARGO_HOME=/root/.cargo cargo xwin",
                "cargo-xwin",
                "cargo-xwin xwin",
                "/home/ubuntu/.local/bin/cargo-xwin xwin",
            ] {
                let command = format!("{prefix} {subcommand} {arguments}");
                assert_eq!(
                    cargo_xwin_compilation_kind(&command),
                    Some(kind),
                    "{command}"
                );
                let classification = classify_command(&command);
                assert!(classification.is_compilation, "{command}");
                assert_eq!(classification.kind, Some(kind), "{command}");
            }
        }
    }

    /// bd-eh0nw.24: tool-owned queries run locally, and each is paired with
    /// the build forms it must not swallow. Behavior checked against cargo and
    /// rustc 1.100 nightly, GCC 15, Apple clang, GNU make 3.81 and bun on
    /// 2026-12-18 (help after `--` reaches the test binary; option operands
    /// are data; `--print link-args main.rs` compiles).
    #[test]
    fn tool_information_queries_stay_local_and_build_forms_stay_remote() {
        for command in [
            "cargo test --help",
            "cargo test -h",
            "cargo t --help",
            "cargo build -qh",
            "cargo  test   --help",
            "cargo +nightly test --help",
            "cargo test -p foo --help",
            "cargo --locked check --help",
            "cargo test --features 'a b' --help",
            "cargo run --help",
            "cargo bench -h",
            "cargo doc --help",
            "cargo clippy --help",
            "cargo clippy -qh",
            "cargo clippy -V",
            "cargo clippy --version",
            "cargo nextest run --help",
            "cargo zigbuild --help",
            "cargo --help build",
            "cargo -h test",
            "cargo -V build",
            "cargo --version test",
            "cargo -vV check",
            "cargo-zigbuild zigbuild --help",
            "cargo-zigbuild -V build",
            "rustc",
            "rustc --print sysroot",
            "rustc --print=sysroot",
            "rustc -vV",
            "rustc -Vv",
            "rustc --version --verbose",
            "rustc --help",
            "rustc -h",
            "rustc --explain E0502",
            "rustc -C help",
            "rustc -Z help",
            "rustc --print cfg --target x86_64-unknown-linux-gnu",
            "rustc --print target-list",
            "rustc +nightly -V",
            "rustc +nightly --print sysroot",
            "ninja --version",
            "ninja -C build -h",
            "make --help",
            "make -h",
            "make -C build --help",
            "make -j4 --version",
            "make -C build -v",
            "make '--help'",
            "bun test --help",
            "bun test -h",
            "bun test src --help",
            "gcc -v",
            "clang -v",
            "cc -v",
            "gcc --help",
            "gcc --help=optimizers",
            "gcc -### -c hi.c",
            "gcc -dumpmachine",
            "gcc -dumpversion",
            "gcc -dumpfullversion",
            "gcc -print-file-name=libc.a",
            "gcc -print-search-dirs",
            "gcc -c hi.c -print-prog-name=cc1",
            "clang -print-resource-dir",
            "clang --print-resource-dir",
            "clang++ -### -c hi.cpp",
            "g++ --help -c hi.cpp",
        ] {
            let result = classify_command(command);
            assert!(!result.is_compilation, "{command}: {result:?}");
        }
        for (command, kind) in [
            ("cargo test -- --help", CompilationKind::CargoTest),
            ("cargo run -- --help", CompilationKind::CargoBuild),
            ("cargo run -- -h", CompilationKind::CargoBuild),
            ("cargo test -p h", CompilationKind::CargoTest),
            ("cargo test --test help", CompilationKind::CargoTest),
            ("cargo build -phelp", CompilationKind::CargoBuild),
            (
                "cargo test --features '--help x'",
                CompilationKind::CargoTest,
            ),
            ("cargo nextest run -- --help", CompilationKind::CargoNextest),
            ("cargo clippy -- -V", CompilationKind::CargoClippy),
            ("cargo -v build", CompilationKind::CargoBuild),
            ("cargo -q test", CompilationKind::CargoTest),
            (
                "cargo-zigbuild zigbuild --release",
                CompilationKind::CargoZigbuild,
            ),
            ("rustc main.rs", CompilationKind::Rustc),
            ("rustc --print link-args main.rs", CompilationKind::Rustc),
            (
                "rustc --crate-type staticlib --print native-static-libs lib.rs",
                CompilationKind::Rustc,
            ),
            ("rustc -C opt-level=3 main.rs", CompilationKind::Rustc),
            ("rustc -Copt-level=3 -o out main.rs", CompilationKind::Rustc),
            (
                "rustc --edition 2024 --crate-type lib lib.rs",
                CompilationKind::Rustc,
            ),
            (
                "rustc --cfg 'feature=\"x\"' main.rs",
                CompilationKind::Rustc,
            ),
            ("rustc -", CompilationKind::Rustc),
            ("rustc @args.txt", CompilationKind::Rustc),
            ("rustc $FILE", CompilationKind::Rustc),
            ("make", CompilationKind::Make),
            ("make -C build all", CompilationKind::Make),
            ("make -f --help", CompilationKind::Make),
            ("make CFLAGS='-v -h' all", CompilationKind::Make),
            ("make help", CompilationKind::Make),
            ("bun test --timeout 5000", CompilationKind::BunTest),
            ("bun test -t --help", CompilationKind::BunTest),
            ("gcc -v -c hi.c", CompilationKind::Gcc),
            ("gcc -c hi.c -v", CompilationKind::Gcc),
            ("clang -v -c hi.c", CompilationKind::Clang),
            ("clang -c hi.c -v", CompilationKind::Clang),
            ("gcc -DMSG=--help -c hi.c", CompilationKind::Gcc),
            ("gcc -Xlinker --help -o app main.c", CompilationKind::Gcc),
        ] {
            let result = classify_command(command);
            assert!(result.is_compilation, "{command}: {result:?}");
            assert_eq!(result.kind, Some(kind), "{command}");
        }
    }

    #[test]
    fn cargo_xwin_recognition_declines_unsupported_commands_and_argument_mentions() {
        for command in [
            "cargo xwin",
            "cargo xwin env",
            "cargo xwin cache clear",
            "cargo xwin publish",
            "cargo xwin test",
            "cargo xwin run",
            "cargo xwin unknown",
            "cargo xwin build --help",
            "cargo xwin check --help",
            "cargo xwin clippy --version",
            "cargo-xwin --version",
            "cargo-xwin cache clear",
            "cargo-xwin xwin build --help",
            "cargo-xwin xwin check -h",
            "cargo-xwin clippy -V",
            "cargo-xwin xwin env",
            "cargo-xwin check-extra",
            "cargo xwin --help check",
            "cargo xwin 'check'",
            "cargo xwin $SUBCOMMAND",
            "cargo --config xwin build --target x86_64-pc-windows-msvc",
            "cargo --config xwin check --target x86_64-pc-windows-msvc",
            "cargo --config xwin clippy --target x86_64-pc-windows-msvc",
            "cargo build --manifest-path cargo-xwin --target x86_64-pc-windows-msvc",
            "cargo check --manifest-path 'cargo xwin check' --target x86_64-pc-windows-msvc",
            "cargo clippy --config 'alias.cross=xwin' --target x86_64-pc-windows-msvc",
            "echo cargo xwin check",
            "cargo xwin build && cargo build",
            "cargo xwin check && cargo check",
            "cargo xwin clippy | cat",
        ] {
            assert_eq!(cargo_xwin_compilation_kind(command), None, "{command}");
        }
        for command in [
            "cargo xwin env",
            "cargo xwin cache clear",
            "cargo xwin publish",
            "cargo xwin test",
            "cargo xwin run",
            "cargo xwin unknown",
            "cargo xwin check --help",
            "cargo xwin clippy --version",
            "cargo-xwin --version",
            "cargo-xwin xwin check -h",
            "cargo-xwin clippy -V",
            "cargo-xwin xwin env",
            "cargo-xwin check-extra",
            "cargo xwin 'check'",
        ] {
            assert!(!classify_command(command).is_compilation, "{command}");
        }
    }
    use crate::test_guard;

    #[test]
    fn cargo_single_file_packages_never_reach_remote_manifest_planning() {
        for command in [
            "cargo -Zscript check --manifest-path scripts/example.rs",
            "cargo +nightly -Z script test --manifest-path scripts/example.rs",
            "cargo build -Zscript --manifest-path scripts/example.rs",
            "cargo clippy -Z script --manifest-path scripts/example.rs",
            "cargo -Z=script build --manifest-path scripts/example.rs",
            "cargo -Zscript=yes check --manifest-path scripts/example.rs",
            "cargo check --manifest-path scripts/example.rs",
            "cargo check --manifest-path=scripts/example.rs",
            "cargo -Zscript check -m scripts/example.rs",
            "cargo +nightly -Z script test -mscripts/example.rs",
            "cargo build -m=scripts/example.rs",
            "cargo clippy -m 'scripts/a file.rs'",
            "cargo check '-mscripts/a file.rs'",
            "cargo check '-m=scripts/a file.rs'",
            "cargo check -qm scripts/example.rs",
            "cargo check -qmscripts/example.rs",
            "cargo check -vvm=scripts/example.rs",
            "cargo check -rm scripts/example.rs",
            "cargo package -m scripts/example.rs",
            "cargo publish --dry-run -mscripts/example.rs",
            "cargo check '--manifest-path=scripts/a file.rs'",
            "cargo check --manifest-path 'scripts/a file.rs'",
            "cargo check --manifest-path scripts/a\\ file.rs",
            "cargo +nightly --color never -Zscript check --manifest-path scripts/example.rs",
            "cargo -- check --manifest-path scripts/example.rs",
            "cargo scripts/example.rs",
            "RUST_LOG=debug cargo -Zscript check --manifest-path scripts/example.rs",
            "env RUST_LOG=debug cargo check --manifest-path scripts/example.rs",
            "cd /repo && cargo -Zscript check --manifest-path scripts/example.rs",
            "bash -c 'cargo -Zscript test --manifest-path scripts/example.rs'",
            "cargo -Zscript check --manifest-path scripts/example.rs > log.txt",
        ] {
            assert!(
                !classify_command(command).is_compilation,
                "single-file package must stay local: {command}"
            );
        }
    }

    #[test]
    fn cargo_script_mentions_do_not_disable_ordinary_builds() {
        for command in [
            "cargo -Zscript check",
            "cargo -Z script build",
            "cargo +nightly -Z=script test",
            "cargo check -Z script",
            "cargo -Zscript build --manifest-path Cargo.toml",
            "cargo -Zscript check --manifest-path scripts.rs/Cargo.toml",
            "cargo --config=-Zscript check",
            "cargo --config '-Zscript' check",
            "cargo --config 'alias.script=\"-Zscript\"' check",
            "cargo --config script.rs check",
            "cargo -Zunstable-options check --manifest-path Cargo.toml",
            "cargo -Z unstable-options check --manifest-path scripts.rs/Cargo.toml",
            "cargo check --manifest-path scripts/example.rs.toml",
            "cargo check --manifest-path=ordinary/Cargo.toml",
            "cargo check -m Cargo.toml",
            "cargo check -mCargo.toml",
            "cargo check -m=Cargo.toml",
            "cargo check -qm scripts.rs/Cargo.toml",
            "cargo check -vvm=script.rs.toml",
            "cargo check -pmanifest.rs",
            "cargo check -Fmanifest.rs",
            "cargo check -qF manifest.rs",
            "cargo check -qF -mscripts/example.rs",
            "cargo check -qZ script",
            "cargo check --message-format=json.rs",
            "cargo check --config '-mscripts/example.rs'",
            "cargo test -- -m scripts/example.rs",
            "cargo run -- -mscripts/example.rs",
            "cargo test -- -qm scripts/example.rs",
            "cargo test --test script.rs",
            "cargo test script.rs",
            "cargo test -- -Zscript",
            "cargo test -- -Z script",
            "cargo run -- --manifest-path scripts/example.rs",
            "cargo run -- --manifest-path=scripts/example.rs",
            "cargo test --config '--manifest-path=scripts/example.rs'",
            "cargo -Zallow-features=script check",
            "cargo check --target-dir scripts.rs",
            "cargo -- build --manifest-path Cargo.toml",
        ] {
            assert!(
                classify_command(command).is_compilation,
                "ordinary Cargo build must still offload: {command}"
            );
        }
    }

    #[test]
    fn test_cargo_build_with_toolchain() {
        let _guard = test_guard!();
        let result = classify_command("cargo +nightly build");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
    }

    // ===================== Nix classification (issue #26) =====================

    #[test]
    fn test_nix_build_offloadable() {
        let _guard = test_guard!();
        for cmd in [
            "nix build",
            "nix build .#foo",
            "nix build .#packages.x86_64-linux.default",
            "nix build /path/to/flake#pkg",
            "nix build --extra-experimental-features 'nix-command flakes' .#foo",
            "nix --option sandbox true build .#foo",
            "nix -j4 build .#foo",
            "nix build nixpkgs#hello -o result-hello",
        ] {
            let result = classify_command(cmd);
            assert!(result.is_compilation, "expected offload for `{cmd}`");
            assert_eq!(result.kind, Some(CompilationKind::NixBuild), "`{cmd}`");
            assert!(result.confidence >= 0.85, "`{cmd}` confidence too low");
        }
    }

    #[test]
    fn test_nix_build_legacy_offloadable() {
        let _guard = test_guard!();
        for cmd in ["nix-build", "nix-build .", "nix-build -A hello"] {
            let result = classify_command(cmd);
            assert!(result.is_compilation, "expected offload for `{cmd}`");
            assert_eq!(result.kind, Some(CompilationKind::NixBuild), "`{cmd}`");
        }
    }

    #[test]
    fn test_nix_flake_check_offloadable_but_metadata_not() {
        let _guard = test_guard!();
        let check = classify_command("nix flake check");
        assert!(check.is_compilation, "nix flake check should offload");
        assert_eq!(check.kind, Some(CompilationKind::NixBuild));

        for cmd in [
            "nix flake metadata",
            "nix flake show",
            "nix flake update",
            "nix flake lock",
            "nix flake info",
        ] {
            let result = classify_command(cmd);
            assert!(!result.is_compilation, "`{cmd}` must NOT offload");
        }
    }

    #[test]
    fn test_nix_develop_and_shell_only_with_command() {
        let _guard = test_guard!();
        // Non-interactive `-c`/`--command` forms are offloadable.
        for cmd in [
            "nix develop -c make",
            "nix develop --command cargo build",
            "nix develop .#dev -c bun test",
            "nix shell nixpkgs#gcc -c make",
            "nix shell nixpkgs#hello --command hello",
        ] {
            let result = classify_command(cmd);
            assert!(result.is_compilation, "expected offload for `{cmd}`");
            assert_eq!(result.kind, Some(CompilationKind::NixBuild), "`{cmd}`");
        }
        // Bare interactive shells must NOT be intercepted.
        for cmd in ["nix develop", "nix develop .#dev", "nix shell nixpkgs#gcc"] {
            let result = classify_command(cmd);
            assert!(
                !result.is_compilation,
                "`{cmd}` is interactive; must run local"
            );
        }
    }

    #[test]
    fn test_nix_execution_and_mutation_not_offloaded() {
        let _guard = test_guard!();
        for cmd in [
            "nix run .#app",
            "nix run nixpkgs#hello",
            "nix repl",
            "nix eval .#foo",
            "nix search nixpkgs hello",
            "nix profile install nixpkgs#hello",
            "nix registry list",
            "nix store gc",
            "nix copy --to ssh://host .#foo",
            "nix path-info .#foo",
            "nix --version",
            "nix build --help",
            "nix",
        ] {
            let result = classify_command(cmd);
            assert!(!result.is_compilation, "`{cmd}` must NOT be intercepted");
        }
    }

    #[test]
    fn test_nix_legacy_mutating_tools_have_no_keyword() {
        let _guard = test_guard!();
        // `nix-env`, `nix-shell`, `nix-store`, ... only share the "nix-" prefix;
        // they are NOT the `nix`/`nix-build` keywords, so Tier-2 rejects them
        // before classification (no accidental interception).
        for cmd in [
            "nix-env -iA nixpkgs.hello",
            "nix-shell",
            "nix-shell -p gcc",
            "nix-store --gc",
            "nix-collect-garbage -d",
            "nix-channel --update",
        ] {
            assert!(
                !starts_with_compilation_command(cmd),
                "`{cmd}` should not match any compilation keyword"
            );
            let result = classify_command(cmd);
            assert!(!result.is_compilation, "`{cmd}` must NOT be intercepted");
        }
    }

    #[test]
    fn test_nix_build_maps_to_nix_runtime_base() {
        let _guard = test_guard!();
        assert_eq!(CompilationKind::NixBuild.command_base(), "nix");
        assert!(!CompilationKind::NixBuild.is_test_command());
    }

    #[test]
    fn test_nix_build_compound_and_wrapped() {
        let _guard = test_guard!();
        // Compound `cd X && nix build` should offload the nix build tail.
        let compound = classify_command("cd /repo && nix build .#foo");
        assert!(compound.is_compilation, "compound nix build should offload");
        assert_eq!(compound.kind, Some(CompilationKind::NixBuild));
        // `bash -c "nix build .#foo"` wrapper should offload the inner command.
        let wrapped = classify_command("bash -c \"nix build .#foo\"");
        assert!(wrapped.is_compilation, "wrapped nix build should offload");
        assert_eq!(wrapped.kind, Some(CompilationKind::NixBuild));
    }

    #[test]
    fn test_job_kind_serde_and_base_token() {
        let _guard = test_guard!();
        // The wire name is stable snake_case so rchd/telemetry can record it.
        let json = serde_json::to_string(&CompilationKind::Job).unwrap();
        assert_eq!(json, "\"job\"");
        let round: CompilationKind = serde_json::from_str(&json).unwrap();
        assert_eq!(round, CompilationKind::Job);
        // Total mapping token (see command_base docs — the hook-path allowlist
        // gate can never observe this kind).
        assert_eq!(CompilationKind::Job.command_base(), "job");
        assert!(!CompilationKind::Job.is_test_command());
    }

    #[test]
    fn test_cargo_test_with_toolchain() {
        let _guard = test_guard!();
        let result = classify_command("cargo +1.80.0 test");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_nextest_with_toolchain() {
        let _guard = test_guard!();
        let result = classify_command("cargo +nightly nextest run");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));
    }

    #[test]
    fn test_cargo_build() {
        let _guard = test_guard!();
        let result = classify_command("cargo build");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
        assert!(result.confidence >= 0.90);
    }

    #[test]
    fn test_cargo_build_release() {
        let _guard = test_guard!();
        let result = classify_command("cargo build --release");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
    }

    #[test]
    fn test_cargo_test() {
        let _guard = test_guard!();
        let result = classify_command("cargo test");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn cargo_source_edits_and_browser_launch_stay_local() {
        let _guard = test_guard!();
        for command in [
            "cargo clippy --fix --allow-dirty",
            "cargo +nightly -q clippy --fi'x'",
            "cargo --config 'build.target-dir = \"build\"' clippy '--fix'",
            "cargo doc --workspace --open",
            "cargo clippy $CLIPPY_ARGS",
            "cd workspace && cargo clippy --fix",
            "cargo clippy >clippy.log --fix",
            "cargo doc > doc.log --open",
            "cargo xwin clippy --fix --allow-dirty",
            "cargo-xwin xwin clippy '--fix'",
        ] {
            assert!(!classify_command(command).is_compilation, "{command}");
            assert!(
                !classify_command_detailed(command)
                    .classification
                    .is_compilation,
                "{command}"
            );
        }
        for (command, expected) in [
            (
                "cargo clippy -- -Dwarnings --fix",
                CompilationKind::CargoClippy,
            ),
            (
                "cargo clippy --config 'alias.fix = \"--fix\"'",
                CompilationKind::CargoClippy,
            ),
            ("cargo doc --no-deps", CompilationKind::CargoDoc),
            (
                "cargo clippy >clippy.log 2>&1",
                CompilationKind::CargoClippy,
            ),
            ("cargo xwin clippy -- --fix", CompilationKind::CargoClippy),
        ] {
            assert_eq!(classify_command(command).kind, Some(expected), "{command}");
        }
    }

    #[test]
    fn cargo_build_export_destinations_stay_local() {
        let _guard = test_guard!();
        for command in [
            "cargo build --artifact-dir dist",
            "env -- cargo +nightly -Z unstable-options b --out-dir='/absolute/old output'",
            "cargo -- build --artifact-'dir' 'dist files'",
            "cd workspace && cargo build --artifact-dir=../deliverables",
            "cargo build >build.log --out-dir dist",
            "cargo zigbuild --artifact-dir=dist",
            "cargo-zigbuild build --artifact-dir='out files'",
            "cargo xwin build --out-dir foo",
            "cargo-xwin xwin build '--artifact-dir=dist'",
        ] {
            assert!(!classify_command(command).is_compilation, "{command}");
            assert!(
                !classify_command_detailed(command)
                    .classification
                    .is_compilation,
                "{command}"
            );
        }
        for command in [
            "cargo build --target-dir=dist",
            "cargo build >out.log 2>err.log",
            "cargo build >'--out-dir' 2>&1",
            "cargo build --features '--artifact-dir=decoy'",
            "cargo build -qvp --out-dir --release",
            "cargo run -- --artifact-dir local-program-output",
            "cargo-zigbuild build --config 'alias.export = \"--out-dir\"'",
            "cargo xwin build -- --out-dir",
        ] {
            assert!(classify_command(command).is_compilation, "{command}");
        }
    }

    #[test]
    fn test_cargo_fmt_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("cargo fmt");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_cargo_install_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("cargo install ripgrep");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_piped_to_benign_pager_intercepted() {
        let _guard = test_guard!();
        // Issue #24: piping a compilation command's output into a benign pager
        // (grep/head/tee/...) is now offloaded, with the pipe re-attached to the
        // offloaded command's output.
        let result = classify_command("cargo build 2>&1 | grep error");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo build 2>&1 | grep error")
        );
    }

    #[test]
    fn test_piped_to_nonbenign_command_not_intercepted() {
        let _guard = test_guard!();
        // Piping into a non-pager command stays conservative (declined).
        let result = classify_command("cargo build | xargs rm");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("piped"));
    }

    #[test]
    fn test_backgrounded_intercepted() {
        let _guard = test_guard!();
        // Issue #24: a trailing `&` (backgrounding) is now offloaded.
        let result = classify_command("cargo build &");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
        assert_eq!(result.extracted_command.as_deref(), Some("cargo build &"));
    }

    #[test]
    fn test_newline_injection_not_intercepted() {
        let _guard = test_guard!();
        // Newlines could cause command injection via `sh -c`
        let result = classify_command("cargo build\nrm -rf /");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("newline"));

        let result = classify_command("cargo build\r\nrm -rf /");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("newline"));

        for command in [
            "cargo build > out.log\nrm -rf /",
            "cargo build | tee out.log\r\nrm -rf /",
            "cargo build &\nrm -rf /",
        ] {
            let result = classify_command(command);
            assert!(
                !result.is_compilation,
                "newline-bearing benign suffix must fail closed: {command:?}"
            );
            assert!(result.reason.contains("newline"), "{result:?}");
        }
    }

    #[test]
    fn test_redirected_intercepted() {
        let _guard = test_guard!();
        // Issue #24: a benign stdout/stderr file redirect is now offloaded with
        // the redirect re-attached to the offloaded command's output.
        let result = classify_command("cargo build > log.txt");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo build > log.txt")
        );

        let result = classify_command("cargo test --workspace > out.log 2>&1");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo test --workspace > out.log 2>&1")
        );

        // File-descriptor redirects must remain byte-for-byte adjacent. A
        // space before `>` turns the descriptor into a command argument.
        for command in [
            "cargo build 2>errors.txt",
            "cargo build 2>>errors.txt",
            "cargo build >out.log 2>&1",
        ] {
            let result = classify_command(command);
            assert!(result.is_compilation, "got: {:?}", result.reason);
            assert_eq!(result.extracted_command.as_deref(), Some(command));
        }
    }

    #[test]
    fn test_input_redirected_not_intercepted() {
        let _guard = test_guard!();
        // Input redirects transform the command's INPUT and are never offloaded.
        let result = classify_command("cargo build < input.txt");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("input redirected"));
    }

    #[test]
    fn test_process_substitution_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("cargo build --config <(echo ...)");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("subshell execution"));
    }

    #[test]
    fn test_subshell_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("(cargo build)");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("subshell execution"));
    }

    #[test]
    fn test_make_maintenance_matches_whole_target_tokens() {
        // Regression (bd-review-make-ninja-substring): maintenance targets must
        // match as whole TARGET tokens, not as a substring anywhere.
        let _guard = test_guard!();

        // Real maintenance targets are still rejected.
        for cmd in [
            "make clean",
            "make install",
            "make distclean",
            "make uninstall",
        ] {
            let r = classify_command(cmd);
            assert!(!r.is_compilation, "{cmd} should not be intercepted");
            assert!(r.reason.contains("make maintenance command"), "{cmd}");
        }
        // With parallelism flags too.
        let r = classify_command("make -j8 clean");
        assert!(!r.is_compilation);

        // Real builds whose tokens merely CONTAIN a maintenance word are builds.
        for cmd in [
            "make CFLAGS=-Iinstall/include",
            "make build INSTALL_DIR=/x",
            "make TARGET=cleanup",
            "make clean-all",  // distinct target, not "clean"
            "make -C install", // build in a directory named "install"
        ] {
            let r = classify_command(cmd);
            assert!(r.is_compilation, "{cmd} should be intercepted as a build");
            assert_eq!(r.kind, Some(CompilationKind::Make), "{cmd}");
        }
    }

    #[test]
    fn test_ninja_clean_matches_tool_and_whole_target() {
        // Regression (bd-review-make-ninja-substring): only `-t clean` and a
        // whole-token `clean` target are maintenance.
        let _guard = test_guard!();

        for cmd in ["ninja clean", "ninja -t clean", "ninja -j8 clean"] {
            let r = classify_command(cmd);
            assert!(!r.is_compilation, "{cmd} should not be intercepted");
            assert!(r.reason.contains("ninja clean"), "{cmd}");
        }

        for cmd in [
            "ninja build/clean_obj.o", // path containing "clean"
            "ninja -C clean",          // build in a directory named "clean"
            "ninja -j4",
        ] {
            let r = classify_command(cmd);
            assert!(r.is_compilation, "{cmd} should be intercepted as a build");
            assert_eq!(r.kind, Some(CompilationKind::Ninja), "{cmd}");
        }
    }

    #[test]
    fn test_gcc_compile() {
        let _guard = test_guard!();
        let result = classify_command("gcc -c main.c -o main.o");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::Gcc));
    }

    #[test]
    fn test_make() {
        let _guard = test_guard!();
        let result = classify_command("make -j8");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::Make));
    }

    #[test]
    fn test_make_clean_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("make clean");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("make maintenance command"));
    }

    #[test]
    fn test_cmake_build_requires_cmake_command() {
        let _guard = test_guard!();
        let result = classify_command("echo cmake --build .");
        assert!(!result.is_compilation);
    }

    #[test]
    fn test_cmake_build_with_equals_flag() {
        let _guard = test_guard!();
        let result = classify_command("cmake --build=build");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CmakeBuild));
    }

    #[test]
    fn test_meson_compile_requires_meson_command() {
        let _guard = test_guard!();
        let result = classify_command("echo meson compile");
        assert!(!result.is_compilation);
    }

    #[test]
    fn test_non_compilation() {
        let _guard = test_guard!();
        let result = classify_command("ls -la");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("no compilation keyword"));
    }

    #[test]
    fn test_empty_command() {
        let _guard = test_guard!();
        let result = classify_command("");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("empty command"));
    }

    // Bun tests - keyword detection and never-intercept patterns

    #[test]
    fn test_bun_keyword_detected() {
        let _guard = test_guard!();
        // Verify "bun" command words trigger Tier 2 before Tier 3 decides
        // whether the subcommand is safe to intercept.
        assert!(starts_with_compilation_command("bun test"));
        assert!(starts_with_compilation_command("bun typecheck"));
        assert!(starts_with_compilation_command("bun install"));
    }

    #[test]
    fn test_bun_install_not_intercepted() {
        let _guard = test_guard!();
        // Package management - modifies node_modules
        let result = classify_command("bun install");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_add_not_intercepted() {
        let _guard = test_guard!();
        // Adding packages - modifies package.json and node_modules
        let result = classify_command("bun add lodash");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_remove_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("bun remove lodash");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_run_not_intercepted() {
        let _guard = test_guard!();
        // Generic script runner - could do anything
        let result = classify_command("bun run build");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_build_not_intercepted() {
        let _guard = test_guard!();
        // Creates bundles in local directory
        let result = classify_command("bun build ./src/index.ts");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_version_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("bun --version");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));

        let result = classify_command("bun -v");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_dev_not_intercepted() {
        let _guard = test_guard!();
        // Development server needs local ports
        let result = classify_command("bun dev");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_repl_not_intercepted() {
        let _guard = test_guard!();
        // Interactive REPL
        let result = classify_command("bun repl");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_link_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("bun link");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_init_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("bun init");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_create_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("bun create next-app");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_pm_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("bun pm cache");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bun_help_not_intercepted() {
        let _guard = test_guard!();
        let result = classify_command("bun --help");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));

        let result = classify_command("bun -h");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    // Bun Tier 4 classification tests

    #[test]
    fn test_bun_test_classification() {
        let _guard = test_guard!();
        // Basic command
        let result = classify_command("bun test");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTest));
        assert!((result.confidence - 0.95).abs() < 0.001);

        // With directory argument
        let result = classify_command("bun test src/");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTest));

        // With coverage flag (non-interactive)
        let result = classify_command("bun test --coverage");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTest));

        // Specific file
        let result = classify_command("bun test auth.test.ts");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTest));

        // With multiple flags
        let result = classify_command("bun test --bail --timeout 5000");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTest));

        // With reporter
        let result = classify_command("bun test --reporter json");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTest));
    }

    #[test]
    fn test_bun_test_watch_not_intercepted() {
        let _guard = test_guard!();
        // --watch mode is interactive and should NOT be intercepted
        let result = classify_command("bun test --watch");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("interactive"));

        // Watch with other flags
        let result = classify_command("bun test --watch --coverage");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("interactive"));

        // Watch with directory
        let result = classify_command("bun test src/ --watch");
        assert!(!result.is_compilation);

        // Short form -w
        let result = classify_command("bun test -w");
        assert!(!result.is_compilation);

        // Short form with args
        let result = classify_command("bun test -w src/");
        assert!(!result.is_compilation);
    }

    #[test]
    fn test_bun_typecheck_watch_not_intercepted() {
        let _guard = test_guard!();
        // --watch mode is interactive and should NOT be intercepted
        let result = classify_command("bun typecheck --watch");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("interactive"));

        // Short form -w
        let result = classify_command("bun typecheck -w");
        assert!(!result.is_compilation);
    }

    #[test]
    fn test_bun_typecheck_classification() {
        let _guard = test_guard!();
        // Basic command
        let result = classify_command("bun typecheck");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTypecheck));
        assert!((result.confidence - 0.95).abs() < 0.001);

        // With directory argument
        let result = classify_command("bun typecheck src/");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::BunTypecheck));

        // NOTE: --watch mode is tested separately in test_bun_typecheck_watch_not_intercepted
        // It should NOT be intercepted as it's interactive
    }

    #[test]
    fn test_bun_edge_cases_not_matched() {
        let _guard = test_guard!();
        // Invalid commands should not match
        let result = classify_command("bun testing");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("no matching pattern"));

        let result = classify_command("bun typechecker");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("no matching pattern"));

        let result = classify_command("bun type");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("no matching pattern"));

        // bun x should not be intercepted (runs arbitrary packages like npx)
        let result = classify_command("bun x eslint");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("bun x runs arbitrary packages"));

        let result = classify_command("bun x prettier --write .");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("bun x runs arbitrary packages"));

        let result = classify_command("bun x vitest run");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("bun x runs arbitrary packages"));
    }

    #[test]
    fn test_bun_test_vs_never_intercept() {
        let _guard = test_guard!();
        // bun test should NOT be blocked by never-intercept
        let result = classify_command("bun test");
        assert!(!result.reason.contains("never-intercept"));
        assert!(result.is_compilation);
    }

    #[test]
    fn test_bun_typecheck_vs_never_intercept() {
        let _guard = test_guard!();
        // bun typecheck should NOT be blocked by never-intercept
        let result = classify_command("bun typecheck");
        assert!(!result.reason.contains("never-intercept"));
        assert!(result.is_compilation);
    }

    // Bun CompilationKind serialization tests

    #[test]
    fn test_bun_compilation_kind_serde() {
        let _guard = test_guard!();
        // BunTest serialization
        let kind = CompilationKind::BunTest;
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, "\"bun_test\"");
        let parsed: CompilationKind = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, CompilationKind::BunTest);

        // BunTypecheck serialization
        let kind = CompilationKind::BunTypecheck;
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, "\"bun_typecheck\"");
        let parsed: CompilationKind = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, CompilationKind::BunTypecheck);
    }

    #[test]
    fn test_bun_kinds_are_distinct() {
        let _guard = test_guard!();
        // BunTest and BunTypecheck are different
        assert_ne!(CompilationKind::BunTest, CompilationKind::BunTypecheck);
        // BunTest is different from CargoTest (different ecosystems)
        assert_ne!(CompilationKind::BunTest, CompilationKind::CargoTest);
    }

    #[test]
    fn test_wrapped_command_classification_repro() {
        let _guard = test_guard!();
        // This fails currently because classify_full expects command to start with "cargo"
        // Wrapper tools like "time", "sudo", "env" break this logic
        let result = classify_command("time cargo build");
        assert!(
            result.is_compilation,
            "Should classify 'time cargo build' as compilation"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));

        let result = classify_command("sudo cargo check");
        assert!(
            result.is_compilation,
            "Should classify 'sudo cargo check' as compilation"
        );

        let result = classify_command("env RUST_BACKTRACE=1 cargo test");
        assert!(
            result.is_compilation,
            "Should classify env-wrapped cargo test as compilation"
        );

        let result = classify_command("env 'CARGO_TARGET_DIR=/data/tmp/rch-target' cargo build");
        assert!(
            result.is_compilation,
            "Should classify shell-quoted env assignment before cargo build as compilation"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
    }

    // =========================================================================
    // Bun E2E Edge Case Tests (from bead remote_compilation_helper-65m)
    // =========================================================================

    #[test]
    fn test_bun_piped_to_benign_pager_intercepted() {
        let _guard = test_guard!();
        // Issue #24: piping a bun test/typecheck into a benign pager is offloaded.
        let result = classify_command("bun test | grep error");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::BunTest));
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("bun test | grep error")
        );

        // Piped with output filtering
        let result = classify_command("bun test 2>&1 | tee output.log");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("bun test 2>&1 | tee output.log")
        );

        // Piped typecheck
        let result = classify_command("bun typecheck | head -20");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::BunTypecheck));
    }

    #[test]
    fn test_bunx_tsc_not_intercepted() {
        let _guard = test_guard!();
        // bunx (bun x) runs arbitrary packages - should NOT be intercepted
        // even for typecheck-like commands like tsc
        let result = classify_command("bun x tsc --noEmit");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("bun x"));

        // bunx with other tools
        let result = classify_command("bun x eslint .");
        assert!(!result.is_compilation);

        let result = classify_command("bun x prettier --write .");
        assert!(!result.is_compilation);

        let result = classify_command("bun x vitest run");
        assert!(!result.is_compilation);
    }

    #[test]
    fn test_bun_redirected_intercepted() {
        let _guard = test_guard!();
        // Issue #24: a benign output redirect is offloaded.
        let result = classify_command("bun test > results.txt");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("bun test > results.txt")
        );

        let result = classify_command("bun typecheck > errors.log");
        assert!(result.is_compilation, "got: {:?}", result.reason);
    }

    #[test]
    fn test_bun_backgrounded_intercepted() {
        let _guard = test_guard!();
        // Issue #24: a trailing `&` is offloaded.
        let result = classify_command("bun test &");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.extracted_command.as_deref(), Some("bun test &"));
    }

    #[test]
    fn test_bun_chained_commands_classified() {
        let _guard = test_guard!();
        // Multi-command strings should be rejected
        let result = classify_command("bun test && echo done");
        assert!(
            !result.is_compilation,
            "chained commands should be rejected"
        );
        assert!(result.reason.contains("chained"));

        let result = classify_command("bun typecheck; bun test");
        assert!(
            !result.is_compilation,
            "chained commands should be rejected"
        );
        assert!(result.reason.contains("chained"));
    }

    #[test]
    fn test_bun_subshell_capture_not_intercepted() {
        let _guard = test_guard!();
        // Subshell capture should be rejected at Tier 1
        let result = classify_command("bun test $(echo src/)");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("subshell"));
    }

    #[test]
    fn test_bun_wrapped_commands() {
        let _guard = test_guard!();
        // Wrapped bun commands should still be classified
        // (requires normalize_command to handle wrappers)
        let result = classify_command("time bun test");
        // Currently may or may not work depending on normalize_command
        // This test documents current behavior
        if result.is_compilation {
            assert_eq!(result.kind, Some(CompilationKind::BunTest));
        }

        let result = classify_command("env DEBUG=1 bun test");
        if result.is_compilation {
            assert_eq!(result.kind, Some(CompilationKind::BunTest));
        }
    }

    #[test]
    fn test_classify_command_detailed_matches_basic() {
        let _guard = test_guard!();
        let commands = [
            "cargo build",
            "cargo test --release",
            "bun typecheck",
            "gcc -c main.c -o main.o",
            "cd /tmp && cargo build --release",
            "ls -la",
        ];

        for cmd in commands {
            let basic = classify_command(cmd);
            let detailed = classify_command_detailed(cmd);
            assert_eq!(basic, detailed.classification);
        }
    }

    #[test]
    fn test_classify_command_detailed_rejects_piped() {
        let _guard = test_guard!();
        // Pipe into a NON-benign command is still rejected at Tier 1. (A pipe
        // into a benign pager like `tee` is now offloaded per issue #24.)
        let detailed = classify_command_detailed("cargo build | xargs rm");
        assert!(!detailed.classification.is_compilation);
        let tier1 = detailed.tiers.iter().find(|t| t.tier.eq(&1)).unwrap();
        assert_eq!(tier1.decision, TierDecision::Reject);
        assert!(tier1.reason.contains("piped"));

        // A pipe into a benign pager passes Tier 1 and is offloaded.
        let detailed = classify_command_detailed("cargo build | tee log.txt");
        assert!(detailed.classification.is_compilation);
        assert_eq!(
            detailed.classification.extracted_command.as_deref(),
            Some("cargo build | tee log.txt")
        );
    }

    #[test]
    fn test_classify_command_detailed_normalizes_wrappers() {
        let _guard = test_guard!();
        for (cmd, normalized) in [
            ("sudo cargo check", "cargo check"),
            ("env -u RUST_LOG cargo test", "cargo test"),
        ] {
            let detailed = classify_command_detailed(cmd);
            assert_eq!(
                (
                    detailed.normalized.as_str(),
                    detailed.classification.is_compilation
                ),
                (normalized, true),
                "{cmd}"
            );
        }
    }

    #[test]
    fn test_classify_command_detailed_matches_compound_command() {
        let _guard = test_guard!();
        let detailed = classify_command_detailed("cd /tmp && cargo build --release");

        assert!(detailed.classification.is_compilation);
        assert_eq!(
            detailed.classification.kind,
            Some(CompilationKind::CargoBuild)
        );
        assert_eq!(
            detailed.classification.command_prefix.as_deref(),
            Some("cd /tmp && ")
        );
        assert_eq!(
            detailed.classification.extracted_command.as_deref(),
            Some("cargo build --release")
        );
        assert_eq!(detailed.normalized, "cargo build --release");
        assert_eq!(detailed.tiers.len(), 5);
        assert!(
            detailed
                .tiers
                .iter()
                .all(|tier| tier.decision == TierDecision::Pass)
        );
    }

    // =========================================================================
    // Comprehensive cargo test variant tests (bead remote_compilation_helper-xcvl)
    // =========================================================================

    #[test]
    fn test_cargo_test_release() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --release");
        assert!(
            result.is_compilation,
            "cargo test --release should be classified as compilation"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
        assert!(result.confidence >= 0.90);
    }

    #[test]
    fn test_cargo_test_specific_test_name() {
        let _guard = test_guard!();
        let result = classify_command("cargo test my_test_function");
        assert!(
            result.is_compilation,
            "cargo test with specific test name should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_with_nocapture() {
        let _guard = test_guard!();
        let result = classify_command("cargo test -- --nocapture");
        assert!(
            result.is_compilation,
            "cargo test -- --nocapture should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_workspace() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --workspace");
        assert!(
            result.is_compilation,
            "cargo test --workspace should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_package() {
        let _guard = test_guard!();
        let result = classify_command("cargo test -p rch-common");
        assert!(result.is_compilation, "cargo test -p should be classified");
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_short_alias() {
        let _guard = test_guard!();
        // cargo t is an alias for cargo test
        let result = classify_command("cargo t");
        assert!(
            result.is_compilation,
            "cargo t (short alias) should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_all_features() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --all-features");
        assert!(
            result.is_compilation,
            "cargo test --all-features should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_no_default_features() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --no-default-features");
        assert!(
            result.is_compilation,
            "cargo test --no-default-features should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_with_env_var() {
        let _guard = test_guard!();
        let result = classify_command("RUST_BACKTRACE=1 cargo test");
        assert!(
            result.is_compilation,
            "cargo test with env var should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_with_multiple_flags() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --release --workspace -p rch -- --nocapture");
        assert!(
            result.is_compilation,
            "cargo test with multiple flags should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_with_jobs() {
        let _guard = test_guard!();
        let result = classify_command("cargo test -j 8");
        assert!(result.is_compilation, "cargo test -j should be classified");
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_target() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --target x86_64-unknown-linux-gnu");
        assert!(
            result.is_compilation,
            "cargo test --target should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_lib() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --lib");
        assert!(
            result.is_compilation,
            "cargo test --lib should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_bins() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --bins");
        assert!(
            result.is_compilation,
            "cargo test --bins should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_doc() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --doc");
        assert!(
            result.is_compilation,
            "cargo test --doc should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_filter_pattern() {
        let _guard = test_guard!();
        let result = classify_command("cargo test test_classification");
        assert!(
            result.is_compilation,
            "cargo test with filter pattern should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_test_exact() {
        let _guard = test_guard!();
        let result = classify_command("cargo test --exact my_test");
        assert!(
            result.is_compilation,
            "cargo test --exact should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
    }

    // =========================================================================
    // cargo-nextest tests (bead remote_compilation_helper-c7ky)
    // =========================================================================

    #[test]
    fn test_nextest_keyword_detected() {
        let _guard = test_guard!();
        // Verify nextest command words trigger Tier 2 before subcommand checks.
        assert!(starts_with_compilation_command("cargo nextest run"));
        assert!(starts_with_compilation_command("cargo nextest list"));
    }

    #[test]
    fn test_cargo_nextest_run_classification() {
        let _guard = test_guard!();
        // Basic command
        let result = classify_command("cargo nextest run");
        assert!(
            result.is_compilation,
            "cargo nextest run should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));
        assert!((result.confidence - 0.95).abs() < 0.001);
    }

    #[test]
    fn test_cargo_nextest_run_with_flags() {
        let _guard = test_guard!();
        // With release flag
        let result = classify_command("cargo nextest run --release");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));

        // With profile flag
        let result = classify_command("cargo nextest run --cargo-profile ci");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));

        // With workspace flag
        let result = classify_command("cargo nextest run --workspace");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));

        // With package filter
        let result = classify_command("cargo nextest run -p rch-common");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));

        // With test filter
        let result = classify_command("cargo nextest run test_classification");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));

        // With multiple flags
        let result = classify_command("cargo nextest run --release --no-fail-fast -j 8");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));
    }

    #[test]
    fn test_cargo_nextest_run_short_alias() {
        let _guard = test_guard!();
        // cargo nextest r is an alias for cargo nextest run
        let result = classify_command("cargo nextest r");
        assert!(
            result.is_compilation,
            "cargo nextest r should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));
    }

    #[test]
    fn test_cargo_nextest_list_not_intercepted() {
        let _guard = test_guard!();
        // cargo nextest list only shows tests, doesn't run them
        let result = classify_command("cargo nextest list");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_cargo_nextest_archive_not_intercepted() {
        let _guard = test_guard!();
        // cargo nextest archive creates archives
        let result = classify_command("cargo nextest archive");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_cargo_nextest_show_not_intercepted() {
        let _guard = test_guard!();
        // cargo nextest show displays config info
        let result = classify_command("cargo nextest show");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("never-intercept"));
    }

    #[test]
    fn test_bare_cargo_nextest_not_intercepted() {
        let _guard = test_guard!();
        // bare "cargo nextest" without subcommand
        let result = classify_command("cargo nextest");
        assert!(!result.is_compilation);
        assert!(result.reason.contains("without subcommand"));
    }

    #[test]
    fn test_cargo_nextest_wrapped_commands() {
        let _guard = test_guard!();
        // Wrapped nextest commands should still be classified
        let result = classify_command("time cargo nextest run");
        assert!(
            result.is_compilation,
            "time cargo nextest run should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));

        let result = classify_command("RUST_BACKTRACE=1 cargo nextest run");
        assert!(
            result.is_compilation,
            "env-wrapped cargo nextest run should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));
    }

    #[test]
    fn test_cargo_nextest_compilation_kind_serde() {
        let _guard = test_guard!();
        // CargoNextest serialization
        let kind = CompilationKind::CargoNextest;
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, "\"cargo_nextest\"");
        let parsed: CompilationKind = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, CompilationKind::CargoNextest);
    }

    #[test]
    fn test_cargo_nextest_vs_cargo_test_distinct() {
        let _guard = test_guard!();
        // CargoNextest and CargoTest are different
        assert_ne!(CompilationKind::CargoNextest, CompilationKind::CargoTest);

        // Both should be classified but as different kinds
        let nextest_result = classify_command("cargo nextest run");
        let test_result = classify_command("cargo test");
        assert!(nextest_result.is_compilation);
        assert!(test_result.is_compilation);
        assert_eq!(nextest_result.kind, Some(CompilationKind::CargoNextest));
        assert_eq!(test_result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_nextest_piped_to_pager_intercepted() {
        let _guard = test_guard!();
        // Issue #24: piping into a benign pager is offloaded.
        let result = classify_command("cargo nextest run | grep FAIL");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoNextest));
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo nextest run | grep FAIL")
        );
    }

    #[test]
    fn test_cargo_nextest_redirected_intercepted() {
        let _guard = test_guard!();
        // Issue #24: a benign output redirect is offloaded.
        let result = classify_command("cargo nextest run > results.txt");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo nextest run > results.txt")
        );
    }

    #[test]
    fn test_cargo_nextest_backgrounded_intercepted() {
        let _guard = test_guard!();
        // Issue #24: a trailing `&` is offloaded.
        let result = classify_command("cargo nextest run &");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo nextest run &")
        );
    }

    // =========================================================================
    // cargo bench tests (bead remote_compilation_helper-8o52)
    // =========================================================================

    #[test]
    fn test_cargo_bench_classification() {
        let _guard = test_guard!();
        let result = classify_command("cargo bench");
        assert!(result.is_compilation, "cargo bench should be classified");
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));
        assert!((result.confidence - 0.90).abs() < 0.001);
    }

    #[test]
    fn test_cargo_bench_with_filter() {
        let _guard = test_guard!();
        // Benchmarks with name filter
        let result = classify_command("cargo bench my_bench");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));
    }

    #[test]
    fn test_cargo_bench_with_flags() {
        let _guard = test_guard!();
        // With release flag (benchmarks typically use release)
        let result = classify_command("cargo bench --release");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));

        // With package flag
        let result = classify_command("cargo bench -p rch-common");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));

        // With features
        let result = classify_command("cargo bench --features benchmarks");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));

        // With target filter
        let result = classify_command("cargo bench --bench criterion_bench");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));
    }

    #[test]
    fn test_cargo_bench_wrapped() {
        let _guard = test_guard!();
        // Wrapped with time
        let result = classify_command("time cargo bench");
        assert!(
            result.is_compilation,
            "time cargo bench should be classified"
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));

        // With env var
        let result = classify_command("CARGO_INCREMENTAL=0 cargo bench");
        assert!(result.is_compilation);
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));
    }

    #[test]
    fn test_cargo_bench_serde() {
        let _guard = test_guard!();
        // CargoBench serialization
        let kind = CompilationKind::CargoBench;
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, "\"cargo_bench\"");
        let parsed: CompilationKind = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, CompilationKind::CargoBench);
    }

    #[test]
    fn test_cargo_bench_distinct_from_test() {
        let _guard = test_guard!();
        // CargoBench and CargoTest are different
        assert_ne!(CompilationKind::CargoBench, CompilationKind::CargoTest);

        // Both should be classified but as different kinds
        let bench_result = classify_command("cargo bench");
        let test_result = classify_command("cargo test");
        assert!(bench_result.is_compilation);
        assert!(test_result.is_compilation);
        assert_eq!(bench_result.kind, Some(CompilationKind::CargoBench));
        assert_eq!(test_result.kind, Some(CompilationKind::CargoTest));
    }

    #[test]
    fn test_cargo_bench_piped_to_pager_intercepted() {
        let _guard = test_guard!();
        // Issue #24: piping into a benign pager (tee) is offloaded.
        let result = classify_command("cargo bench | tee output.txt");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoBench));
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo bench | tee output.txt")
        );
    }

    #[test]

    fn test_normalize_path_and_wrapper_bug_repro() {
        let _guard = test_guard!();
        // Case: /usr/bin/time cargo build

        // Current behavior: strips path -> "time cargo build", then returns.

        // Desired behavior: strips path -> "time cargo build", then strips wrapper -> "cargo build".

        // This test asserts the CURRENT BROKEN behavior.

        let normalized = normalize_command("/usr/bin/time cargo build");

        assert_eq!(normalized, "cargo build");

        let result = classify_command("/usr/bin/time cargo build");

        assert!(result.is_compilation);
    }

    // ==========================================================================
    // Command Base Tests (bd-785w)
    // ==========================================================================

    #[test]
    fn test_command_base_rust() {
        let _guard = test_guard!();
        assert_eq!(CompilationKind::CargoBuild.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoTest.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoCheck.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoClippy.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoDoc.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoBench.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoNextest.command_base(), "cargo");
        assert_eq!(CompilationKind::Rustc.command_base(), "rustc");
    }

    #[test]
    fn test_command_base_c_cpp() {
        let _guard = test_guard!();
        assert_eq!(CompilationKind::Gcc.command_base(), "gcc");
        assert_eq!(CompilationKind::Gpp.command_base(), "g++");
        assert_eq!(CompilationKind::Clang.command_base(), "clang");
        assert_eq!(CompilationKind::Clangpp.command_base(), "clang++");
    }

    #[test]
    fn test_command_base_build_systems() {
        let _guard = test_guard!();
        assert_eq!(CompilationKind::Make.command_base(), "make");
        assert_eq!(CompilationKind::CmakeBuild.command_base(), "cmake");
        assert_eq!(CompilationKind::Ninja.command_base(), "ninja");
        assert_eq!(CompilationKind::Meson.command_base(), "meson");
    }

    #[test]
    fn test_command_base_bun() {
        let _guard = test_guard!();
        assert_eq!(CompilationKind::BunTest.command_base(), "bun");
        assert_eq!(CompilationKind::BunTypecheck.command_base(), "bun");
    }

    // ==========================================================================
    // Proptest: Command Classification with Random Inputs (bd-2kdm)
    // ==========================================================================

    mod proptest_classification {
        use super::*;
        use proptest::prelude::*;

        // Strategy for arbitrary strings (pure random)
        fn arbitrary_string() -> impl Strategy<Value = String> {
            prop::string::string_regex(".{0,500}").unwrap()
        }

        // Strategy for command-like strings with random suffixes
        fn command_like_string() -> impl Strategy<Value = String> {
            let prefixes = prop::sample::select(vec![
                "cargo", "rustc", "gcc", "g++", "clang", "make", "cmake", "ninja", "bun", "ls",
                "cd", "echo", "cat", "grep", "find", "rm", "mv", "cp", "mkdir",
            ]);
            (prefixes, "[ a-zA-Z0-9_.-]{0,200}")
                .prop_map(|(prefix, suffix)| format!("{}{}", prefix, suffix))
        }

        // Strategy for known compilation commands with random flags
        fn known_command_with_flags() -> impl Strategy<Value = String> {
            let base_commands = prop::sample::select(vec![
                "cargo build",
                "cargo test",
                "cargo check",
                "cargo clippy",
                "cargo run",
                "rustc",
                "gcc",
                "g++",
                "make",
                "bun test",
                "bun typecheck",
            ]);
            let flags = prop::collection::vec(
                prop::sample::select(vec![
                    "--release",
                    "--verbose",
                    "-j8",
                    "-p",
                    "--all",
                    "--workspace",
                    "--lib",
                    "--bin",
                    "-o",
                    "-c",
                ]),
                0..5,
            );
            (base_commands, flags).prop_map(|(cmd, flags)| {
                if flags.is_empty() {
                    cmd.to_string()
                } else {
                    format!("{} {}", cmd, flags.join(" "))
                }
            })
        }

        // Strategy for strings with unicode and control characters
        fn unicode_and_control_chars() -> impl Strategy<Value = String> {
            prop::string::string_regex(
                r"[\x00-\x1f\x80-\xff\u{100}-\u{10FFFF}a-zA-Z0-9 |>&;$()]{0,100}",
            )
            .unwrap()
        }

        // Strategy for shell-like commands with special characters
        fn shell_special_commands() -> impl Strategy<Value = String> {
            let components = prop::sample::select(vec![
                "cargo build",
                "ls -la",
                "echo test",
                "cat file.txt",
                "grep pattern",
            ]);
            let operators = prop::sample::select(vec![
                " | ", " && ", " || ", " ; ", " > ", " < ", " & ", " 2>&1 ", " $(", " `",
            ]);
            prop::collection::vec((components, operators), 1..4).prop_map(|pairs| {
                let mut result = String::new();
                for (i, (comp, op)) in pairs.iter().enumerate() {
                    if i > 0 {
                        result.push_str(op);
                    }
                    result.push_str(comp);
                }
                result
            })
        }

        // Strategy for wrapper-prefixed commands
        fn wrapped_commands() -> impl Strategy<Value = String> {
            let wrappers = prop::sample::select(vec![
                "sudo ",
                "env ",
                "time ",
                "nice ",
                "/usr/bin/time ",
                "RUST_BACKTRACE=1 ",
                "CC=clang ",
                "",
            ]);
            let commands = prop::sample::select(vec![
                "cargo build",
                "cargo test",
                "make",
                "gcc -c main.c",
                "ls -la",
            ]);
            (wrappers, commands).prop_map(|(wrapper, cmd)| format!("{}{}", wrapper, cmd))
        }

        proptest! {
            // Configure proptest for high-volume testing
            #![proptest_config(ProptestConfig::with_cases(1000))]

            // Test 1: Arbitrary strings never cause panics
            #[test]
            fn test_classify_arbitrary_no_panic(s in arbitrary_string()) {
                // Just call classify_command - if it panics, proptest will catch it
                let _ = classify_command(&s);
            }

            // Test 2: Command-like strings never cause panics
            #[test]
            fn test_classify_command_like_no_panic(s in command_like_string()) {
                let _ = classify_command(&s);
            }

            // Test 3: Known commands with flags produce valid classification
            #[test]
            fn test_classify_known_commands_valid(s in known_command_with_flags()) {
                let result = classify_command(&s);
                // Confidence should be in valid range
                prop_assert!(result.confidence >= 0.0 && result.confidence <= 1.0,
                    "Confidence {} out of range for command: {}", result.confidence, s);
                // If is_compilation, must have a kind
                if result.is_compilation {
                    prop_assert!(result.kind.is_some(),
                        "is_compilation=true but kind=None for: {}", s);
                }
            }

            // Test 4: Unicode and control characters never panic
            #[test]
            fn test_classify_unicode_no_panic(s in unicode_and_control_chars()) {
                let _ = classify_command(&s);
            }

            // Test 5: Shell special commands are handled
            #[test]
            fn test_classify_shell_special(s in shell_special_commands()) {
                let result = classify_command(&s);
                // Commands with shell operators should typically NOT be intercepted
                // (pipes, redirects, backgrounding, chaining)
                if s.contains(" | ") || s.contains(" > ") || s.contains(" < ") || s.contains(" & ") {
                    // May or may not be classified depending on quote handling
                    let _ = result; // Just ensure no panic
                }
            }

            // Test 6: Wrapped commands are handled
            #[test]
            fn test_classify_wrapped_commands(s in wrapped_commands()) {
                let result = classify_command(&s);
                prop_assert!(result.confidence >= 0.0 && result.confidence <= 1.0);
            }

            // Test 7: Classification is deterministic
            #[test]
            fn test_classify_deterministic(s in arbitrary_string()) {
                let result1 = classify_command(&s);
                let result2 = classify_command(&s);
                prop_assert_eq!(result1, result2,
                    "Non-deterministic classification for: {}", s);
            }

            // Test 8: Empty-ish strings handled correctly
            #[test]
            fn test_classify_whitespace_variants(s in "[ \t\n\r]{0,20}") {
        let _guard = test_guard!();
                let result = classify_command(&s);
                prop_assert!(!result.is_compilation,
                    "Whitespace-only command should not be classified as compilation: {:?}", s);
                prop_assert!(result.reason.contains("empty") || result.reason.contains("keyword"),
                    "Unexpected reason for whitespace: {}", result.reason);
            }

            // Test 9: Very long commands don't panic
            #[test]
            fn test_classify_long_commands(
                prefix in "cargo (build|test|check)",
                suffix in "[a-zA-Z0-9_ -]{0,10000}"
            ) {
                let long_cmd = format!("{} {}", prefix, suffix);
                let result = classify_command(&long_cmd);
                prop_assert!(result.confidence >= 0.0 && result.confidence <= 1.0);
            }

            // Test 10: Null bytes and special sequences
            #[test]
            fn test_classify_special_bytes(s in prop::collection::vec(any::<u8>(), 0..200)) {
                if let Ok(valid_str) = String::from_utf8(s.clone()) {
                    let _ = classify_command(&valid_str);
                }
                // Non-UTF8 sequences can't be tested with &str
            }
        }

        // Additional targeted proptest tests

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(500))]

            // Test: Cargo subcommands with arbitrary suffixes
            #[test]
            fn test_cargo_subcommand_robustness(
                subcommand in "(build|test|check|clippy|fmt|clean|run|doc|bench|nextest)",
                suffix in "[a-zA-Z0-9_ -]{0,50}"
            ) {
                let cmd = format!("cargo {} {}", subcommand, suffix);
                let result = classify_command(&cmd);
                // Ensure valid result structure
                prop_assert!(result.confidence >= 0.0 && result.confidence <= 1.0);
                // fmt and clean should NEVER be classified as compilation
                if subcommand.eq("fmt") || subcommand.eq("clean") {
                    prop_assert!(!result.is_compilation,
                        "cargo {} should not be compilation: {}", subcommand, cmd);
                }
            }

            // Test: Bun commands robustness
            #[test]
            fn test_bun_command_robustness(
                subcommand in "(test|typecheck|install|add|remove|run|build|dev)",
                suffix in "[a-zA-Z0-9_ -]{0,30}"
            ) {
                let cmd = format!("bun {} {}", subcommand, suffix);
                let result = classify_command(&cmd);
                prop_assert!(result.confidence >= 0.0 && result.confidence <= 1.0);
                // install, add, remove, run, build, dev should NOT be compilation
                if matches!(subcommand.as_str(), "install" | "add" | "remove" | "run" | "build" | "dev") {
                    prop_assert!(!result.is_compilation,
                        "bun {} should not be compilation", subcommand);
                }
            }

            // Test: GCC/Clang commands with file patterns
            #[test]
            fn test_c_compiler_robustness(
                compiler in "(gcc|g\\+\\+|clang|clang\\+\\+)",
                flags in "(-[cCoOgW][a-z0-9]* )*",
                file in "[a-zA-Z_][a-zA-Z0-9_]*\\.(c|cpp|cc|h|hpp)"
            ) {
                let cmd = format!("{} {}{}", compiler, flags, file);
                let result = classify_command(&cmd);
                prop_assert!(result.confidence >= 0.0 && result.confidence <= 1.0);
            }

            // Test: Commands with quoted strings preserve correctness
            #[test]
            fn test_quoted_args_handling(
                base in "(cargo build|cargo test|gcc|make)",
                quoted_content in "[a-zA-Z0-9 _-]{0,30}"
            ) {
                // Single quotes
                let cmd_single = format!("{} '{}'", base, quoted_content);
                let _ = classify_command(&cmd_single);

                // Double quotes
                let cmd_double = format!("{} \"{}\"", base, quoted_content);
                let _ = classify_command(&cmd_double);
            }
        }

        // Regression test: ensure specific problematic inputs are handled
        #[test]
        fn test_known_edge_cases() {
            let _guard = test_guard!();
            // These are edge cases that might have caused issues
            let edge_cases = [
                "",
                " ",
                "\t",
                "\n",
                "cargo",
                "cargo ",
                "cargo  ",
                "cargo\tbuild",
                "cargo\nbuild",
                "cargo\rbuild",
                "cargo+nightly",
                "cargo +nightly",
                "cargo +nightly build",
                "  cargo build  ",
                "CARGO_TARGET_DIR=/tmp cargo build",
                "/usr/local/bin/cargo build",
                "~/.cargo/bin/cargo build",
                "./cargo build",
                "../cargo build",
                "cargo build 'test file.rs'",
                "cargo build \"test file.rs\"",
                "cargo build test\\ file.rs",
                "cargo build -- --test-threads=1",
                "cargo build --features \"feat1 feat2\"",
                "cargo build 2>&1",
                "cargo build 2>/dev/null",
                "gcc -DFOO=\"bar baz\" main.c",
                "make -j$(nproc)",
                "ninja -C build",
                "cmake --build . --target all",
                "bun test --timeout 5000 src/",
                "env -i PATH=/usr/bin cargo build",
            ];

            for cmd in edge_cases {
                let result = classify_command(cmd);
                assert!(
                    result.confidence >= 0.0 && result.confidence <= 1.0,
                    "Invalid confidence for: {:?}",
                    cmd
                );
            }
        }

        // Test that detailed classification matches simple classification
        #[test]
        fn test_detailed_matches_simple_proptest() {
            let _guard = test_guard!();
            let test_cases = [
                "cargo build --release",
                "cargo test",
                "make -j8",
                "ls -la",
                "echo hello",
            ];

            for cmd in test_cases {
                let simple = classify_command(cmd);
                let detailed = classify_command_detailed(cmd);
                assert_eq!(simple, detailed.classification, "Mismatch for: {}", cmd);
            }
        }

        // =================== split_shell_commands tests ===================

        #[test]
        fn test_split_single_command() {
            let _guard = test_guard!();
            assert_eq!(split_shell_commands("cargo build"), vec!["cargo build"]);
        }

        #[test]
        fn test_split_and_operator() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("cargo fmt && cargo build"),
                vec!["cargo fmt", "cargo build"]
            );
        }

        #[test]
        fn test_split_quoted_operator() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("echo '&&' && cargo build"),
                vec!["echo '&&'", "cargo build"]
            );
        }

        #[test]
        fn test_split_mixed_operators() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("cd /tmp && make -j4 || echo fail"),
                vec!["cd /tmp", "make -j4", "echo fail"]
            );
        }

        #[test]
        fn test_split_semicolons() {
            let _guard = test_guard!();
            assert_eq!(split_shell_commands("a ; b ; c"), vec!["a", "b", "c"]);
        }

        #[test]
        fn test_split_quoted_semicolon() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("echo 'hello;world' && make"),
                vec!["echo 'hello;world'", "make"]
            );
        }

        #[test]
        fn test_split_pipe_preserved() {
            let _guard = test_guard!();
            // Single pipe is NOT a command separator
            assert_eq!(
                split_shell_commands("cargo build 2>&1 | tee log"),
                vec!["cargo build 2>&1 | tee log"]
            );
        }

        #[test]
        fn test_split_double_quoted_operator() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands(r#"echo "&&" && cargo build"#),
                vec![r#"echo "&&""#, "cargo build"]
            );
        }

        #[test]
        fn test_split_nested_quotes() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("echo \"he said 'hello && bye'\" && cargo test"),
                vec!["echo \"he said 'hello && bye'\"", "cargo test"]
            );
        }

        #[test]
        fn test_split_escaped_quote() {
            let _guard = test_guard!();
            // Escaped quotes don't toggle state
            assert_eq!(
                split_shell_commands(r"echo it\'s && cargo build"),
                vec![r"echo it\'s", "cargo build"]
            );
        }

        #[test]
        fn test_split_backslash_literal_in_single_quotes() {
            let _guard = test_guard!();
            // POSIX: backslash is LITERAL inside single quotes, so 'a\' is the
            // string a\ and the closing quote ENDS the span — exposing the
            // following operator. Previously the \ swallowed the closing ',
            // kept the quote "open", and hid the && (bd-review-singlequote-escape).
            assert_eq!(
                split_shell_commands(r"cargo build 'a\' && rm -rf x"),
                vec![r"cargo build 'a\'", "rm -rf x"]
            );
        }

        #[test]
        fn test_split_empty_string() {
            let _guard = test_guard!();
            assert!(split_shell_commands("").is_empty());
        }

        #[test]
        fn test_split_only_whitespace() {
            let _guard = test_guard!();
            assert!(split_shell_commands("   ").is_empty());
        }

        #[test]
        fn test_split_backtick_quoting() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("echo `echo && fail` && cargo build"),
                vec!["echo `echo && fail`", "cargo build"]
            );
        }

        #[test]
        fn test_split_trailing_operator() {
            let _guard = test_guard!();
            // Trailing && with nothing after should yield just the first segment
            assert_eq!(split_shell_commands("cargo build &&"), vec!["cargo build"]);
        }

        // =================== fail-open safeguard tests (bd-16t3) ===================

        #[test]
        fn test_split_unclosed_single_quote() {
            let _guard = test_guard!();
            // Unclosed quote: everything stays "inside quotes", no split found
            let result = split_shell_commands("echo 'hello && cargo build");
            assert_eq!(result, vec!["echo 'hello && cargo build"]);
        }

        #[test]
        fn test_split_unclosed_double_quote() {
            let _guard = test_guard!();
            let result = split_shell_commands("echo \"hello && cargo build");
            assert_eq!(result, vec!["echo \"hello && cargo build"]);
        }

        #[test]
        fn test_split_unclosed_backtick() {
            let _guard = test_guard!();
            let result = split_shell_commands("echo `hello && cargo build");
            assert_eq!(result, vec!["echo `hello && cargo build"]);
        }

        #[test]
        fn test_split_embedded_nulls() {
            let _guard = test_guard!();
            // Embedded null bytes should not cause panic
            let input = "cargo build\0 && echo done";
            let result = split_shell_commands(input);
            assert_eq!(result.len(), 2);
        }

        #[test]
        fn test_split_unicode_input() {
            let _guard = test_guard!();
            let result = split_shell_commands("echo 'こんにちは' && cargo build");
            assert_eq!(result, vec!["echo 'こんにちは'", "cargo build"]);
        }

        #[test]
        fn test_split_extremely_long_input() {
            let _guard = test_guard!();
            // 20KB string should still work (split_shell_commands has no length limit)
            let long_cmd = format!("echo {} && cargo build", "x".repeat(20_000));
            let result = split_shell_commands(&long_cmd);
            assert_eq!(result.len(), 2);
        }

        #[test]
        fn test_classify_long_input_skips_splitting() {
            let _guard = test_guard!();
            // Commands >10KB skip multi-command splitting in classify_command
            let long_cmd = format!("cargo build && echo {}", "x".repeat(11_000));
            let result = classify_command(&long_cmd);
            // Falls through to single-command classification which rejects at check_structure
            assert!(!result.is_compilation);
            assert!(
                result.reason.to_string().contains("chained"),
                "long input should be rejected by check_structure, not split"
            );
        }

        #[test]
        fn test_split_only_operators() {
            let _guard = test_guard!();
            // Just operators with no commands
            let result = split_shell_commands("&& || ;");
            assert!(
                result.is_empty(),
                "only operators should yield empty result"
            );
        }

        #[test]
        fn test_split_consecutive_operators() {
            let _guard = test_guard!();
            let result = split_shell_commands("cargo build && && echo done");
            // Middle empty segment is dropped, yielding 2 segments
            assert_eq!(result, vec!["cargo build", "echo done"]);
        }

        #[test]
        fn test_classify_empty_after_split() {
            let _guard = test_guard!();
            // All sub-commands are non-compilation
            let result = classify_command("echo hello && ls -la || pwd");
            assert!(!result.is_compilation);
        }

        // =================== comprehensive multi-command tests (bd-1q0e) ===================

        // --- Split edge cases ---

        #[test]
        fn test_split_three_segment_chain() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("cd /proj && cmake .. && make"),
                vec!["cd /proj", "cmake ..", "make"]
            );
        }

        #[test]
        fn test_split_single_with_flags() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("cargo build --release"),
                vec!["cargo build --release"]
            );
        }

        #[test]
        fn test_split_nested_quotes_semicolon() {
            let _guard = test_guard!();
            assert_eq!(
                split_shell_commands("echo \"it's && done\" && make"),
                vec!["echo \"it's && done\"", "make"]
            );
        }

        #[test]
        fn test_split_pipe_then_and() {
            let _guard = test_guard!();
            // Single pipe within segment, && between segments
            assert_eq!(
                split_shell_commands("make 2>&1 | grep error && echo done"),
                vec!["make 2>&1 | grep error", "echo done"]
            );
        }

        #[test]
        fn test_split_leading_operator() {
            let _guard = test_guard!();
            // Leading && with nothing before
            assert_eq!(split_shell_commands("&& cargo build"), vec!["cargo build"]);
        }

        // --- Compound command classification tests ---
        // Compound && commands with compilation suffix are now ACCEPTED
        // This enables patterns like "cd /path && cargo build"

        #[test]
        fn test_classify_cargo_fmt_and_build() {
            let _guard = test_guard!();
            // Last segment is "cargo build" (compilation) → accepted
            let result = classify_command("cargo fmt && cargo build");
            assert!(
                result.is_compilation,
                "compound command with compilation suffix should be accepted"
            );
            assert!(result.reason.contains("compound"));
        }

        #[test]
        fn test_classify_cd_and_make() {
            let _guard = test_guard!();
            // Last segment is "make -j8" (compilation) → accepted
            let result = classify_command("cd /project && make -j8");
            assert!(
                result.is_compilation,
                "compound command with compilation suffix should be accepted"
            );
            assert!(result.reason.contains("compound"));
        }
        #[test]
        fn test_classify_export_and_cargo_build() {
            let _guard = test_guard!();
            // Last segment is "cargo build --release" (compilation) → accepted
            let result =
                classify_command("export RUSTFLAGS='-C opt-level=3' && cargo build --release");
            assert!(
                result.is_compilation,
                "compound command with compilation suffix should be accepted"
            );
            assert!(result.reason.contains("compound"));
        }
        #[test]
        fn test_classify_mkdir_cmake_chain() {
            let _guard = test_guard!();
            // Last segment is "cmake --build build" (compilation) → accepted
            let result =
                classify_command("mkdir -p build && cmake -B build && cmake --build build");
            assert!(
                result.is_compilation,
                "compound command with compilation suffix should be accepted"
            );
            assert!(result.reason.contains("compound"));
        }
        #[test]
        fn test_classify_echo_and_cargo_test() {
            let _guard = test_guard!();
            // Last segment is "cargo test" (compilation) → accepted
            let result = classify_command("echo 'Starting...' && cargo test");
            assert!(
                result.is_compilation,
                "compound command with compilation suffix should be accepted"
            );
            assert!(result.reason.contains("compound"));
        }
        #[test]
        fn test_classify_semicolon_chain_with_compilation() {
            let _guard = test_guard!();
            // Semicolon chains are NOT supported (only && is supported)
            let result = classify_command("cargo fmt; cargo build; cargo test");
            assert!(
                !result.is_compilation,
                "semicolon chained commands should be rejected"
            );
            assert!(result.reason.contains("chained"));
        }
        // --- Classification integration: should classify as NON-COMPILATION ---

        #[test]
        fn test_classify_echo_chain_non_compilation() {
            let _guard = test_guard!();
            let result = classify_command("echo hello && echo world");
            assert!(!result.is_compilation);
        }

        #[test]
        fn test_classify_ls_cat_non_compilation() {
            let _guard = test_guard!();
            let result = classify_command("ls -la && cat file.txt");
            assert!(!result.is_compilation);
        }

        #[test]
        fn test_classify_git_chain_non_compilation() {
            let _guard = test_guard!();
            let result = classify_command("git status && git log");
            assert!(!result.is_compilation);
        }

        // --- Performance test ---

        #[test]
        fn test_classify_multi_command_performance() {
            let _guard = test_guard!();
            let start = std::time::Instant::now();
            for _ in 0..100 {
                let _ = classify_command("cargo fmt && cargo build && cargo test");
            }
            let elapsed = start.elapsed();
            let per_call_us = elapsed.as_micros() / 100;
            // Each classify_command call should be well under 5ms
            assert!(
                per_call_us < 5_000,
                "classify_command took {}us per call, should be <5000us",
                per_call_us
            );
            eprintln!(
                "[perf] classify_command multi-command: {}us avg per call",
                per_call_us
            );
        }

        // --- Pipe preservation with split ---

        #[test]
        fn test_classify_pipe_to_pager_preserved() {
            let _guard = test_guard!();
            // Issue #24: a compilation command piped into a benign pager is
            // offloaded with the pipe re-attached to the offloaded output.
            let result = classify_command("cargo build 2>&1 | tee log");
            assert!(result.is_compilation, "got: {:?}", result.reason);
            assert_eq!(
                result.extracted_command.as_deref(),
                Some("cargo build 2>&1 | tee log")
            );
        }

        #[test]
        fn test_classify_pipe_segment_and_operator() {
            let _guard = test_guard!();
            // Pipe within first segment, && separates from second
            let result = classify_command("make 2>&1 | grep error && cargo build");
            // Should be rejected due to chaining (&&) AND piping (|)
            assert!(
                !result.is_compilation,
                "chained commands should be rejected"
            );
            // The reason will likely be "chained command (&&)" because check_structure checks separators first or pipes first?
            // Let's check check_structure impl: pipes are checked AFTER backgrounding, separators are after pipes?
            // Actually, check_structure checks pipes, then redirects, then chaining.
            // So "piped command" might be the reason. Either is fine.
            assert!(result.reason.contains("piped") || result.reason.contains("chained"));
        }
    }

    // =========================================================================
    // WS2.4: Zero-allocation reject path tests (bd-3mog)
    //
    // Verify that the Cow<'static, str> conversion in Classification and
    // ClassificationTier produces Cow::Borrowed on the reject path (zero heap
    // allocations) and that serde roundtrips work correctly.
    // =========================================================================

    /// Helper: assert that a Cow is the Borrowed variant (no heap allocation).
    /// We need the actual &Cow to distinguish Borrowed from Owned.
    #[allow(clippy::ptr_arg)]
    fn assert_cow_borrowed(cow: &Cow<'static, str>, context: &str) {
        assert!(
            matches!(cow, Cow::Borrowed(_)),
            "{context}: expected Cow::Borrowed, got Cow::Owned({:?})",
            cow,
        );
    }

    // --- 1. Classification correctness after Cow conversion ---

    #[test]
    fn test_cow_reject_empty_command_correctness() {
        let _guard = test_guard!();
        let result = classify_command("");
        assert!(!result.is_compilation);
        assert_eq!(result.confidence, 0.0);
        assert_eq!(result.kind, None);
        assert!(result.reason.contains("empty"), "reason: {}", result.reason);
    }

    #[test]
    fn test_cow_reject_non_compilation_commands() {
        let _guard = test_guard!();
        let non_compilation = [
            "ls -la",
            "cat file.txt",
            "echo hello",
            "git status",
            "pwd",
            "cd /tmp",
        ];
        for cmd in non_compilation {
            let result = classify_command(cmd);
            assert!(
                !result.is_compilation,
                "'{cmd}' should NOT be classified as compilation"
            );
            assert_eq!(result.confidence, 0.0, "'{cmd}' should have 0.0 confidence");
            assert_eq!(result.kind, None, "'{cmd}' should have no CompilationKind");
            assert!(!result.reason.is_empty(), "'{cmd}' should have a reason");
        }
    }

    #[test]
    fn test_cow_accept_compilation_commands() {
        let _guard = test_guard!();
        let cases: &[(&str, CompilationKind)] = &[
            ("cargo build", CompilationKind::CargoBuild),
            ("cargo test", CompilationKind::CargoTest),
            ("cargo check", CompilationKind::CargoCheck),
            ("cargo clippy", CompilationKind::CargoClippy),
            ("gcc -o hello hello.c", CompilationKind::Gcc),
            ("make", CompilationKind::Make),
            ("bun test", CompilationKind::BunTest),
        ];
        for &(cmd, expected_kind) in cases {
            let result = classify_command(cmd);
            assert!(
                result.is_compilation,
                "'{cmd}' should be classified as compilation"
            );
            assert_eq!(
                result.kind,
                Some(expected_kind),
                "'{cmd}' should have kind {expected_kind:?}"
            );
            assert!(
                result.confidence > 0.0,
                "'{cmd}' should have positive confidence"
            );
            assert!(!result.reason.is_empty(), "'{cmd}' should have a reason");
        }
    }

    // --- 2. Zero-allocation verification on reject path ---

    #[test]
    fn test_cow_borrowed_on_tier0_reject() {
        let _guard = test_guard!();
        // Empty command -> Tier 0 instant reject
        let result = classify_command("");
        assert_cow_borrowed(&result.reason, "Tier 0 empty command reason");
    }

    #[test]
    fn test_cow_borrowed_on_tier1_reject() {
        let _guard = test_guard!();
        // Pipe into a NON-benign command -> Tier 1 structure analysis reject
        // (benign pagers like tee/head are now offloaded per issue #24).
        let result = classify_command("cargo build | xargs rm");
        assert!(!result.is_compilation);
        assert_cow_borrowed(&result.reason, "Tier 1 piped command reason");

        // Input redirect -> still rejected (transforms the command's INPUT)
        let result = classify_command("cargo build < input.txt");
        assert!(!result.is_compilation);
        assert_cow_borrowed(&result.reason, "Tier 1 input redirect reason");

        // Subshell -> still rejected
        let result = classify_command("cargo build $(echo args)");
        assert!(!result.is_compilation);
        assert_cow_borrowed(&result.reason, "Tier 1 subshell reason");
    }

    #[test]
    fn test_cow_borrowed_on_tier2_reject() {
        let _guard = test_guard!();
        // Commands with no compilation keyword -> Tier 2 keyword filter reject
        let non_keyword_commands = [
            "ls -la",
            "cat file.txt",
            "echo hello world",
            "git status",
            "pwd",
            "cd /tmp",
            "grep pattern file",
            "find . -name '*.rs'",
            "cp src dst",
            "rm file.txt",
        ];
        for cmd in non_keyword_commands {
            let result = classify_command(cmd);
            assert!(!result.is_compilation, "'{cmd}' should be rejected");
            assert_cow_borrowed(&result.reason, &format!("Tier 2 reject for '{cmd}'"));
        }
    }

    #[test]
    fn test_cow_borrowed_on_tier3_reject() {
        let _guard = test_guard!();
        // Never-intercept commands now use static strings for performance (no format! allocation)
        let never_intercept = ["cargo fmt", "cargo install ripgrep", "cargo clean"];
        for cmd in never_intercept {
            let result = classify_command(cmd);
            assert!(!result.is_compilation, "'{cmd}' should be rejected");
            assert!(
                result.reason.contains("never-intercept"),
                "'{cmd}' reason should mention never-intercept: {}",
                result.reason
            );
            // Tier 3 now uses static string for performance -> Cow::Borrowed
            assert_cow_borrowed(&result.reason, &format!("Tier 3 reject for '{cmd}'"));
        }
    }

    // --- 3. ClassificationDetails tier Cow verification ---

    #[test]
    fn test_detailed_tiers_use_borrowed_names() {
        let _guard = test_guard!();
        // classify_command_detailed produces ClassificationTier entries
        // All tier names should be Cow::Borrowed (static constants)
        let details = classify_command_detailed("ls -la");
        for tier in &details.tiers {
            assert_cow_borrowed(&tier.name, &format!("Tier {} name", tier.tier));
        }
    }

    #[test]
    fn test_detailed_tier_reasons_borrowed_on_reject() {
        let _guard = test_guard!();
        // Non-compilation commands should have Cow::Borrowed reasons on all tiers
        let details = classify_command_detailed("ls -la");
        assert!(!details.classification.is_compilation);
        for tier in &details.tiers {
            assert_cow_borrowed(
                &tier.reason,
                &format!("Tier {} reason for 'ls -la'", tier.tier),
            );
        }
    }

    #[test]
    fn test_detailed_compilation_tier_names_borrowed() {
        let _guard = test_guard!();
        // Even for compilation commands, tier NAMES should always be Cow::Borrowed
        let details = classify_command_detailed("cargo build");
        assert!(details.classification.is_compilation);
        for tier in &details.tiers {
            assert_cow_borrowed(
                &tier.name,
                &format!("Tier {} name for 'cargo build'", tier.tier),
            );
        }
    }

    // --- 4. Serde roundtrip tests for Cow fields ---

    #[test]
    fn test_classification_serde_roundtrip_borrowed() {
        let _guard = test_guard!();
        let original = Classification::not_compilation("no compilation keyword");
        assert_cow_borrowed(&original.reason, "before serialize");

        let json = serde_json::to_string(&original).expect("serialize");
        let deserialized: Classification = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(deserialized.is_compilation, original.is_compilation);
        assert_eq!(deserialized.confidence, original.confidence);
        assert_eq!(deserialized.kind, original.kind);
        assert_eq!(deserialized.reason, original.reason);
        // Note: after deserialization, Cow will be Owned (serde deserializes into String)
        // This is correct behavior — only the pre-serialization path needs to be allocation-free
    }

    #[test]
    fn test_classification_serde_roundtrip_compilation() {
        let _guard = test_guard!();
        let original =
            Classification::compilation(CompilationKind::CargoBuild, 0.95, "cargo build detected");

        let json = serde_json::to_string(&original).expect("serialize");
        let deserialized: Classification = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(deserialized.is_compilation, original.is_compilation);
        assert_eq!(deserialized.confidence, original.confidence);
        assert_eq!(deserialized.kind, original.kind);
        assert_eq!(deserialized.reason.as_ref(), original.reason.as_ref());
    }

    #[test]
    fn test_classification_tier_serde_roundtrip() {
        let _guard = test_guard!();
        let tier = ClassificationTier {
            tier: 2,
            name: Cow::Borrowed(TIER_KEYWORD_FILTER),
            decision: TierDecision::Reject,
            reason: Cow::Borrowed("no compilation keyword"),
        };
        assert_cow_borrowed(&tier.name, "tier name before serialize");
        assert_cow_borrowed(&tier.reason, "tier reason before serialize");

        let json = serde_json::to_string(&tier).expect("serialize");
        let deserialized: ClassificationTier = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(deserialized.tier, tier.tier);
        assert_eq!(deserialized.name.as_ref(), tier.name.as_ref());
        assert_eq!(deserialized.decision, tier.decision);
        assert_eq!(deserialized.reason.as_ref(), tier.reason.as_ref());
    }

    #[test]
    fn test_classification_details_serde_roundtrip() {
        let _guard = test_guard!();
        let details = classify_command_detailed("cargo build");
        assert!(details.classification.is_compilation);

        let json = serde_json::to_string(&details).expect("serialize");
        let deserialized: ClassificationDetails = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(deserialized.original, details.original);
        assert_eq!(deserialized.normalized, details.normalized);
        assert_eq!(deserialized.tiers.len(), details.tiers.len());
        assert_eq!(
            deserialized.classification.is_compilation,
            details.classification.is_compilation
        );
        assert_eq!(
            deserialized.classification.kind,
            details.classification.kind
        );
    }

    // --- 5. Cow display and comparison tests ---

    #[test]
    fn test_cow_reason_display() {
        let _guard = test_guard!();
        let result = classify_command("ls");
        // Cow<str> should Display/Debug correctly
        let displayed = format!("{}", result.reason);
        assert!(!displayed.is_empty());
        let debugged = format!("{:?}", result.reason);
        assert!(!debugged.is_empty());
    }

    #[test]
    fn test_cow_reason_comparison() {
        let _guard = test_guard!();
        // Cow::Borrowed and Cow::Owned with same content should be equal
        let borrowed: Cow<'static, str> = Cow::Borrowed("no compilation keyword");
        let owned: Cow<'static, str> = Cow::Owned("no compilation keyword".to_string());
        assert_eq!(borrowed, owned);

        // Classification reasons should be comparable
        let r1 = classify_command("ls");
        let r2 = classify_command("pwd");
        // Both should be "no compilation keyword" (Tier 2 reject)
        assert_eq!(r1.reason, r2.reason);
    }
}

#[cfg(test)]
mod tests_bun_whitespace {
    use super::*;
    use crate::test_guard;

    #[test]
    fn test_bun_whitespace_resilience() {
        let _guard = test_guard!();

        // Standard single space
        let result = classify_command("bun test");
        assert!(result.is_compilation, "bun test failed");
        assert_eq!(result.kind, Some(CompilationKind::BunTest));

        // Multiple spaces
        let result = classify_command("bun  test");
        assert!(result.is_compilation, "bun  test failed");
        assert_eq!(result.kind, Some(CompilationKind::BunTest));

        // Tab separation
        let result = classify_command("bun\ttest");
        assert!(result.is_compilation, "bun\\ttest failed");
        assert_eq!(result.kind, Some(CompilationKind::BunTest));

        // Typecheck with extra spaces
        let result = classify_command("bun   typecheck   src/");
        assert!(result.is_compilation, "bun typecheck with spaces failed");
        assert_eq!(result.kind, Some(CompilationKind::BunTypecheck));
    }

    #[test]
    fn test_bun_watch_with_whitespace() {
        let _guard = test_guard!();

        // Watch with extra spaces
        let result = classify_command("bun  test  --watch");
        assert!(
            !result.is_compilation,
            "bun test --watch should be rejected"
        );
        assert!(result.reason.contains("interactive"));

        // Watch with short flag and tabs
        let result = classify_command("bun\ttypecheck\t-w");
        assert!(
            !result.is_compilation,
            "bun typecheck -w should be rejected"
        );
        assert!(result.reason.contains("interactive"));
    }

    #[test]
    fn test_bun_x_whitespace() {
        let _guard = test_guard!();

        // bun x with extra spaces
        let result = classify_command("bun  x  vitest");
        assert!(!result.is_compilation, "bun x should be rejected");
        assert!(result.reason.contains("bun x"));
    }
}

#[cfg(test)]
mod tests_normalize_whitespace {
    use super::*;
    use crate::test_guard;

    #[test]
    fn test_wrapper_whitespace_resilience() {
        let _guard = test_guard!();

        // Multiple spaces
        assert_eq!(normalize_command("sudo  cargo"), "cargo");

        // Tabs
        assert_eq!(normalize_command("sudo\tcargo"), "cargo");

        // Mixed wrappers with weird spacing
        assert_eq!(normalize_command("time\tsudo  cargo"), "cargo");

        // Prefix matching safety
        assert_eq!(normalize_command("sudocargo"), "sudocargo");

        // Bare wrapper (should become empty)
        assert_eq!(normalize_command("sudo"), "");
    }

    #[test]
    fn wrapper_value_flags_consume_their_value_token() {
        // Regression (bd-review-wrapper-flag-eater): value-taking wrapper flags
        // must consume the VALUE token too, or it is left as the command word
        // and a real build silently runs local.
        let _guard = test_guard!();
        assert_eq!(normalize_command("nice -n 10 cargo build"), "cargo build");
        assert_eq!(
            normalize_command("taskset -c 0-3 cargo build"),
            "cargo build"
        );
        assert_eq!(normalize_command("ionice -c 2 cargo test"), "cargo test");
        assert_eq!(
            normalize_command("ionice -c 2 -n 4 cargo build"),
            "cargo build"
        );
        assert_eq!(normalize_command("chrt -r 10 cargo build"), "cargo build");
        assert_eq!(normalize_command("timeout 60 cargo build"), "cargo build");
        assert_eq!(
            normalize_command("timeout -s KILL 90 cargo build"),
            "cargo build"
        );
        assert_eq!(
            normalize_command("sudo nice -n 5 cargo build"),
            "cargo build"
        );
        // Attached / `=`-joined values carry their own value (no extra consume).
        assert_eq!(normalize_command("nice -n10 cargo build"), "cargo build");
        assert_eq!(normalize_command("ionice -c2 cargo build"), "cargo build");
        // Existing env -u behavior preserved.
        assert_eq!(
            normalize_command("env -u RUSTFLAGS cargo build"),
            "cargo build"
        );
    }

    #[test]
    fn positional_wrapper_does_not_eat_a_non_numeric_command() {
        // Malformed `timeout cargo build` (no duration): the leading non-digit
        // token is the command and must NOT be skipped.
        let _guard = test_guard!();
        assert_eq!(normalize_command("timeout cargo build"), "cargo build");
    }

    #[test]
    fn wrapped_cargo_build_is_still_classified_as_compilation() {
        let _guard = test_guard!();
        for cmd in [
            "nice -n 10 cargo build",
            "taskset -c 0-3 cargo build",
            "ionice -c 2 cargo build",
            "chrt -r 10 cargo build",
            "timeout 60 cargo build",
            "timeout -s KILL 90 cargo test",
            "time '-f%U' cargo build",
            "time \"-f%U\" cargo build",
            "nice '--adjustment=+5' cargo build",
            "nice '-n' '5' cargo build",
            "env '--unset' 'RUSTFLAGS' cargo build",
        ] {
            assert!(
                classify_command(cmd).is_compilation,
                "wrapper must not defeat offload: {cmd}"
            );
        }
        // A wrapper around a non-build must still pass through (not offloaded).
        assert!(!classify_command("nice -n 10 ls -la").is_compilation);
        assert!(!classify_command("timeout 60 echo hi").is_compilation);
        assert!(!classify_command("time '-f%U' echo cargo build").is_compilation);
        assert!(!classify_command("time '-f%U cargo build").is_compilation);
        assert!(!classify_command("time '-f%U'echo cargo build").is_compilation);
    }

    #[test]
    fn env_directory_changes_do_not_lose_their_execution_context() {
        let _guard = test_guard!();
        for cmd in [
            "env -C sub cargo test",
            "env -Csub cargo test",
            "env --chdir sub cargo test",
            "env --chdir=sub cargo test",
            "env '--chdir=sub dir' cargo test",
            "env --chdir='sub dir' cargo test",
            "env '--chdir'=sub cargo test",
            "env --ch''dir=sub cargo test",
            "env --unset='RUSTFLAGS' --chdir=sub cargo test",
            "env -iCsub cargo test",
            "env -vCsub cargo test",
            "env -ivC sub cargo test",
            "env --ch=sub cargo test",
            "env -S--chdir=sub cargo test",
            "env --split-string='--chdir=sub' cargo test",
            "env --un rustc -Csub rustc main.rs",
            "env --env0-from rustc -Csub rustc main.rs",
            "env -u $OPTIONS cargo test",
            "env --unset=$OPTIONS cargo test",
            "env -u '*' cargo test",
            "env -u {NAME,--chdir=sub} cargo test",
            "env ${OPTIONS:=-Csub} cargo test",
            "RUST_BACKTRACE=1 /usr/bin/env --chdir=sub cargo test",
            "timeout 60 env --chdir=sub cargo test",
            "env --chdir=sub bun test",
            "env --chdir=sub tsc --noEmit",
        ] {
            assert_eq!(normalize_command(cmd), cmd, "{cmd}");
            let basic = classify_command(cmd);
            assert!(
                !basic.is_compilation,
                "must preserve cwd-changing prefix: {cmd}"
            );
            let detailed = classify_command_detailed(cmd);
            assert_eq!(detailed.classification, basic, "{cmd}");
            assert_eq!(detailed.normalized, cmd, "{cmd}");
        }
        let malformed = "env --chdir='unterminated cargo test";
        assert_eq!(normalize_command(malformed), malformed);
    }

    #[test]
    fn env_context_check_stops_at_option_values_and_the_executable() {
        let _guard = test_guard!();
        for (cmd, normalized) in [
            ("env -u C cargo test", "cargo test"),
            ("env -uC cargo test", "cargo test"),
            ("env -u -Csub cargo test", "cargo test"),
            ("env --unset=--chdir cargo test", "cargo test"),
            ("env --un --chdir cargo test", "cargo test"),
            ("env --a -Csub cargo test", "cargo test"),
            ("env -i RUSTFLAGS='-C opt-level=2' cargo test", "cargo test"),
            ("env RUSTFLAGS=$FLAGS cargo test", "cargo test"),
            ("env --ignore-environment cargo test", "cargo test"),
            ("env --debug cargo test", "cargo test"),
            (
                "env -- cargo test -- --chdir=sub",
                "cargo test -- --chdir=sub",
            ),
            ("env cargo test -- -Csub", "cargo test -- -Csub"),
            ("env cargo test -- '$OPTIONS*'", "cargo test -- '$OPTIONS*'"),
            (
                "env rustc -C opt-level=2 lib.rs",
                "rustc -C opt-level=2 lib.rs",
            ),
            ("env make -C sub", "make -C sub"),
        ] {
            assert_eq!(normalize_command(cmd), normalized, "{cmd}");
            assert!(classify_command(cmd).is_compilation, "{cmd}");
        }
    }

    #[test]
    fn env_context_refusal_reaches_wrapped_and_compound_classification() {
        let _guard = test_guard!();
        for cmd in [
            "cd /repo && env --chdir=sub cargo test",
            "sh -c 'env --chdir=sub cargo test'",
            "env --chdir=sub cargo test | head",
        ] {
            let basic = classify_command(cmd);
            assert!(!basic.is_compilation, "{cmd}");
            assert_eq!(
                classify_command_detailed(cmd).classification,
                basic,
                "{cmd}"
            );
        }
        let safe = classify_command("cd /repo/sub && cargo test");
        assert!(safe.is_compilation);
        assert_eq!(safe.command_prefix.as_deref(), Some("cd /repo/sub && "));
        assert_eq!(safe.extracted_command.as_deref(), Some("cargo test"));
    }

    #[test]
    fn test_env_var_whitespace() {
        let _guard = test_guard!();

        for (cmd, normalized) in [
            // env with multiple spaces before VAR
            ("env  RUST_BACKTRACE=1 cargo", "cargo"),
            // env with tabs
            ("env\tRUST_BACKTRACE=1\tcargo", "cargo"),
            ("env -u RUST_LOG cargo test", "cargo test"),
            ("env --unset RUST_LOG cargo test", "cargo test"),
            ("env --unset=RUST_LOG cargo test", "cargo test"),
        ] {
            assert_eq!(normalize_command(cmd), normalized, "{cmd}");
        }
    }
}

// ============================================================================
// REGRESSION SUITE: Command Classification (bd-vvmd.2.9)
//
// Table-driven regression tests protecting non-compilation UX. Every entry
// documents expected behavior with rationale so accidental interception of
// local-only commands is caught immediately.
// ============================================================================

#[cfg(test)]
mod regression_classification {
    use super::*;
    use crate::test_guard;

    fn assert_golden_json(
        actual: serde_json::Value,
        expected: &serde_json::Value,
        fixture_path: &str,
    ) {
        if &actual == expected {
            return;
        }

        let actual_json = serde_json::to_string_pretty(&actual).expect("actual JSON renders");
        let expected_json = serde_json::to_string_pretty(expected).expect("expected JSON renders");
        panic!(
            "golden mismatch in {fixture_path}\n\
             expected_blake3={}\n\
             actual_blake3={}\n\
             bless path: review the semantic diff, update the fixture expected_* field, \
             and record both hashes in the Beads closeout.\n\
             expected:\n{expected_json}\n\
             actual:\n{actual_json}",
            blake3::hash(expected_json.as_bytes()),
            blake3::hash(actual_json.as_bytes())
        );
    }

    /// A single regression test case.
    struct Case {
        cmd: &'static str,
        expect_compilation: bool,
        expected_kind: Option<CompilationKind>,
        /// Substring that MUST appear in the classification reason.
        reason_contains: &'static str,
        /// Minimum confidence (only checked when expect_compilation is true).
        min_confidence: f64,
    }

    fn run_cases(cases: &[Case]) {
        for (i, c) in cases.iter().enumerate() {
            let result = classify_command(c.cmd);
            assert_eq!(
                result.is_compilation, c.expect_compilation,
                "Case {i} ({:?}): expected is_compilation={}, got={}. reason={:?}",
                c.cmd, c.expect_compilation, result.is_compilation, result.reason
            );
            if c.expect_compilation {
                assert_eq!(
                    result.kind, c.expected_kind,
                    "Case {i} ({:?}): expected kind={:?}, got={:?}",
                    c.cmd, c.expected_kind, result.kind
                );
                assert!(
                    result.confidence >= c.min_confidence,
                    "Case {i} ({:?}): expected confidence >= {}, got={}",
                    c.cmd,
                    c.min_confidence,
                    result.confidence
                );
            }
            if !c.reason_contains.is_empty() {
                assert!(
                    result.reason.contains(c.reason_contains),
                    "Case {i} ({:?}): expected reason containing {:?}, got {:?}",
                    c.cmd,
                    c.reason_contains,
                    result.reason
                );
            }
        }
    }

    // ------------------------------------------------------------------
    // 1. Cargo: Positive compilation commands
    // ------------------------------------------------------------------

    #[test]
    fn regression_cargo_compilation_positive() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "cargo build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo build --release",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo build --workspace",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo build -p my-crate",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo b",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test --release",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test my_test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test -- --nocapture",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test --workspace",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test -p rch-common",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo t",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test --lib",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test --bins",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test --doc",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo test -- --test-threads=4",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo check",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoCheck),
                reason_contains: "cargo check",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo check --workspace --all-targets",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoCheck),
                reason_contains: "cargo check",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo c",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoCheck),
                reason_contains: "cargo check",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo clippy",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoClippy),
                reason_contains: "cargo clippy",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo clippy --workspace --all-targets -- -D warnings",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoClippy),
                reason_contains: "cargo clippy",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo doc",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoDoc),
                reason_contains: "cargo doc",
                min_confidence: 0.80,
            },
            Case {
                cmd: "cargo doc --no-deps",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoDoc),
                reason_contains: "cargo doc",
                min_confidence: 0.80,
            },
            Case {
                cmd: "cargo run",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo run",
                min_confidence: 0.80,
            },
            Case {
                cmd: "cargo run --release",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo run",
                min_confidence: 0.80,
            },
            Case {
                cmd: "cargo r",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo run",
                min_confidence: 0.80,
            },
            Case {
                cmd: "cargo bench",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBench),
                reason_contains: "cargo bench",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo bench --bench my_bench",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBench),
                reason_contains: "cargo bench",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo nextest run",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoNextest),
                reason_contains: "cargo nextest run",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo nextest run --workspace",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoNextest),
                reason_contains: "cargo nextest run",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo nextest r",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoNextest),
                reason_contains: "cargo nextest run",
                min_confidence: 0.90,
            },
            // Toolchain override variants
            Case {
                cmd: "cargo +nightly build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo +1.80.0 test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo +nightly nextest run",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoNextest),
                reason_contains: "cargo nextest run",
                min_confidence: 0.90,
            },
            // Leading global flags before the subcommand must NOT hide the build
            // (regression for the flag-read-as-subcommand misclassification).
            Case {
                cmd: "cargo --offline build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo -q test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo --locked --frozen check",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoCheck),
                reason_contains: "cargo check",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo --color never build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "cargo +nightly --offline -Z unstable-options build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            // `rch exec` re-quotes every word containing `=` (shell_words::join).
            Case {
                cmd: "cargo '--config=build.jobs=2' -vvv clippy",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoClippy),
                reason_contains: "cargo clippy",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cargo-zigbuild '--color=never' zigbuild",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoZigbuild),
                reason_contains: "cargo-zigbuild build",
                min_confidence: 0.90,
            },
            // A quoted word is still read by its content, never as a flag.
            Case {
                cmd: "cargo 'fetch'",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "",
                min_confidence: 0.0,
            },
        ];
        run_cases(&cases);
    }

    #[test]
    fn regression_cargo_package_verification_is_compilation() {
        let _guard = test_guard!();
        for command in [
            "cargo package",
            "cargo package --workspace --locked -j2",
            "cargo package -p asupersync --features tls --target x86_64-unknown-linux-gnu",
            "cargo +nightly --offline package --allow-dirty --no-metadata",
            "cargo --color never package --target-dir=/data/tmp/package-check",
            "cargo publish --dry-run",
            "cargo publish -n --workspace --locked --keep-going -j 2",
            "cargo publish --registry crates-io -p asupersync --dry-run",
            "cargo +nightly --locked publish --dry-run --features=tls",
            "env CARGO_INCREMENTAL=0 cargo publish --dry-run --workspace",
        ] {
            let classification = classify_command(command);
            assert!(
                classification.is_compilation,
                "{command}: {classification:?}"
            );
            assert_eq!(classification.kind, Some(CompilationKind::CargoBuild));
            assert_eq!(
                classify_command_detailed(command).classification,
                classification,
                "diagnosis must agree with execution for {command}"
            );
        }
    }

    #[test]
    fn regression_cargo_package_verification_declines_publication_and_metadata() {
        let _guard = test_guard!();
        for command in [
            "cargo publish",
            "cargo publish --workspace --locked",
            "cargo +nightly --offline publish",
            "cargo publish --no-verify",
            "cargo publish --dry-run --no-verify",
            "cargo publish --no-verify -n",
            "cargo publish -qn --no-verify",
            "cargo package --no-verify",
            "cargo package --list",
            "cargo package -l",
            "cargo package -vl",
            "cargo package --help",
            "cargo --help package",
            "cargo publish --dry-run -h",
            "cargo publish -- --dry-run",
            "cargo publish --dry-run -- --no-verify",
            "cargo publish --dry-run=false",
            "cargo publish --registry=--dry-run",
            "cargo publish -p--dry-run",
            "cargo publish --token=--dry-run",
            "cargo publish --config --dry-run",
            "cargo publish --config alias.note=--dry-run",
            "cargo publish --unknown-option --dry-run",
            "cargo package --target --no-verify",
            "cargo package --package --list",
            "cargo package --config",
            "cargo publish --config 'alias.note=\"--dry-run\"'",
            "cargo publish --registry 'example --dry-run registry'",
            "cargo publish --dry-run --config 'alias.note=\"--no-verify\"'",
            "cargo publish --dry-run $EXTRA_CARGO_OPTIONS",
        ] {
            let classification = classify_command(command);
            assert!(
                !classification.is_compilation,
                "{command}: {classification:?}"
            );
            let detailed = classify_command_detailed(command).classification;
            assert!(!detailed.is_compilation, "{command}: {detailed:?}");
            assert!(!is_cargo_package_verification(command), "{command}");
        }
    }

    /// bd-l6y0x: a successful `cargo run` keeps the program's exit status when
    /// its foreign-platform executable stays on the worker. Only real offloaded
    /// `cargo run` invocations may qualify; builds and look-alikes must not.
    #[test]
    fn cargo_run_invocation_is_recognized_through_the_classifier() {
        for command in [
            "cargo run",
            "cargo r -p xtask -- check-contracts",
            "cargo +nightly run --release",
            "cargo --offline run -j 2",
            "cargo run -- --help",
            "CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only cargo run --offline --config 'profile.dev.debug=0' -j 2 -q -p xtask -- check-contracts --json",
            "cargo run -j 1 --manifest-path crates/lab/fos-fuzz/Cargo.toml --locked --offline -- nuc10 timer-ports-diff 128",
        ] {
            let classification = classify_command(command);
            assert_eq!(
                classification.kind,
                Some(CompilationKind::CargoBuild),
                "{command}: {classification:?}"
            );
            assert!(is_cargo_run_invocation(command), "{command}");
        }
        for command in [
            "cargo build",
            "cargo b --bin run",
            "cargo build -p run",
            "cargo test run",
            "cargo check",
            "cargo bench",
            "cargo run --help",
            "cargo package",
            "echo cargo run",
        ] {
            assert!(!is_cargo_run_invocation(command), "{command}");
        }
    }

    // ------------------------------------------------------------------
    // 2. Cargo: Negative (NEVER intercept — must stay local)
    // ------------------------------------------------------------------

    #[test]
    fn regression_cargo_never_intercept() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "cargo install ripgrep",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo publish",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo login",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo fmt",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo fmt --check",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo fix",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo clean",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo new my_project",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo init",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo add serde",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo remove serde",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo update",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo generate-lockfile",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo watch -x test",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo --version",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo -V",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            // cargo nextest non-run subcommands
            Case {
                cmd: "cargo nextest list",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo nextest archive",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo nextest show",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            // Bare cargo / bare cargo nextest
            Case {
                cmd: "cargo",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "bare cargo",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo nextest",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "bare cargo nextest",
                min_confidence: 0.0,
            },
            // Non-interceptable subcommands
            Case {
                cmd: "cargo tree",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "not interceptable",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo metadata",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "not interceptable",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo search serde",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "not interceptable",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo vendor",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "not interceptable",
                min_confidence: 0.0,
            },
            // Slips that scripts repeated for hours: the reason names the word
            // that stands where the subcommand belongs.
            Case {
                cmd: "cargo cargo test -p demo",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: r#"cargo subcommand "cargo" not interceptable"#,
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo -j 2 -p demo --test smoke",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: r#"cargo subcommand "2" not interceptable"#,
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo 'test --no-fail-fast --workspace --all-targets -j 2'",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: r#"cargo subcommand "test --no-fail-fast --workspace --all-ta"… not interceptable"#,
                min_confidence: 0.0,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 3. Bun: Positive compilation (test, typecheck)
    // ------------------------------------------------------------------

    #[test]
    fn regression_bun_compilation_positive() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "bun test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::BunTest),
                reason_contains: "bun test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "bun test src/",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::BunTest),
                reason_contains: "bun test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "bun test --bail",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::BunTest),
                reason_contains: "bun test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "bun test --timeout 5000",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::BunTest),
                reason_contains: "bun test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "bun typecheck",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::BunTypecheck),
                reason_contains: "bun typecheck",
                min_confidence: 0.90,
            },
            Case {
                cmd: "bun typecheck src/",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::BunTypecheck),
                reason_contains: "bun typecheck",
                min_confidence: 0.90,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 4. Bun: Negative (package management, execution, interactive)
    // ------------------------------------------------------------------

    #[test]
    fn regression_bun_never_intercept() {
        let _guard = test_guard!();
        let cases = [
            // Package management — modifies local node_modules
            Case {
                cmd: "bun install",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun add react",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun remove react",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun link",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun unlink",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun pm ls",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun init",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun create my-app",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun upgrade",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            // Execution — binds local ports or runs scripts
            Case {
                cmd: "bun run dev",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun build src/index.ts",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun dev",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun repl",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            // Package runner — arbitrary execution like npx
            Case {
                cmd: "bun x vitest",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "bun x",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun x tsc --noEmit",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "bun x",
                min_confidence: 0.0,
            },
            // Interactive watch modes — must run locally for interactivity
            Case {
                cmd: "bun test --watch",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "interactive",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun test -w",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "interactive",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun typecheck --watch",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "interactive",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun typecheck -w",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "interactive",
                min_confidence: 0.0,
            },
            // Version/help
            Case {
                cmd: "bun --version",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun -v",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun --help",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun -h",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "bun completions",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 5. C/C++ compilers: Positive compilation
    // ------------------------------------------------------------------

    #[test]
    fn regression_c_cpp_compilation_positive() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "gcc -c main.c -o main.o",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Gcc),
                reason_contains: "gcc",
                min_confidence: 0.85,
            },
            Case {
                cmd: "gcc main.c -o main",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Gcc),
                reason_contains: "gcc",
                min_confidence: 0.85,
            },
            Case {
                cmd: "g++ -c main.cpp -o main.o",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Gpp),
                reason_contains: "g++",
                min_confidence: 0.85,
            },
            Case {
                cmd: "g++ main.cc -o main",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Gpp),
                reason_contains: "g++",
                min_confidence: 0.85,
            },
            Case {
                cmd: "clang -c main.c -o main.o",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Clang),
                reason_contains: "clang",
                min_confidence: 0.85,
            },
            Case {
                cmd: "clang++ -c main.cpp -o main.o",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Clangpp),
                reason_contains: "clang++",
                min_confidence: 0.85,
            },
            Case {
                cmd: "clang++ main.cc -o main",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Clangpp),
                reason_contains: "clang++",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cc -c main.c -o main.o",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Gcc),
                reason_contains: "cc",
                min_confidence: 0.80,
            },
            Case {
                cmd: "c++ -c main.cpp -o main.o",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Gpp),
                reason_contains: "c++",
                min_confidence: 0.80,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 6. C/C++ compilers: Version checks (NEVER intercept)
    // ------------------------------------------------------------------

    #[test]
    fn regression_c_cpp_version_checks_not_intercepted() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "rustc --version",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "rustc -V",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "gcc --version",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "gcc -v",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "information query",
                min_confidence: 0.0,
            },
            Case {
                cmd: "clang --version",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "clang -v",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "information query",
                min_confidence: 0.0,
            },
            Case {
                cmd: "make --version",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "make -v",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cmake --version",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "never-intercept",
                min_confidence: 0.0,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 7. Build systems: Positive compilation
    // ------------------------------------------------------------------

    #[test]
    fn regression_build_systems_positive() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "make",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Make),
                reason_contains: "make build",
                min_confidence: 0.80,
            },
            Case {
                cmd: "make -j8",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Make),
                reason_contains: "make build",
                min_confidence: 0.80,
            },
            Case {
                cmd: "make all",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Make),
                reason_contains: "make build",
                min_confidence: 0.80,
            },
            Case {
                cmd: "cmake --build build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CmakeBuild),
                reason_contains: "cmake --build",
                min_confidence: 0.85,
            },
            Case {
                cmd: "cmake --build=build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CmakeBuild),
                reason_contains: "cmake --build",
                min_confidence: 0.85,
            },
            Case {
                cmd: "ninja",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Ninja),
                reason_contains: "ninja build",
                min_confidence: 0.85,
            },
            Case {
                cmd: "ninja -j4",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Ninja),
                reason_contains: "ninja build",
                min_confidence: 0.85,
            },
            Case {
                cmd: "meson compile",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Meson),
                reason_contains: "meson compile",
                min_confidence: 0.80,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 8. Build systems: Negative (clean, install, version)
    // ------------------------------------------------------------------

    #[test]
    fn regression_build_systems_not_intercepted() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "make clean",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "make maintenance",
                min_confidence: 0.0,
            },
            Case {
                cmd: "make install",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "make maintenance",
                min_confidence: 0.0,
            },
            Case {
                cmd: "make distclean",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "make maintenance",
                min_confidence: 0.0,
            },
            Case {
                cmd: "ninja -t clean",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "ninja clean",
                min_confidence: 0.0,
            },
            Case {
                cmd: "ninja clean",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "ninja clean",
                min_confidence: 0.0,
            },
            // meson without compile subcommand
            Case {
                cmd: "meson setup build",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no matching pattern",
                min_confidence: 0.0,
            },
            Case {
                cmd: "meson configure",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no matching pattern",
                min_confidence: 0.0,
            },
            // cmake without --build
            Case {
                cmd: "cmake .",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no matching pattern",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cmake -DCMAKE_BUILD_TYPE=Release ..",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no matching pattern",
                min_confidence: 0.0,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 9. Rustc: Direct invocation
    // ------------------------------------------------------------------

    #[test]
    fn regression_rustc_positive() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "rustc main.rs",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Rustc),
                reason_contains: "rustc",
                min_confidence: 0.90,
            },
            Case {
                cmd: "rustc main.rs -o main",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Rustc),
                reason_contains: "rustc",
                min_confidence: 0.90,
            },
            Case {
                cmd: "rustc --edition 2021 main.rs",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::Rustc),
                reason_contains: "rustc",
                min_confidence: 0.90,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 10. Shell structure exclusions (pipes, redirects, bg, chains)
    // ------------------------------------------------------------------

    #[test]
    fn regression_shell_structure_exclusions() {
        let _guard = test_guard!();
        let cases = [
            // Pipe into a NON-benign command -> still rejected (issue #24 only
            // offloads pipes into benign pagers like tee/head/grep).
            Case {
                cmd: "cargo build 2>&1 | xargs rm",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "piped",
                min_confidence: 0.0,
            },
            // Input redirect
            Case {
                cmd: "cargo build < input.txt",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "input redirect",
                min_confidence: 0.0,
            },
            // Subshell
            Case {
                cmd: "(cargo build)",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "subshell",
                min_confidence: 0.0,
            },
            Case {
                cmd: "$(cargo build)",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "subshell",
                min_confidence: 0.0,
            },
            Case {
                cmd: "`cargo build`",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "subshell capture",
                min_confidence: 0.0,
            },
            // Process substitution
            Case {
                cmd: "cargo build --config <(echo ...)",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "subshell",
                min_confidence: 0.0,
            },
            // Semicolon chains
            Case {
                cmd: "cargo build; cargo test",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "chained",
                min_confidence: 0.0,
            },
            // || chains
            Case {
                cmd: "cargo build || echo failed",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "chained",
                min_confidence: 0.0,
            },
            // Newline injection (security)
            Case {
                cmd: "cargo build\nrm -rf /",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "newline",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cargo build\r\nevil",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "newline",
                min_confidence: 0.0,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 10a. Every compilation segment of an `&&` chain is offloaded (issue #50).
    //
    // `cargo build --release && cargo test` used to rewrite only the final
    // segment; the first build ran locally on the dispatcher with no summary
    // line. Now every segment that classifies as a compilation is wrapped.
    // ------------------------------------------------------------------

    #[test]
    fn regression_compound_chain_offloads_every_compilation_segment() {
        let _guard = test_guard!();

        let result = classify_command("cargo build --release && cargo test");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
        assert_eq!(
            result.command_prefix.as_deref(),
            Some("rch exec -- cargo build --release && ")
        );
        assert_eq!(result.extracted_command.as_deref(), Some("cargo test"));

        // Three segments, non-compilation head: only the builds are wrapped.
        let result = classify_command("touch marker && cargo build && cargo test --workspace");
        assert_eq!(
            result.command_prefix.as_deref(),
            Some("touch marker && rch exec -- cargo build && ")
        );
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo test --workspace")
        );

        // Mixed tool families are each wrapped.
        let result = classify_command("go vet ./... && cargo check");
        assert_eq!(
            result.command_prefix.as_deref(),
            Some("rch exec -- go vet ./... && ")
        );

        // Existing contract: a plain `cd` prefix is untouched.
        let result = classify_command("cd /repo && cargo build");
        assert_eq!(result.command_prefix.as_deref(), Some("cd /repo && "));

        // Implicit Go builds enter package-aware output discovery on Unix.
        let result = classify_command("go build ./cmd && cargo test");
        assert!(result.is_compilation);
        assert_eq!(
            result.command_prefix.as_deref(),
            Some(if cfg!(unix) {
                "rch exec -- go build ./cmd && "
            } else {
                "go build ./cmd && "
            })
        );

        // A build-looking segment that must stay local is left verbatim ...
        let result = classify_command("go build -buildmode=plugin ./cmd && cargo test");
        assert!(result.is_compilation);
        assert_eq!(
            result.command_prefix.as_deref(),
            Some("go build -buildmode=plugin ./cmd && ")
        );
        // ... and reported, so the hook can announce it instead of staying silent.
        assert_eq!(
            compound_local_compilation_segments("go build -buildmode=plugin ./cmd && cargo test"),
            vec!["go build -buildmode=plugin ./cmd".to_string()]
        );
        assert!(
            compound_local_compilation_segments("cargo build --release && cargo test").is_empty()
        );
        assert!(compound_local_compilation_segments("cd /repo && cargo build").is_empty());
        assert!(compound_local_compilation_segments("cargo test").is_empty());
        assert!(
            compound_local_compilation_segments("bash -c \"cargo build && cargo test\"").is_empty(),
            "quoted operators are not chain separators"
        );

        // Other lists are no single command, but the hook offloads their builds.
        // Only a line that it leaves alone carries a reason for the hook to print.
        for list in [
            "cargo build ; cargo test",
            "cargo build || echo failed",
            "cargo build && ./run",
        ] {
            assert!(!classify_command(list).is_compilation, "{list}");
            assert_eq!(declined_compilation_due_to_structure(list), None, "{list}");
        }
        for local in ["cargo build | sh", "cargo build | sh; ls"] {
            assert!(declined_compilation_due_to_structure(local).is_some());
        }
    }

    // ------------------------------------------------------------------
    // 10b. Benign trailing structure IS offloaded (issue #24).
    //
    // A compilation command followed only by a benign stdout/stderr redirect,
    // a pipe into a benign pager (tee/head/cat/grep/less/...), or backgrounding
    // is now extracted and offloaded, with the trailing structure re-attached
    // to the offloaded command's output.
    // ------------------------------------------------------------------

    #[test]
    fn regression_benign_trailing_structure_offloaded() {
        let _guard = test_guard!();
        let expectations: &[(&str, CompilationKind, &str)] = &[
            // Output redirects
            (
                "cargo build > log.txt",
                CompilationKind::CargoBuild,
                "cargo build > log.txt",
            ),
            (
                "cargo build >> log.txt",
                CompilationKind::CargoBuild,
                "cargo build >> log.txt",
            ),
            (
                "cargo test --workspace > out.log 2>&1",
                CompilationKind::CargoTest,
                "cargo test --workspace > out.log 2>&1",
            ),
            // Pipes into benign pagers
            (
                "cargo build 2>&1 | grep error",
                CompilationKind::CargoBuild,
                "cargo build 2>&1 | grep error",
            ),
            (
                "cargo test | tee output.log",
                CompilationKind::CargoTest,
                "cargo test | tee output.log",
            ),
            (
                "cargo check --lib 2>&1 | head",
                CompilationKind::CargoCheck,
                "cargo check --lib 2>&1 | head",
            ),
            // Backgrounding
            (
                "cargo build &",
                CompilationKind::CargoBuild,
                "cargo build &",
            ),
        ];
        for (cmd, kind, extracted) in expectations {
            let result = classify_command(cmd);
            assert!(
                result.is_compilation,
                "'{cmd}' should be offloaded, got: {:?}",
                result.reason
            );
            assert_eq!(result.kind, Some(*kind), "kind mismatch for '{cmd}'");
            assert_eq!(
                result.extracted_command.as_deref(),
                Some(*extracted),
                "extracted command mismatch for '{cmd}'"
            );
            // command_prefix is empty for benign-suffix (no leading prefix).
            assert_eq!(result.command_prefix.as_deref(), Some(""));
        }
    }

    #[test]
    fn regression_unsafe_trailing_structure_still_rejected() {
        let _guard = test_guard!();
        // Stay conservative: these forms transform input / chain a build / pipe
        // into a non-pager, and must NOT be offloaded.
        let rejected = [
            "cargo build < input.txt",           // input redirect
            "cargo build | xargs rm",            // non-benign pipe target
            "cargo build 2>&1 | grep e | sh",    // multi-stage pipe
            "cargo test | tee log && cargo run", // chained build
            "cargo build > a.log < in.txt",      // input redirect present
        ];
        for cmd in rejected {
            let result = classify_command(cmd);
            assert!(
                !result.is_compilation,
                "'{cmd}' should NOT be offloaded, got: {:?}",
                result
            );
        }
    }

    #[test]
    fn regression_shell_dash_c_wrapper_offloaded() {
        let _guard = test_guard!();
        // Issue #24 item 2: bash -c / sh -c wrappers extract the inner command.
        let result = classify_command("bash -c \"cargo test --workspace\"");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo test --workspace")
        );

        let result = classify_command("sh -c 'cargo build --release'");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo build --release")
        );

        // Absolute-path shell.
        let result = classify_command("/bin/bash -c \"cargo check\"");
        assert!(result.is_compilation, "got: {:?}", result.reason);

        // Inner compound is preserved (cd prefix kept).
        let result = classify_command("bash -c \"cd /repo && cargo build\"");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo build"),
            "inner compound should keep extracted command"
        );
        assert_eq!(result.command_prefix.as_deref(), Some("cd /repo && "));

        // Inner benign suffix is preserved.
        let result = classify_command("bash -c \"cargo test > log 2>&1\"");
        assert!(result.is_compilation, "got: {:?}", result.reason);
        assert_eq!(
            result.extracted_command.as_deref(),
            Some("cargo test > log 2>&1")
        );

        // Non-compilation inner -> not intercepted.
        let result = classify_command("bash -c \"ls -la\"");
        assert!(!result.is_compilation);

        // Inner command that is itself a never-intercept stays declined.
        let result = classify_command("bash -c \"cargo fmt\"");
        assert!(!result.is_compilation);
    }

    // ------------------------------------------------------------------
    // 11. fd-to-fd redirects are SAFE and should NOT block interception
    // ------------------------------------------------------------------

    #[test]
    fn regression_fd_redirect_safe() {
        let _guard = test_guard!();
        // Compound: "cd /path && cargo build 2>&1" should detect cargo build
        // via compound command handling (depth-0 splits on &&, depth-1 checks segment)
        // Simple fd-to-fd redirect like "cargo build 2>&1" is handled by check_structure
        // which explicitly skips fd-to-fd redirects. So "cargo build 2>&1" should be
        // classified as compilation.
        let result = classify_command("cargo build 2>&1");
        assert!(
            result.is_compilation,
            "cargo build 2>&1 should be classified as compilation (fd redirect is safe), got: {:?}",
            result.reason
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
    }

    // ------------------------------------------------------------------
    // 12. Compound commands: && chains with compilation suffix
    // ------------------------------------------------------------------

    #[test]
    fn regression_compound_commands() {
        let _guard = test_guard!();
        // cd && cargo build should be detected as compilation
        let result = classify_command("cd /path && cargo build");
        assert!(
            result.is_compilation,
            "cd && cargo build should compile, got: {:?}",
            result.reason
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoBuild));
        assert!(result.command_prefix.is_some(), "should have prefix");
        assert!(
            result.extracted_command.is_some(),
            "should have extracted command"
        );

        let result = classify_command("cd /path && cargo test --workspace");
        assert!(
            result.is_compilation,
            "cd && cargo test should compile, got: {:?}",
            result.reason
        );
        assert_eq!(result.kind, Some(CompilationKind::CargoTest));

        // Non-compilation suffix should not match
        let result = classify_command("cd /path && cargo fmt");
        assert!(!result.is_compilation, "cd && cargo fmt should NOT compile");

        let result = classify_command("cd /path && ls -la");
        assert!(!result.is_compilation, "cd && ls should NOT compile");
    }

    // ------------------------------------------------------------------
    // 13. Wrapper normalization: env, sudo, time, etc.
    // ------------------------------------------------------------------

    #[test]
    fn regression_wrapper_normalization() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "sudo cargo build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "time cargo test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "env RUST_BACKTRACE=1 cargo test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "env -u RUST_LOG cargo test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "RUST_BACKTRACE=1 cargo test",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoTest),
                reason_contains: "cargo test",
                min_confidence: 0.90,
            },
            Case {
                cmd: "nice cargo build --release",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "/usr/bin/cargo build",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoBuild),
                reason_contains: "cargo build",
                min_confidence: 0.90,
            },
            Case {
                cmd: "sudo env RUSTFLAGS=-Dwarnings cargo clippy",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::CargoClippy),
                reason_contains: "cargo clippy",
                min_confidence: 0.85,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 14. Non-compilation commands (must never trigger)
    // ------------------------------------------------------------------

    #[test]
    fn regression_non_compilation_passthrough() {
        let _guard = test_guard!();
        let cases = [
            Case {
                cmd: "ls -la",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "pwd",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "echo hello",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cat Cargo.toml",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "git status",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "git commit -m 'fix'",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "npm install",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "yarn build",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "python main.py",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            // Explicit Go outputs use durable delivery on Unix.
            #[cfg(unix)]
            Case {
                cmd: "go build -o bin/app .",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::GoBuild),
                reason_contains: "go build command",
                min_confidence: 0.9,
            },
            // Implicit Go outputs enter compiler-authoritative package discovery.
            #[cfg(unix)]
            Case {
                cmd: "go build ./cmd/app",
                expect_compilation: true,
                expected_kind: Some(CompilationKind::GoBuild),
                reason_contains: "go build command",
                min_confidence: 0.9,
            },
            Case {
                cmd: "go build -buildmode=plugin ./cmd/app",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "unsupported arguments or output mode",
                min_confidence: 0.0,
            },
            Case {
                cmd: "docker build -t myapp .",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "pip install -r requirements.txt",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "curl https://example.com",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "mkdir -p build",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "rm -rf target/",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "cp -r src/ backup/",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "no compilation keyword",
                min_confidence: 0.0,
            },
            Case {
                cmd: "",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "empty command",
                min_confidence: 0.0,
            },
            Case {
                cmd: "   ",
                expect_compilation: false,
                expected_kind: None,
                reason_contains: "empty command",
                min_confidence: 0.0,
            },
        ];
        run_cases(&cases);
    }

    // ------------------------------------------------------------------
    // 15. ClassificationDetails: structured log field verification
    // ------------------------------------------------------------------

    #[test]
    fn regression_classification_details_fields() {
        let _guard = test_guard!();

        // Compilation: verify all tiers pass and final has kind + confidence
        let details = classify_command_detailed("cargo build --release");
        assert_eq!(details.original, "cargo build --release");
        assert!(details.classification.is_compilation);
        assert_eq!(
            details.classification.kind,
            Some(CompilationKind::CargoBuild)
        );
        assert!(details.classification.confidence >= 0.90);
        // Should have 5 tiers: 0-4
        assert_eq!(details.tiers.len(), 5, "Should have 5 tier decisions");
        for tier in &details.tiers[..4] {
            assert_eq!(tier.decision, TierDecision::Pass);
        }
        // Tier 4 should also pass (compilation detected)
        assert_eq!(details.tiers[4].decision, TierDecision::Pass);
        assert_eq!(details.tiers[4].tier, 4);

        // Non-compilation: should reject early at Tier 2 (keyword filter)
        let details = classify_command_detailed("ls -la");
        assert!(!details.classification.is_compilation);
        assert!(
            details.tiers.len() >= 3,
            "Should have at least 3 tiers for keyword rejection"
        );
        assert_eq!(details.tiers.last().unwrap().decision, TierDecision::Reject);

        // Never-intercept: should reject at Tier 3
        let details = classify_command_detailed("cargo fmt --check");
        assert!(!details.classification.is_compilation);
        assert!(
            details.tiers.len() >= 4,
            "Should have at least 4 tiers for never-intercept rejection"
        );
        // Find tier 3
        let tier3 = details.tiers.iter().find(|t| t.tier == 3).unwrap();
        assert_eq!(tier3.decision, TierDecision::Reject);
        assert!(
            tier3.reason.contains("never-intercept"),
            "Tier 3 reason should mention never-intercept, got: {:?}",
            tier3.reason
        );

        // Pipe into a NON-benign command: rejected at Tier 1 (structure
        // analysis). A pipe into a benign pager (grep/tee/head) is offloaded
        // instead (issue #24), so use a non-pager target here.
        let details = classify_command_detailed("cargo build | xargs rm");
        assert!(!details.classification.is_compilation);
        let tier1 = details.tiers.iter().find(|t| t.tier == 1).unwrap();
        assert_eq!(tier1.decision, TierDecision::Reject);
        assert!(tier1.reason.contains("piped"));

        // Empty command: should reject at Tier 0
        let details = classify_command_detailed("");
        assert!(!details.classification.is_compilation);
        assert_eq!(details.tiers[0].tier, 0);
        assert_eq!(details.tiers[0].decision, TierDecision::Reject);
    }

    // ------------------------------------------------------------------
    // 16. Decision path completeness: every positive case has reason code
    // ------------------------------------------------------------------

    #[test]
    fn regression_every_compilation_has_reason_and_confidence() {
        let _guard = test_guard!();
        let compilation_cmds = [
            "cargo build",
            "cargo test",
            "cargo check",
            "cargo clippy",
            "cargo doc",
            "cargo run",
            "cargo bench",
            "cargo nextest run",
            "rustc main.rs",
            "gcc -c main.c -o main.o",
            "g++ -c main.cpp -o main.o",
            "clang -c main.c -o main.o",
            "clang++ -c main.cpp -o main.o",
            "make",
            "cmake --build build",
            "ninja",
            "meson compile",
            "bun test",
            "bun typecheck",
        ];
        for cmd in compilation_cmds {
            let result = classify_command(cmd);
            assert!(result.is_compilation, "{cmd:?} should be compilation");
            assert!(
                result.kind.is_some(),
                "{cmd:?} should have a CompilationKind"
            );
            assert!(
                result.confidence > 0.0,
                "{cmd:?} should have non-zero confidence"
            );
            assert!(
                !result.reason.is_empty(),
                "{cmd:?} should have a non-empty reason"
            );
        }
    }

    // ------------------------------------------------------------------
    // 17. Decision path completeness: every negative case has reason code
    // ------------------------------------------------------------------

    #[test]
    fn regression_every_rejection_has_reason() {
        let _guard = test_guard!();
        let non_compilation_cmds = [
            "",
            "ls",
            "pwd",
            "git status",
            "cargo fmt",
            "cargo install ripgrep",
            "cargo clean",
            "bun install",
            "bun add react",
            "bun run dev",
            "bun dev",
            "bun repl",
            "bun x vitest",
            "bun test --watch",
            "bun typecheck -w",
            "make clean",
            "ninja clean",
            "gcc --version",
            "rustc --version",
            "cargo build | xargs rm",
            "cargo build < input.txt",
            "cargo build || echo failed",
            "(cargo build)",
        ];
        for cmd in non_compilation_cmds {
            let result = classify_command(cmd);
            assert!(
                !result.is_compilation,
                "{cmd:?} should NOT be compilation, got kind={:?}",
                result.kind
            );
            assert!(
                !result.reason.is_empty(),
                "{cmd:?} should have a non-empty rejection reason"
            );
            assert_eq!(result.kind, None, "{cmd:?} should have no CompilationKind");
            assert_eq!(
                result.confidence, 0.0,
                "{cmd:?} should have zero confidence"
            );
        }
    }

    // ------------------------------------------------------------------
    // 18. Representative real-world agent workflow commands
    // ------------------------------------------------------------------

    #[test]
    fn regression_real_world_agent_workflows() {
        let _guard = test_guard!();

        // Typical Claude Code agent workflow: navigation + build
        let cd_build = classify_command(
            "cd /data/projects/remote_compilation_helper && cargo build --workspace --all-targets",
        );
        assert!(
            cd_build.is_compilation,
            "agent cd+build workflow should be intercepted"
        );

        // Agent running tests after code change
        let test_ws = classify_command("cargo test --workspace -- --nocapture");
        assert!(test_ws.is_compilation);
        assert_eq!(test_ws.kind, Some(CompilationKind::CargoTest));

        // Agent running clippy check
        let clippy = classify_command("cargo clippy --workspace --all-targets -- -D warnings");
        assert!(clippy.is_compilation);
        assert_eq!(clippy.kind, Some(CompilationKind::CargoClippy));

        // Agent checking format (should NOT intercept — modifies source)
        let fmt = classify_command("cargo fmt --check");
        assert!(!fmt.is_compilation);

        // Agent reading Cargo.toml (should NOT intercept)
        let cat = classify_command("cat Cargo.toml");
        assert!(!cat.is_compilation);

        // Agent checking git status (should NOT intercept)
        let gs = classify_command("git status");
        assert!(!gs.is_compilation);

        // Agent installing a tool (should NOT intercept)
        let install = classify_command("cargo install cargo-nextest");
        assert!(!install.is_compilation);

        // Agent running specific package tests
        let pkg_test = classify_command("cargo test -p rch-common");
        assert!(pkg_test.is_compilation);
        assert_eq!(pkg_test.kind, Some(CompilationKind::CargoTest));

        // Agent running with environment variable
        let env_test = classify_command("RUST_BACKTRACE=1 cargo test --workspace");
        assert!(env_test.is_compilation);
        assert_eq!(env_test.kind, Some(CompilationKind::CargoTest));

        // Agent running nextest
        let nxt = classify_command("cargo nextest run --workspace --no-fail-fast");
        assert!(nxt.is_compilation);
        assert_eq!(nxt.kind, Some(CompilationKind::CargoNextest));
    }

    // ------------------------------------------------------------------
    // 19. Boundary: commands that contain keywords but are NOT compilation
    // ------------------------------------------------------------------

    #[test]
    fn regression_keyword_in_non_compilation_context() {
        let _guard = test_guard!();
        // "cargo" appears as substring in path or argument, not as command
        let result = classify_command("echo cargo build");
        // "echo" has no compilation keyword... wait, "cargo" IS a keyword
        // but the command starts with "echo", which isn't a compilation command.
        // After normalization, it should still start with "echo".
        assert!(
            !result.is_compilation,
            "echo cargo should not compile, got: {:?}",
            result.reason
        );

        // grep for "make" in a log file - keyword present but not a build command
        let result = classify_command("grep make Makefile");
        // "make" is a keyword so passes Tier 2, but starts with "grep", not "make"
        assert!(
            !result.is_compilation,
            "grep make should not compile, got: {:?}",
            result.reason
        );

        // cat a file with "gcc" in its name
        let result = classify_command("cat gcc_output.log");
        // "gcc" keyword passes Tier 2, but the command is "cat"
        assert!(
            !result.is_compilation,
            "cat gcc_output should not compile, got: {:?}",
            result.reason
        );
    }

    #[test]
    fn regression_build_words_in_non_build_arguments_are_not_compilation() {
        let _guard = test_guard!();
        let cases = [
            r#"br comments add ft-4tp7g.1 "remote proof blocked: cargo test -p rchd --lib""#,
            r#"AGENT_NAME=Codex br comments add ft-4tp7g.1 "proof lane: cargo clippy --workspace""#,
            r#"printf "cargo build --release""#,
            r#"echo 'cargo test -p rchd -- --nocapture'"#,
            r#"grep "cmake --build" docs/proof-notes.md"#,
        ];

        for cmd in cases {
            let result = classify_command(cmd);
            assert!(
                !result.is_compilation,
                "embedded build text should not compile for {cmd:?}: {:?}",
                result
            );
            assert_eq!(result.reason.as_ref(), "no compilation keyword");
        }
    }

    #[test]
    fn golden_non_build_arguments_with_build_words_stay_non_compilation() {
        let _guard = test_guard!();
        const FIXTURE_PATH: &str =
            "../../tests/goldens/ft_4tp7g/classification_non_build_arguments.json";

        #[derive(serde::Deserialize)]
        struct Golden {
            schema_version: String,
            cases: Vec<Case>,
            expected_results: serde_json::Value,
        }

        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            command: String,
        }

        let golden: Golden = serde_json::from_str(include_str!(
            "../../tests/goldens/ft_4tp7g/classification_non_build_arguments.json"
        ))
        .expect("classification golden fixture parses");
        assert_eq!(
            golden.schema_version,
            "rch.golden.classification_non_build_arguments.v1"
        );

        let mut actual_results = Vec::with_capacity(golden.cases.len());
        for case in golden.cases {
            let result = classify_command(&case.command);
            actual_results.push(serde_json::json!({
                "name": case.name,
                "is_compilation": result.is_compilation,
                "kind": result.kind,
                "reason": result.reason.as_ref(),
            }));
        }
        assert_golden_json(
            serde_json::Value::Array(actual_results),
            &golden.expected_results,
            FIXTURE_PATH,
        );
    }

    #[test]
    fn regression_keyword_filter_still_accepts_normalized_build_invocations() {
        let _guard = test_guard!();
        let cases = [
            ("RUST_BACKTRACE=1 cargo test", CompilationKind::CargoTest),
            (
                "env 'CARGO_TARGET_DIR=/data/tmp/rch-target' cargo build",
                CompilationKind::CargoBuild,
            ),
            ("sudo -E cargo check", CompilationKind::CargoCheck),
            ("/usr/bin/time cargo build", CompilationKind::CargoBuild),
        ];

        for (cmd, expected_kind) in cases {
            let result = classify_command(cmd);
            assert!(
                result.is_compilation,
                "normalized build invocation should compile for {cmd:?}: {:?}",
                result
            );
            assert_eq!(result.kind, Some(expected_kind));
        }
    }

    // ------------------------------------------------------------------
    // 20. CompilationKind properties: is_test_command, command_base
    // ------------------------------------------------------------------

    #[test]
    fn regression_compilation_kind_properties() {
        let _guard = test_guard!();

        // Test commands
        assert!(CompilationKind::CargoTest.is_test_command());
        assert!(CompilationKind::CargoNextest.is_test_command());
        assert!(CompilationKind::CargoBench.is_test_command());
        assert!(CompilationKind::BunTest.is_test_command());

        // Non-test commands
        assert!(!CompilationKind::CargoBuild.is_test_command());
        assert!(!CompilationKind::CargoCheck.is_test_command());
        assert!(!CompilationKind::CargoClippy.is_test_command());
        assert!(!CompilationKind::CargoDoc.is_test_command());
        assert!(!CompilationKind::BunTypecheck.is_test_command());
        assert!(!CompilationKind::Gcc.is_test_command());
        assert!(!CompilationKind::Gpp.is_test_command());
        assert!(!CompilationKind::Clang.is_test_command());
        assert!(!CompilationKind::Clangpp.is_test_command());
        assert!(!CompilationKind::Make.is_test_command());
        assert!(!CompilationKind::CmakeBuild.is_test_command());
        assert!(!CompilationKind::Ninja.is_test_command());
        assert!(!CompilationKind::Meson.is_test_command());
        assert!(!CompilationKind::Rustc.is_test_command());

        // command_base
        assert_eq!(CompilationKind::CargoBuild.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoTest.command_base(), "cargo");
        assert_eq!(CompilationKind::CargoNextest.command_base(), "cargo");
        assert_eq!(CompilationKind::Rustc.command_base(), "rustc");
        assert_eq!(CompilationKind::Gcc.command_base(), "gcc");
        assert_eq!(CompilationKind::Gpp.command_base(), "g++");
        assert_eq!(CompilationKind::Clang.command_base(), "clang");
        assert_eq!(CompilationKind::Clangpp.command_base(), "clang++");
        assert_eq!(CompilationKind::Make.command_base(), "make");
        assert_eq!(CompilationKind::CmakeBuild.command_base(), "cmake");
        assert_eq!(CompilationKind::Ninja.command_base(), "ninja");
        assert_eq!(CompilationKind::Meson.command_base(), "meson");
        assert_eq!(CompilationKind::BunTest.command_base(), "bun");
        assert_eq!(CompilationKind::BunTypecheck.command_base(), "bun");
    }
}

#[cfg(test)]
mod tests_go_and_typescript {
    use super::*;

    fn kind_of(cmd: &str) -> Option<CompilationKind> {
        classify_command(cmd).kind
    }

    // --- Go: the offloadable forms ---

    #[test]
    fn go_build_test_vet_are_classified() {
        assert_eq!(
            kind_of("go build -o bin/app ."),
            cfg!(unix).then_some(CompilationKind::GoBuild)
        );
        assert_eq!(kind_of("go test ./..."), Some(CompilationKind::GoTest));
        assert_eq!(kind_of("go vet ./..."), Some(CompilationKind::GoVet));
        // Real commands observed hammering the orchestrator.
        assert_eq!(
            kind_of("go test -tags=e2e ./e2e -run ^TestE2EAtomicAssignment$"),
            Some(CompilationKind::GoTest)
        );
        assert_eq!(
            kind_of("go test ./internal/robot ./internal/cli -run TestExitCode"),
            Some(CompilationKind::GoTest)
        );
    }

    #[test]
    fn go_commands_clear_the_confidence_threshold() {
        // Default confidence_threshold is 0.85; anything at or below it is never
        // intercepted, which would silently keep these local.
        for cmd in [
            "go build -o app .",
            "go build",
            "go build main.go",
            "go test ./...",
            "go vet ./...",
        ] {
            if !cfg!(unix) && cmd.starts_with("go build") {
                continue;
            }
            let c = classify_command(cmd);
            assert!(
                c.confidence > 0.85,
                "{cmd} scored {} which does not clear the 0.85 threshold",
                c.confidence
            );
        }
    }

    #[test]
    fn go_test_is_a_test_command() {
        // Drives cache affinity, the test-slot bucket, and the test timeout.
        assert!(CompilationKind::GoTest.is_test_command());
        assert!(!CompilationKind::GoBuild.is_test_command());
        assert!(!CompilationKind::GoVet.is_test_command());
    }

    #[test]
    fn go_build_explicit_outputs_share_one_literal_contract() {
        for (command, path, option_index) in [
            ("go build -o bin/app ./cmd/app", "bin/app", 2),
            ("go build -o=bin/app ./cmd/app", "bin/app", 2),
            ("go build -o='bin/my app' ./cmd/app", "bin/my app", 2),
            ("go build '-o=bin/app' main.go", "bin/app", 2),
            (
                "go build -trimpath -p=2 -o './products/app [dev]*?' .",
                "./products/app [dev]*?",
                4,
            ),
            ("go build -ldflags '-s -w' -o app", "app", 4),
            ("go build -ldflags '-s -X main.version=v2' -o app", "app", 4),
            ("go build '-buildmode=pie' -o app .", "app", 3),
            ("go build -tags -o -o app .", "app", 4),
            ("env GOFLAGS= go build -o app .", "app", 2),
        ] {
            let selection = go_build_output(command).unwrap_or_else(|| panic!("{command}"));
            assert_eq!(selection.path, path, "{command}");
            assert_eq!(selection.option_index, option_index, "{command}");
            assert_eq!(
                go_build_invocation(command).unwrap().output,
                Some(selection),
                "{command}"
            );
            assert_eq!(
                kind_of(command),
                cfg!(unix).then_some(CompilationKind::GoBuild),
                "{command}"
            );
        }
    }

    #[test]
    fn go_build_implicit_candidates_preserve_package_selection_arguments() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("go build", &[], &[]),
            ("go build .", &[], &["."]),
            ("go build ./...", &[], &["./..."]),
            ("go build main.go", &[], &["main.go"]),
            ("go build helper.go main.go", &[], &["helper.go", "main.go"]),
            (
                "go build ./cmd/app ./cmd/app",
                &[],
                &["./cmd/app", "./cmd/app"],
            ),
            ("go build './cmd/my tool'", &[], &["./cmd/my tool"]),
            (
                "env GOFLAGS= go build -tags 'debug e2e' -mod readonly -trimpath -ldflags '-s -X main.version=v2' ./cmd/app",
                &[
                    "-tags",
                    "debug e2e",
                    "-mod",
                    "readonly",
                    "-trimpath",
                    "-ldflags",
                    "-s -X main.version=v2",
                ],
                &["./cmd/app"],
            ),
            (
                "go build -buildmode=pie -compiler gc -p=2 -race=false .",
                &["-buildmode=pie", "-compiler", "gc", "-p=2", "-race=false"],
                &["."],
            ),
            ("go build -tags -o app .", &["-tags", "-o"], &["app", "."]),
        ];
        for &(command, flags, packages) in cases {
            let invocation = go_build_invocation(command).unwrap_or_else(|| panic!("{command}"));
            assert_eq!(invocation.output, None, "{command}");
            assert_eq!(invocation.build_flags, flags, "{command}");
            assert_eq!(invocation.packages, packages, "{command}");
            // Candidate classification does not invent a static output. The
            // execution preflight must still prove exactly one main package.
            assert!(go_build_output(command).is_none(), "{command}");
            assert_eq!(
                kind_of(command),
                cfg!(unix).then_some(CompilationKind::GoBuild),
                "{command}"
            );
        }
    }

    #[test]
    fn go_build_invocation_removes_only_the_actual_output_option() {
        let invocation = go_build_invocation(
            "go build -tags -o -o bin/app -trimpath -ldflags '-X main.version=-o' .",
        )
        .unwrap();
        assert_eq!(
            invocation.output,
            Some(GoBuildOutput {
                path: "bin/app".to_owned(),
                option_index: 4,
            })
        );
        assert_eq!(
            invocation.build_flags,
            ["-tags", "-o", "-trimpath", "-ldflags", "-X main.version=-o"]
        );
        assert_eq!(invocation.packages, ["."]);

        let invocation =
            go_build_invocation("go build -o=bin/app -tags=release -p 2 main.go").unwrap();
        assert_eq!(invocation.build_flags, ["-tags=release", "-p", "2"]);
        assert_eq!(invocation.packages, ["main.go"]);
        assert_eq!(invocation.output.unwrap().option_index, 2);
    }

    #[test]
    fn go_compile_only_tests_have_one_explicit_output() {
        for (command, path, option_index) in [
            ("go test -c -o app.test", "app.test", 3),
            ("go test -c=true -o=bin/app.test ./pkg", "bin/app.test", 3),
            ("go test '-c=true' '-o=app test' ./pkg", "app test", 3),
            ("go test ./pkg -c -o app.test", "app.test", 4),
            ("go test -o app.test ./pkg -c=true", "app.test", 2),
            (
                "go test -c -trimpath -p=2 -o './products/test [dev]*?' .",
                "./products/test [dev]*?",
                5,
            ),
            (
                "env GOFLAGS= go test -c -ldflags '-s -w' -o app.test .",
                "app.test",
                5,
            ),
            ("go test -c -o app.test main.go main_test.go", "app.test", 3),
        ] {
            let invocation = go_test_invocation(command).unwrap_or_else(|| panic!("{command}"));
            let output = invocation.output.unwrap();
            assert_eq!(output.path, path, "{command}");
            assert_eq!(output.option_index, option_index, "{command}");
            assert_eq!(
                kind_of(command),
                cfg!(unix).then_some(CompilationKind::GoTest),
                "{command}"
            );
        }
    }

    #[test]
    fn go_compile_only_tests_can_discover_their_default_executable() {
        for command in [
            "go test -c",
            "go test -c ./pkg",
            "go test -c=true ./pkg",
            "go test '-c=true' ./pkg",
            "go test ./pkg -c -trimpath",
            "go test -c -tags=e2e ./pkg",
            "go test -c value.go value_test.go",
            "env GOFLAGS= go test -c -ldflags '-s -w' ./...",
        ] {
            let invocation = go_test_invocation(command).unwrap_or_else(|| panic!("{command}"));
            assert!(invocation.output.is_none(), "{command}");
            assert_eq!(
                kind_of(command),
                cfg!(unix).then_some(CompilationKind::GoTest),
                "{command}"
            );
        }
        // A flag-looking build-option value is not an explicit output. The
        // real -c still authorizes discovery, which must validate the packages.
        let invocation = go_test_invocation("go test -tags -o -c ./pkg").unwrap();
        assert!(invocation.output.is_none());
        assert_eq!(invocation.build_flags, ["-tags", "-o"]);
        assert_eq!(invocation.packages, ["./pkg"]);
    }

    #[test]
    fn go_test_discovery_preserves_build_flags_and_contiguous_packages() {
        let invocation = go_test_invocation(
            "go test -tags 'debug e2e' -c ./pkg/first ./pkg/second -trimpath -o bin/tests -p=2 -ldflags '-s -X main.version=v2'",
        )
        .unwrap();
        assert_eq!(invocation.output.as_ref().unwrap().path, "bin/tests");
        assert_eq!(invocation.output.as_ref().unwrap().option_index, 8);
        assert_eq!(
            invocation.build_flags,
            [
                "-tags",
                "debug e2e",
                "-trimpath",
                "-p=2",
                "-ldflags",
                "-s -X main.version=v2",
            ]
        );
        assert_eq!(invocation.packages, ["./pkg/first", "./pkg/second"]);

        let invocation = go_test_invocation(
            "go test -c -buildmode=pie -compiler gc -race=false -mod readonly -cover -coverpkg ./pkg -covermode atomic -o=test.bin",
        )
        .unwrap();
        assert_eq!(
            invocation.build_flags,
            [
                "-buildmode=pie",
                "-compiler",
                "gc",
                "-race=false",
                "-mod",
                "readonly",
                "-cover",
                "-coverpkg",
                "./pkg",
                "-covermode",
                "atomic",
            ]
        );
        assert!(invocation.packages.is_empty());

        // A positional word after flags following the package list is a test
        // argument, not another package; discovery cannot silently change it.
        assert!(go_test_invocation("go test -c -o app.test ./one -race ./two").is_none());
    }

    #[test]
    fn go_test_flag_values_cannot_authorize_compile_only_output() {
        for command in [
            "go test -tags -c -o app.test ./pkg",
            "go test -ldflags '-X main.version=-c' -o app.test ./pkg",
            "go test -run -c -o app.test ./pkg",
            "go test -c -run -o app.test ./pkg",
            "go test -c -o app.test -args -c",
            "go test -c -o app.test -- -c",
        ] {
            assert!(go_test_invocation(command).is_none(), "{command}");
            assert_eq!(kind_of(command), None, "{command}");
        }
        let invocation = go_test_invocation("go test -tags -o -c -o app.test ./pkg").unwrap();
        assert_eq!(invocation.output.as_ref().unwrap().option_index, 5);
        assert_eq!(invocation.output.as_ref().unwrap().path, "app.test");
        assert_eq!(invocation.build_flags, ["-tags", "-o"]);
        assert_eq!(invocation.packages, ["./pkg"]);
    }

    #[test]
    fn go_compile_only_tests_decline_other_output_or_execution_contracts() {
        for command in [
            "go test -o app.test",
            "go test -c=false -o app.test",
            "go test -c=true -c=false -o app.test",
            "go test -c -c -o app.test",
            "go test -c=1 -o app.test",
            "go test -c -o",
            "go test -c -o=",
            "go test -c -o ''",
            "go test -c -o /tmp/app.test",
            "go test -c -o ../app.test",
            "go test -c -o bin/../app.test",
            "go test -c -o .",
            "go test -c -o bin/",
            "go test -c -o bin/.",
            "go test -c -o -",
            "go test -c -o one -o two",
            "go test -c -n -o app.test",
            "go test -c -work -o app.test",
            "go test -c -buildmode=c-archive -o app.test",
            "go test -c -buildmode=c-shared -o app.test",
            "go test -c -buildmode=plugin -o app.test",
            "go test -c -compiler gccgo -o app.test",
            "go test -c -toolexec wrapper -o app.test",
            "go test -c -overlay overlay.json -o app.test",
            "go test -c -modfile other.mod -o app.test",
            "go test -c -mod=mod -o app.test",
            "go test -c -gcflags '-cpuprofile=compiler.out' -o app.test",
            "go test -c -asmflags '-debug' -o app.test",
            "go test -c -ldflags '-tmpdir=products' -o app.test",
            "go test -c -tags= -o app.test",
            "go test -c -o $OUTPUT ./pkg",
            "go test -c -o app* ./pkg",
            "go test -c -o app.test *.go",
            "go test -c -o app.test ./pkg/{first,second}",
            "go test -c -o 'app\nnext' ./pkg",
            "go test -c -o app.test 'unterminated",
        ] {
            assert!(go_test_invocation(command).is_none(), "{command}");
            assert_eq!(kind_of(command), None, "{command}");
        }
        for flag in [
            "-exec=sudo",
            "-coverprofile=coverage.out",
            "-cpuprofile=cpu.out",
            "-memprofile=mem.out",
            "-blockprofile=block.out",
            "-mutexprofile=mutex.out",
            "-trace=trace.out",
            "-outputdir=profiles",
            "-fuzz=FuzzParser",
            "-test.fuzzcachedir=corpus",
            "-test.gocoverdir=coverage",
            "-test.testlogfile=test.log",
            "-artifacts",
            "-args",
            "-run=TestParser",
            "-unknown",
        ] {
            let command = format!("go test -c -o app.test ./pkg {flag}");
            assert!(go_test_invocation(&command).is_none(), "{command}");
            assert_eq!(kind_of(&command), None, "{command}");
        }
        for command in [
            "go test -c -o app.test ./pkg; touch marker",
            "go test -c -o app.test ./pkg > output.log",
            "go test -c -o app.test ./pkg && echo complete",
        ] {
            assert!(go_test_invocation(command).is_none(), "{command}");
        }
        assert!(go_test_invocation(&format!("go test -c -o {}", "x".repeat(65_536))).is_none());
        assert!(
            go_test_invocation(&format!(
                "go test -c -o app.test {}",
                "main.go ".repeat(4093)
            ))
            .is_none()
        );
    }

    // --- Go: forms that MUST stay local (would otherwise lose artifacts) ---

    #[test]
    fn go_build_ambiguous_and_extra_outputs_stay_local() {
        for command in [
            "go build -o",
            "go build -o /tmp/app .",
            "go build -o ../app .",
            "go build -o . .",
            "go build -o bin/ .",
            "go build -o bin/. .",
            "go build -o - .",
            "go build -o one -o two .",
            "go build -n -o app .",
            "go build -n=true -o app .",
            "go build -buildmode=c-shared -o app .",
            "go build -buildmode=c-archive -o app .",
            "go build -buildmode=plugin -o app .",
            "go build -toolexec wrapper -o app .",
            "go build -o $OUTPUT .",
            "go build -o app* .",
            "go build . -o app",
            "go build -overlay overlay.json -o app .",
            "go build -mod=mod -o app .",
            "go build -ldflags '-cpuprofile=cpu.out' -o app .",
            "go build -ldflags '-s -w -tmpdir=products' -o app .",
            "go build -gcflags '-cpuprofile=cpu.out' -o app .",
            "go build -asmflags '-debug' -o app .",
        ] {
            assert!(go_build_invocation(command).is_none(), "{command}");
            assert!(go_build_output(command).is_none(), "{command}");
            assert_eq!(kind_of(command), None, "{command}");
        }
    }

    #[test]
    fn go_build_implicit_discovery_does_not_broaden_flag_or_shell_semantics() {
        for command in [
            "go build -n .",
            "go build -n=false .",
            "go build -work .",
            "go build -buildmode=c-shared .",
            "go build -buildmode=c-archive .",
            "go build -buildmode=plugin .",
            "go build -buildmode=archive .",
            "go build -buildmode=shared .",
            "go build -compiler gccgo .",
            "go build -toolexec wrapper .",
            "go build -overlay overlay.json .",
            "go build -mod=mod .",
            "go build -modfile other.mod .",
            "go build -ldflags '-cpuprofile=cpu.out' .",
            "go build -gcflags '-cpuprofile=cpu.out' .",
            "go build -asmflags '-debug' .",
            "go build -tags",
            "go build -tags= .",
            "go build . -tags e2e",
            "go build main.go -race",
            "go build -- .",
            "go build $PACKAGE",
            "go build *.go",
            "go build ./cmd/{first,second}",
            "go build ./cmd/app; touch marker",
            "go build ./cmd/app > output.log",
            "go build 'main\nnext.go'",
            "go build -o 'app\nnext' .",
        ] {
            assert!(go_build_invocation(command).is_none(), "{command}");
        }
        assert!(go_build_invocation(&format!("go build -o {} .", "x".repeat(65_536))).is_none());
        assert!(go_build_invocation(&format!("go build {}", "main.go ".repeat(4095))).is_none());
    }

    #[test]
    fn go_coverage_tests_plan_one_report_and_preserve_argument_values() {
        for command in [
            "go test -coverprofile=coverage.out ./...",
            "go test -coverprofile='target/coverage [part]*.out' ./...",
            "go test -coverprofile 'reports/coverage file.out' -race -count=1 ./...",
            "go test ./pkg ./other -coverprofile coverage.out -run TestSelected",
            "go test -coverprofile coverage.out -run '-cpuprofile=not-an-output' ./pkg",
            "env GOFLAGS= go test -coverprofile coverage.out",
        ] {
            let invocation = go_coverage_invocation(command).expect(command);
            assert!(!invocation.output.path.is_empty());
            assert_eq!(
                kind_of(command),
                cfg!(unix).then_some(CompilationKind::GoTest),
                "{command}"
            );
            assert!(
                go_test_invocation(command).is_none(),
                "coverage must run tests"
            );
        }
        let invocation = go_coverage_invocation(
            "go test -tags -run ./first ./second -coverprofile=coverage.out -count 2",
        )
        .unwrap();
        assert_eq!(invocation.packages, ["./first", "./second"]);
        assert_eq!(invocation.test_flags, ["-tags", "-run", "-count", "2"]);
        assert_eq!(invocation.output.path, "coverage.out");
        for command in [
            "go test -coverprofile=coverage.out -c",
            "go test -coverprofile=coverage.out -o test.bin",
            "go test -coverprofile=coverage.out -coverprofile second.out",
            "go test -coverprofile ../coverage.out",
            "go test -coverprofile /tmp/coverage.out",
            "go test -coverprofile reports/../coverage.out",
            "go test -coverprofile reports/",
            "go test -coverprofile ''",
            "go test -coverprofile",
            "go test -coverprofile=coverage.out -outputdir reports",
            "go test -coverprofile=coverage.out -cpuprofile=cpu.out",
            "go test -coverprofile=coverage.out -exec wrapper",
            "go test -coverprofile=coverage.out -fuzz FuzzInput",
            "go test -coverprofile=coverage.out ./first -run TestOne ./second",
            "go test -coverprofile=coverage.out -args -custom",
            "go test -coverprofile=$OUTPUT",
            "go test -coverprofile=\"reports/$OUTPUT\" ./...",
            "go test -coverprofile=reports/*.out ./...",
            "go test -coverprofile='reports/'*.out ./...",
            "go test -coverprofile=coverage.out *.go",
            "go test -coverprofile=coverage.out < diagnostics",
        ] {
            assert!(go_coverage_invocation(command).is_none(), "{command}");
            assert_eq!(kind_of(command), None, "{command}");
        }
        assert!(go_coverage_invocation("go test -run -coverprofile ./pkg").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn go_coverage_redirects_are_consumed_by_the_caller_shell() {
        let command = "go test -coverprofile=coverage.out > diagnostics";
        // The exact-output planner accepts argv, not shell structure. The hook
        // nevertheless supports an output redirect by leaving it outside the
        // `rch exec` argv, where the caller's shell applies it to the stream.
        assert!(go_coverage_invocation(command).is_none());
        let classification = classify_command(command);
        assert_eq!(classification.kind, Some(CompilationKind::GoTest));
        assert_eq!(classification.command_prefix.as_deref(), Some(""));
        assert_eq!(classification.extracted_command.as_deref(), Some(command));
        assert_eq!(
            classify_command_detailed(command).classification,
            classification
        );
        let rewritten = format!(
            "{}rch exec -- {}",
            classification.command_prefix.as_deref().unwrap(),
            classification.extracted_command.as_deref().unwrap()
        );

        // Observe the real shell boundary rather than treating `>` as a Go
        // argument. This function records argv only; compiler/report behavior
        // is covered separately by the generated-execution tests.
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "rch() {{ printf '%s\\000' \"$@\" > argv; printf 'test diagnostics\\n'; }}\n{rewritten}"
            ))
            .current_dir(directory.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
        assert_eq!(
            std::fs::read(directory.path().join("diagnostics")).unwrap(),
            b"test diagnostics\n"
        );
        let argv = std::fs::read(directory.path().join("argv")).unwrap();
        assert_eq!(argv, b"exec\0--\0go\0test\0-coverprofile=coverage.out\0");
        let inner = shell_words::join(
            std::str::from_utf8(&argv)
                .unwrap()
                .split_terminator('\0')
                .skip(2),
        );
        let invocation = go_coverage_invocation(&inner).unwrap();
        assert_eq!(invocation.output.path, "coverage.out");
    }

    #[test]
    fn go_test_binary_profile_and_exec_outputs_stay_local() {
        for command in [
            "go test -exec sudo ./pkg",
            "go test '-exec=sudo' ./pkg",
            "go test -o test.bin ./pkg",
            "go test -o=test.bin ./pkg",
            "go test '-o=test binary' ./pkg",
            "go test -cpuprofile cpu.out ./pkg",
            "go test -memprofile=mem.out ./pkg",
            "go test -blockprofile=block.out ./pkg",
            "go test -mutexprofile=mutex.out ./pkg",
            "go test -trace trace.out ./pkg",
            "go test ./pkg -args -test.cpuprofile=cpu.out",
            "go test ./pkg '-test.coverprofile=coverage.out'",
            "go test -outputdir profiles ./pkg",
            "go test -fuzz=FuzzParser ./pkg",
            "go test ./pkg -args -test.fuzz FuzzParser",
            "go test ./pkg -args -test.fuzzcachedir=fuzz-corpus",
            "go test ./pkg -args -test.gocoverdir=coverage",
            "go test ./pkg -args '-test.testlogfile=test log'",
        ] {
            assert_eq!(kind_of(command), None, "{command}");
        }
        assert_eq!(kind_of("go test c o exec"), Some(CompilationKind::GoTest));
    }

    #[test]
    fn go_state_mutating_subcommands_are_never_intercepted() {
        for cmd in [
            "go get github.com/foo/bar",
            "go mod tidy",
            "go mod download",
            "go install ./cmd/tool",
            "go run main.go",
            "go generate ./...",
            "go fmt ./...",
            "go clean -cache",
            "go work sync",
            "go env GOPATH",
            "go version",
            "go list ./...",
            "go tool pprof",
        ] {
            assert_eq!(kind_of(cmd), None, "{cmd} must never be intercepted");
        }
    }

    #[test]
    fn go_prefixed_binaries_are_not_matched() {
        // Keyword matching is whole-word, so these must not be treated as `go`.
        assert_eq!(kind_of("gofmt -l ."), None);
        assert_eq!(kind_of("golangci-lint run"), None);
    }

    // --- TypeScript ---

    #[test]
    fn tsc_noemit_is_classified() {
        assert_eq!(kind_of("tsc --noEmit"), Some(CompilationKind::Tsc));
        assert_eq!(kind_of("npx tsc --noEmit"), Some(CompilationKind::Tsc));
        // Observed in the wild.
        assert_eq!(
            kind_of("npx tsc --noEmit --incremental false"),
            Some(CompilationKind::Tsc)
        );
        // tsc flags are case-insensitive.
        assert_eq!(kind_of("tsc --noemit"), Some(CompilationKind::Tsc));
    }

    #[test]
    fn emitting_tsc_stays_local() {
        // Without --noEmit, tsc writes .js/.d.ts into the local tree. Tsc is
        // stream-only, so offloading it would silently produce no output.
        assert_eq!(kind_of("tsc"), None);
        assert_eq!(kind_of("tsc -p tsconfig.json"), None);
        assert_eq!(kind_of("npx tsc --outDir dist"), None);
        for command in [
            "tsc --noEmit false",
            "npx tsc --noEmit true --noEmit false",
            "tsc --NOEMIT FALSE",
            "tsc --noEmit --incremental",
            "tsc --noEmit --incremental true",
            "tsc --noEmit --composite true",
            "tsc --noEmit --build",
            "tsc --noEmit -b",
            "tsc --noEmit --init",
            "tsc --noEmit --generateCpuProfile profile.cpuprofile",
            "tsc --noEmit --generateTrace trace",
            "tsc --noEmit @response.args",
            "tsc --project --noEmit --incremental false",
            "tsc --outDir --noEmit --incremental false input.ts",
        ] {
            assert_eq!(kind_of(command), None, "{command}");
        }
    }

    #[test]
    fn tsc_watch_is_not_intercepted() {
        assert_eq!(kind_of("tsc --noEmit --watch"), None);
        assert_eq!(kind_of("tsc --noEmit -w"), None);
        assert_eq!(kind_of("tsc --noEmit --WATCH"), None);
        assert_eq!(kind_of("tsc --noEmit -W"), None);
        assert_eq!(
            kind_of("tsc --noEmit --watchFile dynamicPriorityPolling"),
            None
        );
    }

    #[test]
    fn tsc_invocation_preserves_literal_arguments_and_requires_no_buildinfo() {
        assert_eq!(
            tsc_invocation(
                "tsc --noEmit --incremental false --composite false --project 'config with spaces.json' --pretty false"
            ),
            Some(Vec::from(
                [
                    "--noEmit",
                    "--incremental",
                    "false",
                    "--composite",
                    "false",
                    "--project",
                    "config with spaces.json",
                    "--pretty",
                    "false",
                ]
                .map(str::to_owned)
            ))
        );
        assert_eq!(
            tsc_invocation(
                "'tsc' '--NOEMIT' '--incremental' 'false' '--composite' 'false' 'literal $value; file.ts'"
            ),
            Some(Vec::from(
                [
                    "--NOEMIT",
                    "--incremental",
                    "false",
                    "--composite",
                    "false",
                    "literal $value; file.ts"
                ]
                .map(str::to_owned)
            ))
        );
        for command in [
            "tsc --noEmit",
            "tsc --noEmit --incremental false",
            "tsc --noEmit --composite false",
            "npx tsc --noEmit --incremental false --composite false",
            "env tsc --noEmit --incremental false --composite false",
            "env -i tsc --noEmit --incremental false --composite false",
            "NODE_OPTIONS= tsc --noEmit --incremental false --composite false",
            "PATH=/caller/bin tsc --noEmit --incremental false --composite false",
            "nice tsc --noEmit --incremental false --composite false",
            "./tsc --noEmit --incremental false --composite false",
            "tsc --noEmit --incremental true --incremental false --composite false",
            "tsc --noEmit false --incremental false --composite false",
            "tsc --noEmit --incremental false --composite true",
            "tsc --noEmit --incremental false --composite true --composite false",
            "tsc --noEmit --incremental false --composite false --project $CONFIG",
            "tsc --noEmit --incremental false --composite false && echo completed",
            "tsc --noEmit --incremental false --composite false; echo completed",
            "tsc --noEmit --incremental false --composite false @response.args",
            "tsc --noEmit --incremental false --composite false --future-output-mode file",
        ] {
            assert!(tsc_invocation(command).is_none(), "{command}");
        }
        let maximum = format!(
            "tsc --noEmit --incremental false --composite false {}",
            std::iter::repeat_n("input.ts", 251)
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(tsc_invocation(&maximum).unwrap().len(), 256);
        let too_many = format!("{maximum} input.ts");
        assert!(tsc_invocation(&too_many).is_none());
    }

    #[test]
    fn tsc_trivial_forms_are_not_intercepted() {
        assert_eq!(kind_of("tsc --version"), None);
        assert_eq!(kind_of("tsc --init"), None);
    }

    #[test]
    fn npx_non_tsc_is_not_intercepted() {
        // "npx" is a compilation keyword only so `npx tsc` reaches classify_full;
        // every other npx invocation must fall through.
        assert_eq!(kind_of("npx jest"), None);
        assert_eq!(kind_of("npx prettier --write ."), None);
    }

    // --- command_base drives the execution allowlist ---

    #[test]
    fn command_base_is_allowlisted() {
        use crate::types::ExecutionConfig;
        let exec = ExecutionConfig::default();
        for kind in [
            CompilationKind::GoBuild,
            CompilationKind::GoTest,
            CompilationKind::GoVet,
            CompilationKind::Tsc,
        ] {
            let base = kind.command_base();
            assert!(
                exec.is_allowed(base),
                "{base} missing from the execution allowlist — the hook would fail \
                 open to LOCAL execution, silently losing offload"
            );
        }
        assert_eq!(CompilationKind::GoBuild.command_base(), "go");
        assert_eq!(CompilationKind::Tsc.command_base(), "tsc");
    }
}
