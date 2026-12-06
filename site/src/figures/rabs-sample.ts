/**
 * The compiles the two RABS figures put through RABS's real code (engine/pkg/rabs: rabs-key and rabs-protocol
 * compiled to WebAssembly). The base is itoa 1.0.15's `cargo check` as rabs-key's own tests write it
 * (rabs-key/src/live_dependency.rs): the same crate, paths, flags and environment. File contents are short excerpts
 * of the published crate and the toolchain's bytes are stand-ins, so the keys are real for these inputs only.
 *
 * Each preset says what the page will say about it (`expect`); build time and src/engine.test.ts check that RABS
 * still answers that way.
 */
import init, { rabs_plan, rabs_why_miss } from "../../engine/pkg/rabs.js";

export type Env = [name: string, value: string][];
export interface Request {
  argv: string[];
  cwd: string;
  env: Env;
  host?: string;
  files?: { path: string; text: string }[];
  toolchain?: { verbose_version: string };
}

const HOME = "/home/agent";
const REGISTRY = `${HOME}/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f`;
export const PACKAGE = `${REGISTRY}/itoa-1.0.15`;
const GIT = `${HOME}/.cargo/git/checkouts/itoa-f00dcafe/0123456`;
const OUT = "/work/app/target/debug/deps";
const rustc = (toolchain: string) => `${HOME}/.rustup/toolchains/${toolchain}-x86_64-unknown-linux-gnu/bin/rustc`;
/** `rustc -vV`: the repository's pinned nightly (rust-toolchain.toml), and a later one. */
const vv = (short: string, date: string, full: string) =>
  `rustc 1.100.0-nightly (${short} ${date})\nbinary: rustc\ncommit-hash: ${full}\ncommit-date: ${date}\nhost: x86_64-unknown-linux-gnu\nrelease: 1.100.0-nightly\nLLVM version: 23.1.0`;
const PINNED = { verbose_version: vv("908501772", "2026-08-30", "90850177249efe0321573c569aec5d12b257f8d6") };
const LATER = { verbose_version: vv("4c2e8b1f0", "2026-09-04", "4c2e8b1f0a7d3e65b9c1f2a8d4e6b0c3a5f7e9d1") };

/** One rustc call as Cargo makes it, in Cargo's argument order. */
function argv(o: { compiler?: string; crate?: string; src?: string; edition?: string; emit?: string; cfg?: string[]; meta?: string; out?: string; externs?: string[]; cap?: boolean; rustflags?: string[] } = {}) {
  const out = o.out ?? OUT;
  const meta = o.meta ?? "c2b2f4e1a6d0b3c9";
  return [
    o.compiler ?? rustc("nightly-2026-08-31"),
    "--crate-name", o.crate ?? "itoa",
    `--edition=${o.edition ?? "2018"}`,
    o.src ?? `${PACKAGE}/src/lib.rs`,
    "--error-format=json",
    "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
    "--crate-type", "lib",
    `--emit=${o.emit ?? "dep-info,metadata"}`,
    "-C", "embed-bitcode=no",
    "-C", "debuginfo=2",
    ...(o.cfg ?? []).flatMap((c) => ["--cfg", c]),
    "-C", `metadata=${meta}`,
    "-C", `extra-filename=-${meta}`,
    "--out-dir", out,
    "-L", `dependency=${out}`,
    ...(o.externs ?? []).flatMap((e) => ["--extern", e]),
    ...(o.cap === false ? [] : ["--cap-lints", "allow"]),
    ...(o.rustflags ?? []),
  ];
}

/** What Cargo hands rustc for one package; `CARGO_MAKEFLAGS` and `SSH_AUTH_SOCK` are there as in rabs-key's tests. */
function env(pkg: { dir: string; name: string; version: string }, extra: Env = []): Env {
  const base: Env = [
    ["HOME", HOME],
    ["PATH", "/usr/bin:/bin"],
    ["CARGO", `${HOME}/.cargo/bin/cargo`],
    ["CARGO_MANIFEST_DIR", pkg.dir],
    ["CARGO_PKG_NAME", pkg.name],
    ["CARGO_PKG_VERSION", pkg.version],
    ["CARGO_CRATE_NAME", pkg.name.replaceAll("-", "_")],
    ["CARGO_MAKEFLAGS", "-j --jobserver-fds=3,4"],
    ["TERM", "xterm-256color"],
    ["SSH_AUTH_SOCK", "/tmp/ssh-JX3d/agent.1931"],
  ];
  const names = new Set(extra.map(([k]) => k));
  return [...base.filter(([k]) => !names.has(k)), ...extra];
}
const ITOA = { dir: PACKAGE, name: "itoa", version: "1.0.15" };

/** Short excerpts of the published files, for the source component of the key. */
const FILES = [
  { path: "Cargo.toml", text: '[package]\nedition = "2018"\nrust-version = "1.36"\nname = "itoa"\nversion = "1.0.15"\n' },
  {
    path: "src/lib.rs",
    text: '#![doc(html_root_url = "https://docs.rs/itoa/1.0.15")]\n#![no_std]\n\nmod udiv128;\n\nuse core::mem::MaybeUninit;\n\npub struct Buffer {\n    bytes: [MaybeUninit<u8>; i128::MAX_STR_LEN],\n}\n',
  },
  { path: "src/udiv128.rs", text: "/// Multiply unsigned 128 bit integers, return upper 128 bits of the result\n#[inline]\nfn u128_mulhi(x: u128, y: u128) -> u128 {\n" },
];

/** `cargo check` compiling the dependency itoa: the base of both figures. */
export const CHECK: Request = { argv: argv(), cwd: PACKAGE, env: env(ITOA), files: FILES, toolchain: PINNED };

/* ---------- Change one thing: rabs_why_miss ---------- */
export interface WhyPreset {
  id: string;
  label: string;
  sub: string;
  /** Cause codes RABS must report; none means a hit. */
  expect: string[];
  /** One line on why, in the page's words. */
  why: string;
  requested: Request;
}

export const WHY: WhyPreset[] = [
  {
    id: "worktree",
    label: "Another worktree",
    sub: "a second agent's target dir",
    expect: [],
    why: "Output directories are mapped to /__rabs/out before hashing, so where the target directory lives doesn't matter.",
    requested: { ...CHECK, argv: argv({ out: "/work/app-2/target/debug/deps" }) },
  },
  {
    id: "session",
    label: "Another agent's session",
    sub: "SSH_AUTH_SOCK, TMUX, TERM_PROGRAM",
    expect: [],
    why: "Session variables that itoa's source never names stay out of the key. Names the compiler reads, such as TERM, stay in.",
    requested: {
      ...CHECK,
      env: env(ITOA, [
        ["SSH_AUTH_SOCK", "/tmp/ssh-q4Xk/agent.2817"],
        ["TMUX", "/tmp/tmux-1000/default,4242,3"],
        ["TMUX_PANE", "%7"],
        ["TERM_PROGRAM", "WezTerm"],
      ]),
    },
  },
  {
    id: "byte",
    label: "Edit one byte",
    sub: "i128 → u128 in src/lib.rs",
    expect: ["source-changed"],
    why: "Every file in the package is hashed by content, so one byte gives src/lib.rs a new digest.",
    requested: { ...CHECK, files: FILES.map((f) => (f.path === "src/lib.rs" ? { ...f, text: f.text.replace("i128::", "u128::") } : f)) },
  },
  {
    id: "feature",
    label: "Turn on a feature",
    sub: '--cfg feature="std"',
    expect: ["invocation-changed", "output-declarations-changed"],
    why: "A feature adds a --cfg, and Cargo's new metadata hash renames the outputs: two components, both named.",
    requested: { ...CHECK, argv: argv({ cfg: ['feature="std"'], meta: "9e31f0d2c4a8b6e1" }) },
  },
  {
    id: "nightly",
    label: "A newer nightly",
    sub: "nightly-2026-09-05",
    expect: ["toolchain-changed"],
    why: "The toolchain is keyed by what the compiler is, its rustc -vV and its bytes, not by where it is installed.",
    requested: { ...CHECK, argv: [rustc("nightly-2026-09-05"), ...argv().slice(1)], toolchain: LATER },
  },
  {
    id: "rustflags",
    label: "Add RUSTFLAGS",
    sub: "-Ctarget-cpu=x86-64-v3",
    expect: ["invocation-changed", "platform-changed"],
    why: "Cargo appends RUSTFLAGS to the call. A target CPU changes the flags and the output platform, so both are named.",
    requested: { ...CHECK, argv: argv({ rustflags: ["-Ctarget-cpu=x86-64-v3"] }), env: env(ITOA, [["RUSTFLAGS", "-Ctarget-cpu=x86-64-v3"]]) },
  },
  {
    id: "backtrace",
    label: "RUST_BACKTRACE=1",
    sub: "set in the agent's shell",
    expect: ["environment-changed"],
    why: "Variables starting RUST_ can change how rustc behaves, so RABS keys them by value.",
    requested: { ...CHECK, env: env(ITOA, [["RUST_BACKTRACE", "1"]]) },
  },
];
export const WHY_FIRST = "byte";

/* ---------- Would RABS take this compile: rabs_plan ---------- */
export interface PlanPreset {
  id: string;
  label: string;
  sub: string;
  /** What the agent ran. */
  ran: string;
  /** "served", or the typed code RABS must answer with. */
  expect: string;
  why: string;
  request: Request;
}

const SERDE = { dir: `${REGISTRY}/serde-1.0.219`, name: "serde", version: "1.0.219" };
const APP = { dir: "/work/app", name: "app", version: "0.1.0" };

export const PLAN: PlanPreset[] = [
  {
    id: "check",
    label: "A crates.io dependency",
    sub: "cargo check",
    ran: "cargo check",
    expect: "served",
    why: "A registry dependency's metadata and dep-info: the class RABS keys, verifies and serves.",
    request: CHECK,
  },
  {
    id: "build",
    label: "The same dependency",
    sub: "cargo build",
    ran: "cargo build",
    expect: "LIVE_DEP_CODEGEN_READ_CLOSURE",
    why: "It plans like the check, but codegen can read files that rustc's dep-info never reports, such as an assembler .incbin. Without a sandbox to close those reads, RABS serves only metadata and dep-info, and rustc builds this call.",
    request: { ...CHECK, argv: argv({ emit: "dep-info,metadata,link" }) },
  },
  {
    id: "git",
    label: "A git dependency",
    sub: "cargo check",
    ran: "cargo check",
    expect: "served",
    why: "A git checkout is keyed by its complete tree, dirty and untracked files included, under a path of its own.",
    request: { ...CHECK, argv: argv().map((a) => a.replace(PACKAGE, GIT)), cwd: GIT, env: env({ ...ITOA, dir: GIT }) },
  },
  {
    id: "own",
    label: "Your own crate",
    sub: "CARGO_PRIMARY_PACKAGE=1",
    ran: "cargo check",
    expect: "LIVE_DEP_REFUSED_ENV",
    why: "The crate an agent is editing changes with every save. RABS caches the dependencies under it.",
    request: {
      argv: argv({ crate: "app", edition: "2021", src: "/work/app/src/lib.rs", meta: "8d1f0c3a5e7b9264", externs: [`itoa=${OUT}/libitoa-c2b2f4e1a6d0b3c9.rmeta`], cap: false }),
      cwd: APP.dir,
      env: env(APP, [["CARGO_PRIMARY_PACKAGE", "1"]]),
      toolchain: PINNED,
    },
  },
  {
    id: "macro",
    label: "A crate using a proc macro",
    sub: "serde with derive",
    ran: "cargo check",
    expect: "LIVE_DEP_PROC_MACRO",
    why: "A procedural macro is a program run inside the compiler, and it can read files nothing tracks.",
    request: {
      argv: argv({ crate: "serde", src: `${SERDE.dir}/src/lib.rs`, cfg: ['feature="derive"', 'feature="serde_derive"', 'feature="std"'], meta: "41c7a0e9b2d35f86", externs: [`serde_derive=${OUT}/libserde_derive-a3e6f21c0b9d4875.so`] }),
      cwd: SERDE.dir,
      env: env(SERDE),
      toolchain: PINNED,
    },
  },
  {
    id: "native",
    label: "target-cpu=native",
    sub: "RUSTFLAGS",
    ran: "RUSTFLAGS=-Ctarget-cpu=native cargo check",
    expect: "LIVE_DEP_NATIVE_CPU",
    why: "target-cpu=native names a different CPU on every machine, so the result has no single platform to be filed under.",
    request: { ...CHECK, argv: argv({ rustflags: ["-Ctarget-cpu=native"] }), env: env(ITOA, [["RUSTFLAGS", "-Ctarget-cpu=native"]]) },
  },
  {
    id: "preload",
    label: "LD_PRELOAD set",
    sub: "libfaketime",
    ran: "LD_PRELOAD=libfaketime.so.1 cargo check",
    expect: "LIVE_DEP_REFUSED_ENV",
    why: "A preloaded library runs inside the compiler and can change what it does.",
    request: { ...CHECK, env: env(ITOA, [["LD_PRELOAD", "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"]]) },
  },
];
export const PLAN_FIRST = "check";

/* ---------- What the engine answers ---------- */
export interface Digest {
  domain: string;
  hex: string;
}
export interface Key {
  action_key: Digest;
  key_epoch: number;
  action_class: string;
  components: (Digest & { name: string })[];
  env: { policy: string; keyed: Env; keyed_absent: string[] | null };
}
export interface Refusal {
  code: string;
  message: string;
}
export interface Planned {
  admitted: boolean;
  refusal: Refusal | null;
  invocation: {
    crate_name: string | null;
    crate_types: string[];
    edition: string | null;
    emit: string[];
    codegen: [string, string | null][];
    cfgs: string[];
    features: string[];
    externs: [string, string | null][];
    cap_lints: string | null;
    lib_search: string[];
    passthrough: string[];
    canonical_bytes: number;
    source: { path: string } | null;
  };
  plan: {
    source_kind: string;
    source_root: string;
    source_virtual_root: string;
    placements: [real: string, virtual: string][];
    outputs: { path: string; class: string; optional: boolean }[];
  } | null;
  serving: { ok: true } | { ok: false; refusal: Refusal } | null;
}
export interface Why {
  cached: Planned & { key?: Key };
  requested: Planned & { key?: Key };
  diff: { hit: boolean; why_miss: { reason_code: string; component: string }[]; causes: { code: string; explain: string }[] } | null;
}

/** The engine's calls; the wasm must be initialized first (`ready()` in a page, `initSync` in Bun). */
export const whyMiss = (p: WhyPreset): Why => JSON.parse(rabs_why_miss(JSON.stringify({ cached: CHECK, requested: p.requested })));
export const plan = (p: PlanPreset): Planned => JSON.parse(rabs_plan(JSON.stringify(p.request)));

/** What the page claims about a preset, checked against RABS's answer: "" when they agree. */
export function whyDisagrees(p: WhyPreset, r: Why) {
  const causes = r.diff?.causes.map((c) => c.code) ?? null;
  return causes && causes.join() === p.expect.join() && r.diff!.hit === (p.expect.length === 0) ? "" : `${p.id}: RABS now says ${causes ? causes.join(", ") || "hit" : "no key"}`;
}
export function planDisagrees(p: PlanPreset, r: Planned) {
  const got = !r.admitted ? r.refusal!.code : r.serving?.ok ? "served" : r.serving && !r.serving.ok ? r.serving.refusal.code : "?";
  return got === p.expect ? "" : `${p.id}: RABS now says ${got}`;
}

/** Loads rabs.wasm once, from the address build.ts gives it, for every RABS figure on the page. */
let loading: Promise<unknown> | undefined;
export function ready() {
  if (!loading) {
    const facts = JSON.parse(document.getElementById("facts")!.textContent!);
    loading = init({ module_or_path: facts.engine.packages.rabs.wasm });
  }
  return loading;
}

/* ---------- Shared bits of markup ---------- */
export const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
/** Long machine paths, shortened for reading. */
export const short = (s: string) =>
  s
    .replaceAll(`${REGISTRY}/`, "~/.cargo/registry/src/…/")
    .replaceAll(`${HOME}/.rustup/toolchains/`, "~/.rustup/toolchains/")
    .replaceAll(`${HOME}/`, "~/");
