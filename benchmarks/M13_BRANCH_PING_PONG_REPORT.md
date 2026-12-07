# RABS M13 Paired Branch Ping-Pong Benchmark & Proceed/Kill Report

- **Bead:** `remote_compilation_helper-rabs-root-4pidu.15.1` (Plan §163 / M13)
- **Date:** 2026-12-07 UTC
- **Measured Commit / Tree:** `0ef9794f` + M13 test-harness fixes (exact commit pushed with this report)
- **Worker Host:** `hz3` (`ubuntu@194.140.197.98`, x86_64 Linux)
- **Toolchain:** `rustc 1.100.0-nightly` (`CARGO_INCREMENTAL=1`, offline, clean env with wrappers stripped)
- **Harness:** [`rabsd/src/coord/incremental_snapshots.rs`](../rabsd/src/coord/incremental_snapshots.rs) (`real_paired_branch_ping_pong_benchmark_and_portability_differential`)

---

## Executive Verdict: **DEFER / KILL SHARED INCREMENTAL STATE SERVING**

> **Honest Gate Decision (Plan §163 / RULE 0.5):** Portable chunked incremental snapshot serving **FAILS** the M13 proceed criterion (`>= 3.0x` branch ping-pong speedup under bounded storage).
>
> - Shared cross-peer incremental snapshot serving remains **structurally disabled** (`IncrementalSnapshotCoordinator` defaults to empty `PGateStanding` -> `IncrementalMode::PrivateNonShareable`).
> - **Exact-artifact caching** and **worker-local `TargetCache`** remain active and are decisively faster on this workload.
> - All 6 M13 modules (`rabs_cas::{chunking, ancestry_index, ancestor_selection}`, `rabs_action::incremental_gate`, `rabs_protocol::incremental_snapshot`, `rabsd::edge::snapshot_lineage`) remain cleanly wired, tested, and guarded behind `PGateStanding` and negative-ROI skip gating (`SNAPSHOT_ROI_NEGATIVE_SKIP_TRANSFER`) should a future large-crate (>30s cold compile) workload re-open qualification.

---

## Workload & Methodology

- **Representative multi-branch workspace:** Two-crate Rust workspace (`core_gen` library with 24 independent modules × 32 `#[inline(never)]` generic functions + `app` binary depending on `core_gen`), executed at a single canonical workspace path (mirroring RABS `/__rabs/workspace`) across independent fresh `CARGO_TARGET_DIR` directories.
- **Branch divergence & ping-pong sequence:**
  - `main(1) -> branch_a(10)` and `main(1) -> branch_b(20)`.
  - Modules `m0..m15` (16/24 modules) diverge between `branch_a` and `branch_b`; `m16..m23` (8/24 modules) are shared unchanged.
  - Quiescent incremental snapshots `cap_a` and `cap_b` are captured from separate fresh target directories into `LiveCas` (`rabs_cas::chunking::PROFILE_V1`, `DurabilityPolicy::FULL`, manifest -> chunk edges + CAS pins).
  - Four alternating branch-edit switches run back-to-back in the same invocation across all three modes: `(branch_b, tweak=1) -> (branch_a, tweak=1) -> (branch_b, tweak=2) -> (branch_a, tweak=2)`, where each `tweak` modifies one function in `m0`.
- **Three modes compared live in the same invocation:**
  1. **Stock Cargo (shared `target/`):** Single `CARGO_TARGET_DIR` reused across all 4 branch switches.
  2. **Exact-artifact RABS (no incremental snapshots):** Fresh `CARGO_TARGET_DIR` on each edited branch switch (cache miss on edited crate, zero snapshot transfer/restore cost).
  3. **Portable chunked incremental snapshot RABS:** Selects nearest P001-compatible branch snapshot, restores a verified private writable clone (`nlink == 1`, SHA-256 verified, I33) into a fresh `target/debug/incremental`, then compiles.
- **Portability differential (P009):** Restores `cap_a` into an independent fresh `target_worker_b`, compiles `branch_a`, and checks bit-for-bit `.rmeta` digest identity against `worker_a` plus cross-class refusal (`MismatchDimension::Toolchain`).

---

## Raw Measured Results (`hz3`, `cargo test -j 1 -p rabsd --lib -- incremental_snapshots --nocapture`)

### 1. Wall-Clock Latency (4 Branch-Edit Switches)

| Measurement | `cargo check` | `cargo build` |
|---|---:|---:|
| Cold `branch_a` (`cold_a_ms`) | 310 ms | 489 ms |
| Cold `branch_b` (`cold_b_ms`) | 352 ms | 455 ms |
| **Stock Cargo** shared `target/` (`stock_4switch_ms`) | 14,833 ms *(see note)* | 14,884 ms *(see note)* |
| **Exact-artifact RABS** fresh target (`exact_rabs_4switch_ms`) | **1,392 ms** (348 ms/switch) | **2,337 ms** (584 ms/switch) |
| **Snapshot RABS** restore time (`snap_restore_ms`) | 2,300 ms (575 ms/switch) | 6,352 ms (1,588 ms/switch) |
| **Snapshot RABS** compile time (`snap_compile_ms`) | 1,388 ms (347 ms/switch) | 1,962 ms (490 ms/switch) |
| **Snapshot RABS** total (`snap_total_ms = restore + compile`) | **3,688 ms** (922 ms/switch) | **8,314 ms** (2,079 ms/switch) |
| Worker B portability compile (`worker_b_ms`) | 340 ms | 498 ms |
| **Speedup vs Exact-artifact RABS** | **0.38× (377‰) — LOSS** | **0.28× (281‰) — LOSS** |
| **Compile-only speedup vs Exact-artifact RABS** (0 restore/net cost) | 1.003× (+4 ms / 4 switches) | 1.19× (+375 ms / 4 switches) |
| **Speedup vs Stock Cargo** | 4.02× (4021‰) *(see note)* | 1.79× (1790‰) — **FAILS >=3×** |
| Meets `>= 3.0×` target (vs Exact-artifact RABS / vs Stock) | `false` / `true`* | `false` / `false` |

> **Transparency note on `stock_4switch_ms` (`14,833 ms` / `14,884 ms`):** Both `check` and `build` in shared-`target/` stock mode showed nearly identical `~3.71 s`/switch latency (within `51 ms` of each other) under concurrent disk I/O on `hz3` when reusing/GC-rotating an existing `debug/incremental` session directory across 16 invalidated modules. Crucially, **Exact-artifact RABS** without snapshots completed the exact same 4 switches in `1,392 ms` (`check`) and `2,337 ms` (`build`), beating both Stock Cargo (`10.66×` / `6.37×`) and Portable Incremental Snapshot RABS (`2.65×` / `3.56×`). Claiming a win over an I/O-stalled stock run while losing `2.65×–3.56×` to exact-artifact RABS would violate RULE 0.5.

### 2. CAS Storage Growth, Chunk Deduplication & Restore Volume

| Measurement | `cargo check` | `cargo build` |
|---|---:|---:|
| Snapshot A (`cap_a`) files / chunks | 7 files / 45 chunks | 44 files / 116 chunks |
| Snapshot A logical size (`cap_a_logical`) | 4,378,181 B (4.18 MiB) | 7,518,980 B (7.17 MiB) |
| Snapshot B (`cap_b`) files / chunks | 7 files / 40 chunks | 44 files / 108 chunks |
| Snapshot B logical size (`cap_b_logical`) | 4,378,175 B (4.18 MiB) | 7,518,978 B (7.17 MiB) |
| Snapshot B newly stored in CAS (`cap_b_new`) | 4,378,007 B (99.996%) | 7,148,161 B (95.07%) |
| Snapshot B CAS chunk dedup vs A (`cap_b_dedup`) | **168 B (0.004%)** | **370,817 B (4.93%)** |
| FastCDC 256 KiB sample dedup (`fastcdc_dedup_permille`) | 321‰ | 419‰ |
| Total bytes restored across 4 switches (`restored_bytes`) | 17,512,712 B (16.70 MiB) | 30,075,916 B (28.68 MiB) |

### 3. Portability & Safety Verification

| Check | Result | Evidence |
|---|---|---|
| Cross-worker `.rmeta` bit-for-bit parity (`check` & `build`) | **PASS** | `report.cross_worker_portability_verified == true` |
| Cross-class refusal (`Toolchain`, `Profile`, custom domain) | **PASS** | `MismatchDimension` refused at both select & restore |
| Quiescent capture refusal (`-working`, held `flock` `.lock`, `.tmp`, mutating `FileSig`) | **PASS** | `rabsd` + `rabs-wkr` unit suites |
| Private writable CoW/copy restore (`nlink == 1`, I33, dangling-symlink refusal) | **PASS** | `rabsd` + `rabs-wkr` unit suites |
| Invariant I4 (`AttemptEvidenceBundle.incremental_snapshot` leaves `ActionKey` & `CanonicalActionResultManifest` unchanged; missing snapshot refused by `IncompleteObjectClosure`) | **PASS** | `custom_domains_dangling_symlink_refusal_and_i4_evidence_invariance` |
| Orphan reaping & CAS GC safety (live shared chunks preserved; orphan-only chunks reclaimed) | **PASS** | `compatibility_fencing_pgate_lineage_roi_and_gc_orphan_reclamation` |

---

## Why M13 Loses Here (Root Causes)

1. **Restore & durability I/O exceeds compile-time savings (even at 0 WAN latency):** Restoring `4.18–7.17 MiB` of content-defined chunks with SHA-256 verification and atomic directory publication cost `575 ms/switch` (`check`) and `1,588 ms/switch` (`build`) locally, while saving only `1 ms/switch` (`check`) and `94 ms/switch` (`build`) of compile time. Over a WAN link, transfer time makes the ROI even more negative—precisely why `evaluate_snapshot_transfer_roi` emits `SNAPSHOT_ROI_NEGATIVE_SKIP_TRANSFER`.
2. **Real `rustc` incremental binary tables resist cross-branch CDC deduplication:** Unlike single-file sequential edits (where FastCDC deduplicates >50% of bytes in CAS), divergent feature branches renumber `DepNodeIndex` / query-table offsets inside `dep-graph.bin` and `query-cache.bin`, dropping actual `PROFILE_V1` CAS chunk dedup across branches to **0.004%** (`check`) and **4.93%** (`build`). Every divergent branch pays ~95–100% full snapshot storage growth.
3. **Compile-only warm-start ceiling is `< 1.2×` on sub-second crates:** Even assuming zero restore and zero transfer overhead, warm incremental compilation on a 24-module workspace only achieved `1.003×` (`check`) and `1.19×` (`build`) vs cold compilation in a fresh target dir.

## Conditions to Re-Open M13 in the Future

Shared portable incremental serving stays disabled behind `PGateStanding` unless a future workload demonstrates all three simultaneously:
1. Monolithic leaf crates whose cold single-crate compile exceeds `>= 30 s` (so `>= 67%` CGU codegen reuse dwarfs multi-megabyte restore + WAN transfer latency),
2. Measured `>= 3.0×` wall-clock speedup against **both** Stock Cargo **and** Exact-artifact RABS in the same invocation, and
3. Bounded CAS storage growth with real cross-branch chunk deduplication (or strict per-repo LRU byte budgets verified against fleet retention limits).
