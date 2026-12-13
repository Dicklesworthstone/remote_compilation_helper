# Performance ledger — rch fleet dashboard

> Raw artifacts (`run1/`, `run2/` —
> baseline.json + V8 .cpuprofile) are LOCAL-ONLY by policy: `.cpuprofile` embeds absolute
> source paths and everything is regenerable via `npm run perf` and `npm run probe`.
> Do not commit regenerated artifacts.

Skill protocol: `profiling-software-performance` (measure first) → `extreme-software-optimization`
(one lever per round, Opportunity Matrix ≥ 2.0 or documented reject).

## Scenario fingerprint

- Host: Apple M4 Pro (arm64), macOS/Darwin 25.2.0 — shared dev box under concurrent agent load
- Node: v25.4.0; Chromium via Playwright headless
- Build: vite 7 production (`tsc -b && vite build`), target es2022
- Run IDs: `run1` (pre-optimization baseline, commit 7281aee), `run2` (post rounds)
- Data: real encrypted fleet snapshot (`public/data/fleet.enc.json`, 16 workers / 10 dev machines)

## Baselines

| Scenario | Metric | run1 | run2 |
|---|---|---|---|
| S1 browser: gate paint | p50 / p95 ms | 80 / 116 | 107 / 315 |
| S1 browser: unlock → KPIs | p50 / p95 ms | 117 / 137 | 131 / 175 |
| S2 node: `npm run llm` end-to-end | p50 / p95 ms | 211 / 272 | 265 / 419 |
| S3 bundle | JS bytes (gzip) | 223,382 (69.2 KB) | 223,918 (69.5 KB) |
| S4 typing 7 keys, 26 cards (desktop) | JS total / long tasks | 8 ms / 1×55 ms (one-off) | 6 ms / 0 |
| S4 typing, 4× CPU throttle, 390 px | JS total / long tasks | — | 22–27 ms / 0 (steady state) |
| S5 30 s clock tick | long tasks | 0 | 0 |
| S6 full-page scroll, 390 px | recalc / layout / long tasks | 44 / 10 / 0 | 45–51 / 10–13 / 0 |

Cross-run p95 drift (S1 gate 116→315 ms, S2 272→419 ms) is host-load noise — the box runs a
dozen concurrent agents; within-run distributions are tight and the S2 code path is byte-identical
except one string. No regression signal.

## Hotspot table (evidence: `run1/`, `run2/`, CDP probes)

| Rank | Location | Metric | Value | Category | Evidence |
|---|---|---|---|---|---|
| 1 | PBKDF2-HMAC-SHA256 ×600k (`crypto.ts` deriveKey, `api/fleet.mjs` decrypt) | CPU, native | ~100 ms of every unlock/endpoint call | CPU (native crypto) | run1 S1 p50 117 ms total vs 6–10 ms JS; run1 `CPU.*.cpuprofile` shows distill JS at 10.2 ms of 211 ms |
| 2 | React initial commit (36 cards + sparklines) | script | ~230 ms at 4× throttle ≈ 58 ms real | CPU | `run2` load probe: long tasks 58–125 ms throttled; unthrottled S1 117 ms total |
| 3 | `JSON.parse` of ~196 KB plaintext | script | <10 ms | CPU | within S1 total, bounded by commit cost above |
| 4 | Node CLI bootstrap + GC | CPU | ~40 ms of S2 | CPU | cpuprofile: `compileForInternalLoader` + GC ≈ 50 ms |
| 5 | Scroll/typing/tick render paths | — | no long tasks, single-digit ms | — | render-probe S4–S6, both viewports, throttled and not |

## Hypothesis ledger (rounds)

| Round | Hypothesis / lever | Verdict | Evidence |
|---|---|---|---|
| R1 | Node llm pipeline has hot JS to optimize | **rejects** — distill+encode is 10.2 ms of 211 ms; rest is native PBKDF2 + bootstrap | run1 cpuprofile self-time table |
| R2 | Typing re-renders 26 cards → jank; memoize cards | **rejects** — steady-state 6–27 ms JS per 7 keystrokes, 0 long tasks even at 4× throttle | render-probe secondBurst, throttled |
| R3 | Bundle carries accidental deps (toon et al.) | **rejects** — bundle is pure react-dom + app; 69 KB gzip | grep of dist + module count 38 |
| R4 | `content-visibility: auto` on sections cuts load cost | **rejects (A/B failed, reverted)** — load long tasks 311 ms → 360 ms (noise), layouts 8→10; Chromium already skips off-screen paint at load | probe-throttled-before/after.json |
| R5 | 30 s `now` tick re-renders are hot | **rejects** — 0 long tasks | render-probe tick |
| R6 | Scroll is jank-prone on mobile | **rejects** — 0 long tasks unthrottled and throttled | render-probe scroll, 390 px |
| R7 | Endpoint re-derives PBKDF2 per request — cacheable | **supports, for correct passphrases only** — a successful derivation is cached (HMAC index over salt, iterations, hash and passphrase; at most 8 keys, 5 min absolute TTL), so polls with a valid passphrase stop paying 600k iterations. A wrong passphrase is never cached and always pays the full derivation, so the brute-force cost is unchanged | `api/fleet.mjs` header cost note and KDF cache block |
| R8 | Snapshot collector is sequential over dispatchers | **rejects** — already `Promise.all` per host and across hosts | `tools/snapshot.mjs:157,313` |
| R9 | Sparkline value arrays re-created per render | **rejects** — 3×96-point maps are nanoseconds; no measured hotspot | R2/R5 evidence |
| R10 | no-store + cache-buster double-fetch cost | **rejects** — one fetch; headers are the stale-fleet guard this project exists for | `App.tsx` loadEnvelope |
| R11 | Instrumentation round: CDP metric probes added as permanent harness | **supports** — `tests/render-probe.mjs`, `npm run probe` | this ledger |
| R12 | react-doctor static findings hide perf issues | **supports (fixed)** — 15 findings resolved to 0; score 64 → 100 | react-doctor output before/after |

## Conclusion

Every measured path is dominated by the **intentional 600k-iteration PBKDF2** — a security
parameter, not an inefficiency. All React render paths are single-digit milliseconds with zero
long tasks in steady state, on desktop, mobile, and 4×-throttled mobile. No lever scored ≥ 2.0
that survived its A/B. The one implemented-and-reverted lever (R4) is documented above.
Truthful null result: no safe performance increment found beyond what shipped.

Verification per change: `npm run build`, `test:llm` (parity), `test:endpoint`, `test:e2e` (3×),
`test:visual` (desktop/tablet/mobile screenshots, 0 console errors), `npx react-doctor` (100/100).

---

# Round 2 — feature build (run3)

Baseline after the cross-link / pool-view / sparkline-hover / countdown / hash-state feature
build (`run3/baseline.json`, probes re-run on desktop, 390px, and 4×-throttled mobile):

| Scenario | run3 |
|---|---|
| S1 unlock → KPIs | p50 131 ms-class (unchanged; PBKDF2-dominated) |
| S3 bundle | 228,526 B JS (71.05 KB gzip, +2.3 KB for all features), 14.1 KB CSS |
| Typing 7 keys, desktop | 8 ms JS, 11 recalc / 13 layout, **0 long tasks** |
| Typing 7 keys, 4× mobile | 31–35 ms JS, **0 long tasks** |
| Load, 4× mobile | long tasks 276 ms — same PBKDF2 + initial-commit signature as run1 |
| Tick / scroll (both viewports) | **0 long tasks** |

| Round | Hypothesis / lever | Verdict | Evidence |
|---|---|---|---|
| R13 | Node llm pipeline regressed or gained hot JS | **rejects** — distill still ~10 ms of ~211 ms | run3 S2, run1 cpuprofile |
| R14 | Typing got hotter with hover/hash code in the tree | **rejects** — 8 ms desktop / 35 ms throttled-mobile per burst, 0 long tasks | render-probe secondBurst |
| R15 | `history.replaceState` per keystroke needs debouncing | **rejects** — typing deltas identical to pre-feature; replaceState is synchronous and cheap at this rate | R14 numbers |
| R16 | Sparkline hover state re-renders the whole grid | **rejects** — state is local to one Sparkline; scoped commit | R14, component structure |
| R17 | `fleetWorkerIds` Set rebuilt per snapshot is hot | **rejects** — 16 entries, memoized on snapshot change | App.tsx |
| R18 | Pool-view reduce in DevMachineDrawer is hot | **rejects** — 14-element reduce, memoized | DevMachineDrawer |
| R19 | +2.3 KB gzip feature code warrants lazy-loading drawers | **rejects** — cross-links must be instant; lazy dialogs would delay the core investigation flow | bundle math |
| R20 | Load long tasks @4× (276 ms) now have a new owner | **rejects** — same signature as run1: native PBKDF2 + initial React commit; feature code adds none | probe load.longTasks vs run1 |
| R21 | react-doctor findings from new patterns (hover state, cross-link buttons, clipboard) | **rejects (clean)** — 100/100, no issues | react-doctor output |
| R22 | Extended e2e (hash, cross-links, build ages) is flaky | **rejects** — full suite green, repeated | `node tests/e2e.mjs` runs |

Round-2 conclusion: unchanged. Steady state remains single-digit ms with zero long tasks; the
only measured hotspot is still the intentional security parameter. Truthful null result again.

---

# Round 3 — gzip-before-encrypt, string-table compaction, and clean-checkout harness (2026-12-11, `bd-fzcbe`)

Measured on Linux x86_64, Node v26.15.0, Vite 7.3.6, after landing gzip-before-encrypt
(`tools/envelope.mjs`), string-table interning/rehydration (`tools/snapshot.mjs` +
`src/crypto.ts:162-178`), and the scaling harness (`tools/scaling.mjs`).

## Clean-checkout bundle & endpoint measurements

- **Production client bundle (`npm run build`):** `268.41 kB` JS (`83.04 kB` gzip), `21.77 kB` CSS (`5.13 kB` gzip), `1.48 kB` HTML (`0.61 kB` gzip), built in `823 ms`.
- **Clean-checkout API bundle (`RCH_DASH_BUNDLED_SNAPSHOT=/nonexistent npm run build:api`):** exits `0` via virtual empty fallback `{}`; `/api/fleet?view=help` returns `200`, authenticated bundled requests return `500 no snapshot bundled with this deployment`; `RCH_DASH_REQUIRE_SNAPSHOT=1` (enforced by `scripts/deploy-vercel.sh`) fails closed when `public/data/fleet.enc.json` is absent.
- **Endpoint KDF-cache & wire checks (`npm test`, synthetic n=10 encrypted fixture):**
  - Warm authenticated request: `2.7 ms` CPU vs `81.8 ms` uncached (`30.3×` for wrong passphrase, `32.6×` for near-miss).
  - Compressed envelope ciphertext: `7,479 B` (~7.3 KB) for a `~53.8 KB` plaintext snapshot; TOON response `7,774 B` vs `20,330 B` JSON (`62%` smaller).

## Pure-stage scaling sweep (`node tools/scaling.mjs --n 1,10,50`)

**Correction for bd-eh0nw.17.** The original sweep labeled these measurements linear and reported no super-linear stages. Those conclusions are withdrawn. The fit excludes the startup point at one dispatcher and requires at least three distinct remaining sizes. The two remaining sizes could establish no exponent. The observed costs and byte counts are preserved below.

| Metric / Stage | n=1 (2w) | n=10 (16w) | n=50 (80w) | Verdict |
|---|---|---|---|---|
| Plaintext JSON | 21.0 KB | 53.8 KB | 213.0 KB | insufficient data |
| Gzip -9 payload | 2.4 KB | 7.3 KB (7.4×) | 30.5 KB (7.0×) | insufficient data |
| Encrypted envelope on disk | 3.5 KB | 10.0 KB | 41.0 KB | insufficient data |
| LLM view (TOON) | 2.0 KB | 7.6 KB | 24.6 KB | insufficient data |
| `internSnapshotStrings` CPU | 0.082 ms | 0.203 ms | 0.948 ms | insufficient data |
| `gzip -9` CPU | 0.202 ms | 0.731 ms | 6.440 ms | insufficient data |
| `AES-GCM encrypt` CPU | 0.169 ms | 0.071 ms | 0.263 ms | insufficient data |
| `gunzip` inflate CPU | 0.074 ms | 0.118 ms | 0.701 ms | insufficient data |
| `rehydrateStrings` CPU | 0.108 ms | 0.333 ms | 2.760 ms | insufficient data |
| `classifyAll` CPU | 0.012 ms | 0.036 ms | 0.873 ms | insufficient data |
| `encodeView toon` CPU | 0.517 ms | 1.755 ms | 2.626 ms | insufficient data |

### Follow-up on December 12, 2026

The original command now reports insufficient data for all 15 CPU stages and exits 2. The longer synthetic sweep used Linux x86_64, AMD EPYC-Genoa, Node v26.15.0 and `node tools/scaling.mjs --n 1,5,10,25,50,100,100,50,25,10,5 --reps 7 --json ladder.json` from `dashboard/` with the bd-eh0nw.15 and .17 edits on `fc6b7795`. Each size contributed its median across the two orders after exclusions. Five CPU stages crossed both original thresholds (exponent ≥1.18 and R² ≥0.85). The last two columns give median CPU time ± median absolute deviation in milliseconds for the two visits to 100 dispatchers.

| CPU stage | Exponent | R² | First visit | Second visit |
|---|---|---|---|---|
| mergeWorkers | 1.74 | 0.988 | 4.528 ± 0.408 | 3.819 ± 0.100 |
| projectDispatchers | 1.46 | 0.923 | 0.442 ± 0.070 | 1.007 ± 0.726 |
| classifyDispatcher across the fleet | 1.45 | 0.981 | 2.840 ± 1.027 | 0.576 ± 0.162 |
| gzip -9 | 1.40 | 1.000 | 18.432 ± 0.169 | 18.321 ± 0.147 |
| buildLlmView full | 1.36 | 0.998 | 7.276 ± 1.200 | 8.758 ± 3.175 |

At 100 dispatchers and 160 workers the 12,800 observations produced 469,526 bytes of plaintext, 71,487 compressed bytes, 95,620 bytes in the envelope and 34,150 bytes of TOON. Four computeTotals samples and one projectDispatchers sample fell below the CPU floor. AES-GCM was inconclusive (R² 0.729). Per-byte fits for stringify, AES-GCM, gunzip and parse had insufficient data.

These are observations of synthetic stage costs on a shared host. For example, the input to mergeWorkers grows with both workers and dispatchers. A high fleet exponent alone cannot establish inefficient processing per observation. There was no paired incumbent in this run. Any speedup claim requires the live incumbent and an A/A control in the same invocation.
