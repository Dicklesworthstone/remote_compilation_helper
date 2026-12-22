# RABS Bridge Plan — From Proven Library to Living System

## What would justify enabling RABS? December 18, 2026

**Keep RABS opt-in.** For the operator deciding whether to expand S7 or count
W2 results, the immediate risks are ambiguous recorded outcomes and missing
measurements. The release comparison in `.20.13` and performance comparison
in `.54` need evidence from the actual writer. Retire this section when both
have independently verified candidate results, including the failures and
excluded cases. Dotted IDs here extend `remote_compilation_helper-rabs-root-4pidu`.
Source references use `00404ff6`. Earlier entries describe their own revisions.

**Checked again on December 22 at `bdd04b86`: the decision stands.** No release up to
v2.1.48 ships a RABS binary, and no comparison with ordinary RCH is newer than the one
below. Of 271 library modules, 74 have no caller outside their own file and tests,
against 75 on December 14 by the same text search. The gate ledger marks "served-result
divergence" as `ENFORCING`, but only tests call `evaluate_release_gate`; `.20.13` and
`.45` track that. Its wrapper latency figure dates from August 10 and uses a stub
compiler. RCH's own refusals come first: see the
[RCH plan](PLAN_TO_MAKE_REMOTE_COMPILATION_HELPER.md).

The [Linux worker experiment](docs/rabs-rch-worker-cache.md#L289) returned
eight matching dependency outputs but took 27.98 seconds warm versus 22.75
and 22.80 seconds for ordinary RCH, about 23% slower. This is a historical
loss on fresh Cargo targets. It cannot determine the speed of a persistent
target, the canonical route or today's candidate. [Branch snapshots](benchmarks/M13_BRANCH_PING_PONG_REPORT.md#L52)
also lost against exact artifacts at 0.38× for check and 0.28× for build.
Keep M13 deferred. Current [target accounting](benchmarks/GATE_LEDGER.md)
has eight pending rows out of eleven. The wrapper, metadata and divergence
checks cover narrower questions than release readiness.

### Can the existing observations answer the performance question?

No. A read-only structural count on the dispatcher's private spool found
24,111 nonempty lines. Of these, 29 failed line-level JSON parsing, 23,594
had no timing version and 488 had v2 timing but neither session nor agent
identity. No row supplied a full stage sample. The pre-existing local replay
binary reported zero eligible overlap records. **Actual overlap is unknown.**
The binary predates some current CLI fields. No historical command was run,
no raw content was exported and these counts are not a benchmark of the candidate.

| What changed since the previous review | Remaining decision and acceptance |
|---|---|
| [Exec](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/00404ff66c965da513bbcb7046c8ce873e9cefca/rch/src/hook.rs#L6640) feeds the effective attempt status into [integer normalization](rch/src/hook/rabs_recorder.rs#L67). A shell exit of 137 becomes signal 9. A collection failure can replace the tool's status with 102. One historical row even said signal 127. Its producer is unknown. | **.55 → .57 → .20.13 → .45.** Preserve independently observed tool termination, the observed process layer, delivery and caller exit. Compare true signal death to normal exit with the same number. Keep legacy ambiguity visible and ineligible for exact parity. Check both direct exec and host-applied rewrites. Exclude [opaque arguments](rch/src/hook/rabs_recorder.rs#L306) from literal replay. Preserve redaction. |
| [Replay reads ten stages](rabs-replay/src/intent_to_green.rs#L33) and exposes them in [inspect](rabs-replay/src/cli.rs#L873). The [standard writer](rch/src/hook/rabs_recorder.rs#L143) still supplies invocation boundaries and optional tags. | **.56 → .58 → .54.** Instrument tagged experiments at the actual owners. Correlate attempts and check sequence completeness. Measure overlapping intervals on the same clock once. Inject a delay in one stage, then lose an event. The first must appear in that stage and the second must invalidate attribution without losing elapsed time. |
| [The coverage listing](docs/rabs-coverage-ledger.md#L28) now includes all 12 crates and 187 compiled suites. That listing records 7,099 discovered, 134 ignored and zero executed. Other runs can supply separate evidence. | **bd-edpqp, .49, .45.** Match test identities to actual outcomes. Keep failures, omissions and ignored cases distinct. Require fresh tagged sessions and independent starts. Include malformed neighbors, rotation, privacy, restart and export refusal. Never count discovery as a pass. |
| [Linux packaging](packaging/rabs/dsr-split-profile.toml) now targets GNU 2.28, a [worker service](packaging/rabs/rabs-wkr.service) exists and the release target script accepts `--with-rabs`. [v2.1.44](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.44) has no companion archive. | **bd-n8qt3, .46, .50, bd-rb754.** Verify a matched installation, active daemon identity and store, skew rejection and rollback. Exercise isolated crashes and 24 hours of shadow load. Retain the separate continuous seven-day requirement. A package build alone cannot authorize serving. |

For .49 and .57, follow the command through the host. At `876e4ed6`
both frontends return a [rewrite](rch-common/src/hook_decision.rs#L473).
Only the subsequent [exec](rch/src/hook.rs#L6641) can record the offload.
The [other call](rch/src/hook.rs#L8169) is inside `handle_selection_response`.
Its only caller is a [cancellation test](rch/src/hook/tests.rs#L76) that
returns before recording. Verify zero writes to the spool at decision time,
including on denial. Then follow one approved command per frontend to the
same writer used by explicit exec. A row can precede both terminal
acknowledgment and delivery of stdout.

Use an isolated [cache directory](rch/src/hook/rabs_recorder.rs#L217) and
a private project outside the test home. Keep the arguments identical while
moving the project under that home. The [path redactor](rabs-protocol/src/redaction.rs#L111)
abbreviates it to a path beginning with `~`, which the [replay reader](rabs-replay/src/lib.rs#L172)
rejects. Separately test a spaced argument in the original project.
Count all these attempts and keep replay eligibility separate from timing.

**Can one damaged row hide a whole run?** On the same older debug reader
used for the overlap tests below, I ran `inspect` and `stratify` on 14
synthetic files containing two good records each. With a lone opening
brace between them, the reader counted one malformed line and selected
indexes `[0,2]`. Replacing the brace with the byte `0xff` made both commands
exit 2 without a report. A final partial UTF-8 character also hid the
complete prefix. All seven files with invalid encoding failed both reads.
The other seven retained both records, including a complete last record
without a newline. This experiment says nothing about the encoding of the
29 historical parse failures.

At `eeed4005`, [inspection](rabs-replay/src/cli.rs#L638) and
[selection](rabs-replay/src/cli.rs#L995) share a [reader](rabs-replay/src/cli.rs#L531)
that requires every line to decode before either command can count
rejections. In **.63 → .49 and .57**, reject damaged records individually
and preserve [original nonempty indexes](rabs-replay/src/stratified_selection.rs#L149).
Never substitute replacement characters into a command. Distinguish
corrupt bytes from a failed read. Require the candidate's
`--replayable-only` check separately. The older binary lacks it. Keep
surviving records available for diagnosis without giving an incomplete
cohort release credit.

**Ten tool names with zero parsed records.** On the older debug reader,
ten rows containing only a tool, duration and working directory produced
`parsed_records=0`, `malformed_lines=10` and
`satisfies_two_repo_all_contexts=true`. The two directories were
`/isolated/demo` and `/isolated/demo/src`. Removing one tool changed the
answer to false. At `ea1d98ad`, the [audit](rabs-replay/src/stratified_selection.rs#L247)
uses [sampling fields](rabs-replay/src/stratified_selection.rs#L85) and
counts distinct directory strings. A record can have enough fields to
sample and still lack evidence of a tool invocation. This experiment
tested the [coverage flag](rabs-replay/src/cli.rs#L879) only.

The reopened B003 (`.20.3`) owns actual capture. The [existing fixture](rabs-replay/src/stratified_selection.rs#L288)
classifies twenty constructed examples. The [RCH recorder](rch/src/hook/rabs_recorder.rs#L46)
maps five of ten tool contexts. In the earlier controlled build recorded
in B003 comment 1254, only the Cargo command appeared. Repeat on the
candidate with independently observed tool starts and completions in
RCH and a second repository. In `.64` and `.49`, show coverage by repository
and class, preserving valid redacted observations and identifying
unverified origins. Require capture and reader evidence together for
the full B003 claim in `.20.13`.

### Order the remaining engineering by the user-visible result

1. **Correctness under failure (M0–M3).** Compare stock Cargo output and
   cancellation with the wrapper present and absent. Preserve the active
   coordinator's fence, journal, destination and jobserver ownership. The
   measured on-disk lookup in `.43` is useful. Keep production SQLite and the
   candidate backend separate in `bd-jl416`. Exercise mixed replicas, pending
   writes and GC through `.47` and `.48`. Require zero stale deliveries,
   unresolved ownership or leaked work before promotion.
2. **Useful reuse (M4–M8).** Record the selected toolchain and actual output
   layout. The operator closed `bd-jwes2` as superseded for Cargo 1.100 in
   `9cde3c13`. Keep older layouts outside the resulting claim. Preserve the file-open oracle and
   key soundness. A newer layout cannot qualify an older one. Measure population,
   verification, actual compiler starts, native links, SDK transfer and usable
   outputs under `.6.1`, `.53` and `.54`. For `.42` and M6–M8 use two independent
   edges against one authority, a simultaneous identical request, a different
   input and an authority restart. Check one producer per eligible lineage,
   resumed bytes and terminal obligations. Identify the negotiated transport.
   Loopback TLS alone cannot establish multi-host service or QUIC.
3. **Cargo behavior (M9–M12).** Compare both native frontends, including
   failed and relocated builds, under `.11.1` and `.52`. A bounded whole-command
   hit can still require planning. Verify Linux containment and exact inputs
   before expanding to IDE, build-script and test-result reuse under `.12.2`
   through `.14.1`. The [canonical event](rabsd/src/coord/canonical_local.rs#L2733)
   explicitly disables test-result reuse. Keep actual tests running outside
   proven classes. No native macOS or Windows serving qualification follows.
4. **Foreground value (M13–M16).** Keep the snapshot loss visible. Require
   speculation to yield under load. Validate explanations against the actual
   recorded history after restart in `.17.2` through `.17.4`. Admit frontier
   work only on its own evidence in `.18.1`. Count completed installations
   that authorized a compiler skip separately from lookup hits.

Run stock, ordinary RCH, candidate and repeated incumbent controls in the same
trial. Separate cold, warm, edit and branch cases. Retain every attempted
command and unresolved loop. Compare exit, diagnostics, output bytes and
actual compiler starts before timing. Apply the [product targets](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L350)
independently. Require zero served divergence, wrapper p95 below 10 ms,
local metadata lookup in sub-millisecond to low single-digit milliseconds
and local small hits below 50 ms plus unavoidable filesystem cost. For
admitted non-tiny misses above the configured break-even floor, declare the
applicable `< 1–2%` limit before measuring. Use a separate absolute p95
cap for tiny and local pass-through actions. The [ledger](benchmarks/GATE_LEDGER.md#L13)
uses below 10 ms for tiny probes.

Keep the median ≥3× and p90 ≥2× loop targets (`bd-3wscg`). Section 6 allows
≥3× useful throughput or equivalent tail reduction for a 15-agent storm.
`bd-hjhe3` specifically requires ≥3× useful throughput against ordinary RCH.
Tail latency alone cannot close it. Measure ≥1.5× for a cold wide workspace
on a suitable fleet (`.44`) and ≥3× for branch switching after snapshot
support. The long-run goal above 90% counts fleet rustc invocations served
instead of executed on warm, converged workloads. Report losses and missing
evidence in each workload.

### What survives loss of coordinator metadata?

**Partial recovery. No verified disaster restore.** The [backup requirement](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L5430)
and §206 require safe service after losing more than a replica. Epic .36 is
closed and describes periodic consistent backups. The open .8 requires an
operator to fence the old authority. Neither a closed epic nor that condition
supplies an executable backup and restore path. The following source check
uses `096f517c`. No shared store was opened for mutation.

| Failure to distinguish | What exists and what the on-call operator needs |
|---|---|
| An unavailable object or lost index hint | [Startup reconciliation](rabs-cas/src/startup_reconciliation.rs#L343) distinguishes drift from incomplete authority. Exercise .47 and .48 with a still-valid replica, an irrecoverable object, a packed member and a concurrent pin. Report a miss or quarantine where content cannot be verified. |
| Incomplete authority records on a surviving database | [The live mount](rabsd/src/janitor/store.rs#L102) locks the root, opens SQLite, inventories files and checks startup consistency. [The reset primitive](rabs-cas/src/startup_reconciliation.rs#L537) has direct tests. I found no production operator call to it. Reproduce refusal through an actual daemon, then demonstrate authorized recovery in a separate destination. |
| Loss of a whole database, or an internally consistent old copy | **Uncovered operational path.** A new empty database and a store that has lost every authoritative row can look alike to an internal scan. An old, consistent backup can predate an acknowledged generation or a quarantine. Compare to durable evidence outside the lost store, or require an explicitly fenced fresh identity and keep old publications ineligible. This is a failure scenario to test, not an observed split brain. |

First make periodic, bounded, consistent backups verifiable under concurrent
publication. Then validate an isolated restore against the original store's
identity, schema, generation and trust history. Before resuming authority,
require a proven fence against the old owner, reject delayed offers and verify
reachable content. Recovery must survive another crash. Test the positive
case with an independently checked delivered artifact. A service that refuses
every request fails this exercise. Measure the age of the last usable backup
and elapsed recovery time. Retire this addition when .8 can cite a repeatable
isolated drill that proves those properties.

Use **.59 → .60 → .61 → .8** for backup, recovery, independent drill and
the M6 decision. Retain the local exclusive mount and manual cross-host
fence. The backup must come from the owner while publications and pins
change. A copied database filename cannot prove the transaction boundary.
Verify the last good backup after a failed or cancelled successor and
expose its age. Carry no private signing or transport keys into ordinary
backup output. Prove a wrong store, unsupported schema, stale operator
proof and unauthenticated manifest all leave the source untouched.

In the recovery drill let a consumer acknowledge generation A, take the
backup, then quarantine A and publish B. Restore the earlier image to a new
owner while a delayed worker still offers A. Require an independent way to
exclude the old authority and reconstruct decisions after the cut. Where
that is impossible, start only an explicitly authorized new identity,
without trusting old publications. Deliver a fresh verified result, restart
and try the delayed offer again. Check consumer bytes and actual compiler
starts alongside the database history.

Rehearse [identity recovery](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L5435)
separately with isolated test keys. Withhold the old keys, verify refusal
without authority, then exercise the documented recovery or rotation path.
Repeat with a returning peer and a [new peer](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L1738)
that has no stored generation. Both must reject the old owner before and
after restart and accept a fresh authorized publication.

### Which milestones could justify serving a real request?

Use the [native milestone definitions](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L4908)
and §206, with independent decisions for each serving class. These checks
connect the operational work to user-visible results. They do not inherit
passes from the historical assessments below.

| Milestone and source boundary | Status and decisive control |
|---|---|
| M−1 and M0, §§149–150 | **Partial.** Pin the configuration pack and record a stock, ordinary RCH and shadow run with identical source. Check wrapper overhead and [recording](rch/src/hook/rabs_recorder.rs) through process exit and restart in .45 and .49. A discovered test count or untagged session cannot qualify a workload. |
| M1 and M2, §§151–152 | **Partial.** Compare [canonical environment](docs/rabs-canonical-environment.md), conveyed diagnostics, relative paths and jobserver ownership across relocated inputs. Cancel at compile and link under load, then verify every [root permit](rabs-asupersync/src/root_permits.rs) and owned process drains. Use .11.1, .12.2 and S8. |
| M3, §153 | **Partial.** Verify [publication](rabs-cas/src/publication.rs), evidence, serving state and pin transitions independently through a crash and a corrupted replica. Check .47, .48 and .59–.61 on the actual backend. |
| M4 and M5, §§154–155 | **Partial, performance loss recorded.** Require immutable inputs, a correct delivered hit after restart, and a miss when a header, tool, linker input or negative dependency changes. Trace a [native archive](rabsd/src/coord/live_dependency/native_archive.rs) into a real consuming link in .7 and .53. Preserve the .6.1 timing loss until remeasured. |
| M6–M8, §§156–158 | **Partial.** Join two requests on independent hosts. Cancel one subscriber. Resume an interrupted [object transfer](rabsd/src/coord/atp_object_transfer.rs) and reject stale publication. Verify transport, fairness and actual bytes through .42, .8, .9 and .10. A local registry alone cannot qualify this case. |
| M9 and M10, §§159–160 | **Partial.** .11.1, .52 and .12.2–.12.4 need a complete restored target, correct pipelined metadata order and matching diagnostics through both Cargo and IDE cancellation. Use the [canonical driver](docs/rabs-canonical-cargo.md) with one eligible check and an excluded side-effecting command. |
| M11 and M12, §§161–162 | **Serving unproven.** Keep [channel-specific interception](docs/rabs-n001-feasibility-matrix.md#L112) and test isolation separate. Change one environment input and one previously absent file. Verify build-script outputs, test side effects and nextest selection against direct execution under .13.1 and .14.1. |
| M13 and M14, §§163–164 | **Deferred loss and unproven speculation.** Keep the branch loss. Under .16 compare [speculation](rabsd/src/edge/server/speculation.rs) on and off, supersede an edit, measure foreground tail, unused compiler time and disk growth. |
| M15 and M16, §§165–166 | **Partial explanations, frontier unproven.** Under .17.2–.17.6 compare [why](rch/src/commands/why.rs) and [advise](rch/src/commands/advise.rs) to an independently known cause, including lost history. Check for workspace writes and merged recommendations. Under .18.1 measure each proposed feature separately or retain its deferral. |

#### Can an operator trust a read-only recommendation?

**Workspace writes.** In two private copies of the dependency-free
hello-world fixture, v2.1.44 `rch advise` created a 155-byte `Cargo.lock`.
One command succeeded. The other failed on a missing corpus. Both ran
offline. The [metadata request](rch/src/commands/advise.rs#L259) precedes
the corpus read. A direct `cargo metadata --frozen` control left a lockless
copy unchanged and exited 101. It succeeded with a matching lock. In
`.17.5`, preserve [read-only operation](rch/src/main.rs#L623) on success
and failure, including when a member manifest uses a workspace lock.

**Unrelated tests with the same name.** With four 250 ms requests, two
unrelated projects ending in `app` became one 50% recommendation.
Renaming one leaf removed it. A package named `alpha` and a test target
named `alpha` also merged. The separate 39.9%, 40% and 40.1% controls
behaved as expected. At `ea1d98ad`, the [display label](rch/src/commands/advise.rs#L847)
still serves as the [grouping key](rch/src/commands/advise.rs#L939).
In `.17.6`, distinguish the project and selector kind before rendering
labels. Preserve exact repeats, the [40% threshold](rabs-key/src/advise.rs#L75)
and the existing correction for unknown savings. Verify both fixes in
`.17.4` using real CLI processes and independent input counts.

#### Avoid misleading performance results

**Faster survivors.** For each arm keep the original cohort of edit loops.
At time `t`, divide verified correct greens by all submitted loops. An
unresolved loop has not reached green. If fewer than 90% reach green by
the horizon, report p90 as beyond the horizon or unidentified. Do not rank
only the successes. Compare like quantiles and retain the independent
throughput measure. Resample whole concurrent runs together because agents
sharing an authority, caches and workers are dependent.

**Double-counted work.** For .56 and .58, clip monotonic spans to their
own attempt. On one clock, overlapping intervals of 0–40 and 20–60 ms
cover 60 ms. They contribute 80 ms of summed work. A 100 ms invocation
then has 40 ms outside those spans. A gap does not identify a queue.
Keep the stage breakdown incomplete when events are lost, clock alignment
is missing or a retry changes owners. Report end-to-end time independently.
Do not count a coalesced subscriber, Cargo freshness, shadow lookup or
failed installation as a verified materialization that skipped rustc.

At `dba44587`, exec samples [one start](rch/src/hook.rs#L5362) before the
retry loop and [an end](rch/src/hook.rs#L6318) on each attempt. Two recorded
spans can therefore share the same start. Delay the first attempt alone.
Check the second attempt against its own clock and count one caller loop.
The [bounded append wait](rch/src/hook.rs#L6653) cannot guarantee a row
survived. Omit a whole row and compare the remaining rows with an independent
list of expected attempts. A truncation flag on a surviving row cannot
establish that every invocation was recorded.

**A success while another command is still running.** In an isolated
reader test, the same agent started A at 100 ms and B at 110 ms. B
succeeded at 130 ms. A failed at 200 ms. In both input orders the local
debug binary reported one 30 ms green loop and zero unresolved loops.
Giving B a different agent produced a 20 ms green and one unresolved
loop. This was synthetic input on an older binary. The [current reader](rabs-replay/src/intent_to_green.rs#L241)
also sorts by start and closes on success. A success alone cannot establish
that a still-running sibling belonged to the same intent or was resolved.
Use **.62 → .58 → .54** alongside the .56 writer work. With separate intents
retain the outstanding failure. With ambiguous identities report uncertainty.
Preserve the sequential control in which A fails at 200 ms and a retry
runs from 210 to 230 ms, giving one 130 ms loop.

---

## Reality check and Wave B hot-path bridge plan, December 14, 2026 (`b5414d3b` / `v2.1.44`)

> **Provenance & retirement (`AGENTS.md` anti-ceremony):** Created at explicit operator request (`/reality-check-for-project` end to end, 2026-12-14). Consumer: RABS engineering and release-canary operators. Gate: `remote_compilation_helper-rabs-root-4pidu.54` (paired live-incumbent hot-path physics proof) before any canary expansion or M4–M16 milestone closure. Retire once `.54`, `bd-n8qt3` (S7), `bd-rb754` (S8), and W2 gates (`bd-yb4ib`, `bd-hjhe3`, `bd-3wscg`, `.44`) report verified verdicts.

### Executive Truth (Zero-Spin Code & Shipped Audit at `b5414d3b`)

- **Engineering discipline is real, but the "library-done vs live-proven" chasm remains wide:** Across **679,456 LOC in 12 RABS crates** (+13,807 LOC in `rch`/`rch-wkr` adapters), RABS has **0 `todo!()`/`unimplemented!()` stubs**, **0 `unsafe`** (`unsafe_code = "forbid"` in all 12 crates), and **0 Tokio** (`rabsd`/`rabs-wkr` genuinely run on pinned `asupersync 0.5.0`). Yet:
  1. **Zero RABS binaries shipped in `v2.1.44` (2026-12-15 00:07Z)** and zero RABS binaries exist on PATH on `hz2` (`bd-n8qt3` S7 open/in_progress; `packaging/rabs/dsr-split-profile.toml` still lacks `.2.28` `cargo-zigbuild` glibc floor and checked-in systemd units — tracked in `bd-l816v`).
  2. **Zero live speedup over ordinary RCH is proven:** The strongest comparable live measurement remains a **+23% loss** (`27.98s` warm RABS vs `22.75s–22.80s` ordinary RCH, plus `96.8s–121.3s` 3-run cold warmup tax). **8 of 11** §6 targets in `benchmarks/GATE_LEDGER.md` remain `PENDING(Phase 1–5)`, `GATE_LEDGER.md:16` still cites inert `.github/workflows/rabs-binaries.yml`, and M13 branch ping-pong honestly triggered its kill criterion (`0.38×` check / `0.28×` build vs exact-artifact RABS).
  3. **~103 of ~274 modules across the 7 RABS library crates have 0 external production callers** (`rabs-key` 42/66, `rabs-protocol` 25/85, `rabs-sandbox` 13/44, `rabs-cas` 9/42, `rabs-scheduler` 5/13, `rabs-asupersync` 5/15, `rabs-action` 4/9), while `rabsd` (`279K LOC`) still defaults `live_dependency: false` and leaves `CrossEdgeCoordinator`, `AtpObjectMux`, and M14 speculation (no OS watcher) as standalone CLI islands (`4pidu.42`).
  4. **Production CAS runs 100% on `rusqlite 0.40.2`**, not FrankenSQLite (`fsqlite =0.4.4` is optional/dev-only after `4a005c0f` reversed closed P0 `bd-3v2lm`; `rabs-cas::authority_gate` has 0 external callers; tracked in `bd-jl416`).
  5. **Zero QUIC/UDP transport exists** (all ATP runs over TCP+mTLS), **zero macOS/Windows canonical isolation exists** (`docs/rabs-unsafe-boundary-ledger.md` accurately marks macOS helpers `DESIGNED / NOT_IMPLEMENTED`), M5 canonical builds omit `rabs-ld`/`rabs-link` and refuse `SEARCH_DIR`, `docs/rabs-coverage-ledger.md` omits all 5 RABS binary crates, and `rabs-replay/src/intent_to_green.rs:171` still hardcodes `stage_breakdown: MetricGroup::NotInstrumented`.
  6. **Milestone bead-completion illusion:** `br epic status --eligible-only` falsely flags 6 open milestone epics (`M5/.7`, `M6/.8`, `M7/.9`, `M8/.10`, `M13/.15`, `M14/.16`) as "100% eligible for closure" because it inspects `parent-child` counts only. Explicit `blocks` dependencies have now been wired onto `M5/.7` (`4pidu.53`, `bd-n8qt3`) and `M6/.8`, `M7/.9`, `M8/.10`, `M14/.16` (`4pidu.42`), and `M13/.15` now carries an explicit deferred/killed disposition comment.
  7. **Linux sibling-PGID leak (`bd-nyfih`):** Commit `117d6dd6` landed a Linux `rch-wkr scoped-launch reap-build` subreaper fix on `main` (pending live qualification and worker rollout).

### Ambition-Upgraded Wave B RABS Execution Path (`4pidu.53` → `4pidu.54` → W2)

1. **Rationalize Dead Weight & Complete M5/Observability (`remote_compilation_helper-rabs-root-4pidu.53`, P1, claimable now):** Partition all ~103 unwired RABS modules into Bucket A (wire now: `binary_dep_info`, `authority_gate`, `rust_analyzer_launch`), Bucket B (feature-gate unshipped M11/M12/M16 cleanly while preserving A002/A012 and `--all-features` compilation), and Bucket C (RULE 1 retirement addendum); wire `rabs-ld`/`rabs-link` + bounded `SEARCH_DIR` in canonical builds; expand `docs/rabs-coverage-ledger.md` to all 12 RABS crates; instrument `rabs-replay` `intent_to_green.rs:171` stage breakdowns.
2. **Solve the Two Hot-Path Physics Bottlenecks (`bd-jwes2` + `4pidu.6.1`):**
   - **`bd-jwes2`:** Sound monotone crate-name prefix closure `R(G, E, L)` over explicit `--extern` + transitive `.rmeta` SVH `CrateDep` edges (via `object`) + Rust-lexer bare `extern crate` tokens (plus negative membership for names in `R` absent from `deps/`), verified against a Linux file-open oracle (0 missed opens, ≥80% stable-Cargo cross-worktree hits).
   - **`4pidu.6.1`:** L0 generation-fenced `(mount_id, dev, ino, size, mtime_ns, ctime_ns, nlink==1)` stat-digest cache + `Cargo.lock`-verified immutable registry-src fast path (<1 ms input hashing); O(1) `rustix::fs::ioctl_ficlone` CoW materialization from scrub-verified blobs (<2 ms/hit); SPRT adaptive verification (`α=β=1e-3`) + async background verification replacing the 3-run synchronous serial cold wall.
3. **Wire Default Multi-Host Spine & Ship S7 (`4pidu.42`, `bd-n8qt3`, `bd-l816v`, `bd-jl416`, `bd-qifta`):** Wire `CrossEdgeCoordinator` + `AtpObjectMux` into default `rabsd`/`rabs-wkr` paths, settle QUIC vs TCP+mTLS explicitly, reconcile `bd-jl416` (FrankenSQLite vs `rusqlite`) and `bd-qifta` (stranded `mac-studio` work), and ship GLIBC <= 2.28 DSR RABS archives + checked-in systemd units.
4. **Hard Go/No-Go Paired Live-Incumbent Gate (`remote_compilation_helper-rabs-root-4pidu.54`, blocks `bd-yb4ib`):** Run randomized paired `stock` / `ordinary RCH` / `candidate RABS` / `A/A` blocks in one quiet window via `rabs-replay pair` with instrumented stage breakdowns and exact byte/rustc-start parity. Warm RABS must strictly beat live ordinary RCH (reversing 27.98s vs 22.75s) with 0 divergence before promoting any canary; if it still loses, publish the loss verbatim and keep RABS opt-in.

---

## Decision for the next RABS canary, December 12, 2026

**Keep acceleration opt-in.** Real Cargo dependency reuse exists. The strongest directly comparable historical result here is a loss. A warm project took 27.98 seconds against ordinary RCH at 22.75–22.80 seconds, about 23% slower. No current fleet-wide speedup is established. Use this section when deciding whether to expand the S7 canary, count the S8 soak or promote a serving class. Retire it when independent runs on a later candidate reconcile the missing consultations, validate the release decision and report the W2 results. Earlier entries below preserve their own revisions and dates.

### Three different claims

1. **Published distribution.** [v2.1.43](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.43) offered three RCH target archives and no separate RABS distribution. The inspected Linux x86_64 tarball contained the four RCH binaries. [Split-profile packaging](packaging/rabs/dsr-split-profile.toml) in source gives S7 a build recipe. Fresh installation, version matching, canary activation and rollback still need release evidence.
2. **Runnable code on `7d46918ed985`.** [The Cargo driver](rabs-cli/src/cargo_subcommand.rs#L177) can route through [RCH with a source receipt](rabs-cli/src/cargo_rch.rs#L125). [The prepared worker](rch-wkr/src/worker_cache.rs#L790) sets the wrapper and socket before exec. The daemon actually starts edge, coordinator, telemetry and janitor work. The replay CLI exists. All 51 replay library tests passed on this pinned revision in strict remote build `30149214692442762`. This run did not deploy a sidecar or repeat a fleet benchmark.
3. **Demonstrated reuse on earlier binaries.** [The recorded Linux experiment](docs/rabs-rch-worker-cache.md#L230) served eight eligible dependencies with matching metadata and fresh targets after population and two verification passes. It produced the loss above. Native command and restart cases also ran over authenticated loopback TLS on one machine. Preserve these results at their original scope. Rebuild and compare the candidate against the live incumbent before claiming a benefit from subsequent changes.

### Why three reported gates still need evidence

The [target ledger](benchmarks/GATE_LEDGER.md#L12) lists 11 targets from [the native plan §6](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L350). Eight are pending. The other three have checks, but each leaves a specific question unanswered.

| Claim | What the check observes | Required correction |
|---|---|---|
| Wrapper p95 <10 ms | [The timer](rabs-wrap/tests/overhead_live.rs#L52) times a successful fake compiler. A fast bypass can also succeed. [The compressed soak](rabs-wrap/tests/chaos_faultinjection.rs#L245) accepts an existing empty stream because it only bounds receipt count from above. [The report](rabsd/src/edge/shadow.rs#L514) converts read errors to empty input and skips malformed rows. | **Reopened `bd-qj90h`.** Keep the surplus and grade checks. Separate abandonment before acceptance from missing receipts afterward. Reconcile nonempty accepted IDs exactly once in a stable run. Demonstrate which old and revised cases pass, including overload, loss, corrupt input and a dead socket. |
| Live metadata lookup and policy <2 ms | [Live commits](rabsd/tests/coord_commit_live.rs) exercise decisions. [L1 timing](rabs-cas/src/l1_cache.rs#L599) exercises a different in-memory path. Neither establishes the claimed SQLite WAL bound. | **New .43.** Time the actual on-disk coordinator, including policy evaluation, with hit, miss, quarantine, writer contention and restart strata. Verify the backend and decisions independently. Delay and in-memory substitution must invalidate the claim. |
| Zero served divergence enforced on release | [Corpus](rabs-replay/src/benchmark_report.rs#L701) and [release](rabs-replay/src/release_gate.rs) evaluators have test callers. [The operator path](rch/src/commands/rabs_gc.rs#L1132) accepts supplied counts. [The serving reader](rabsd/src/coord/live.rs#L4970) defaults to Advisory. The ledger cites an inactive workflow. | **Reopened B013 (.20.13).** Bind measured pairs and verified outputs to the exact candidate through local and DSR staging. Reject wrong identities, missing strata, regressions, expired overrides and any served divergence. Exercise Advisory and Required without silently changing deployed policy. |

**The common measurement defect.** [Replay](rabs-replay/src/cli.rs#L1671) adds process spawn time to daemon probe latency for queue delay and marks a completed arm `Executed`. [The hit-rate calculation](rabs-replay/src/benchmark_report.rs#L306) counts `CacheHit`. An executed Cargo process may contain both real compiler starts and served actions. The arm alone cannot classify them. Reopened `bd-qyobv` requires actual enqueue/admit timestamps and terminal action disposition joined by identity. Count attempted, accepted, executed, delivered, refused and unknown cases separately. A failed materialization cannot count as a delivered hit.

### Coverage of the original product goals

Numbers refer to [native milestones §§150–166](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L4934) and [the product definition in §206](COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md#L6683). A leading dot abbreviates `remote_compilation_helper-rabs-root-4pidu`. Existing milestones retain their original acceptance and kill criteria. New and reopened work identifies gaps that completing the previous open queue would have left.

| # | Goal | Assessment | Work and decisive evidence |
|---|---|---|---|
| 1 | M0, S7, S8 deployable and invisible wrapper | **Critical, partial.** Real processes exist. Receipt coverage and sustained safety are unproven. | `bd-n8qt3` installs matched binaries in a canary. `bd-qj90h` precedes `bd-rb754`. Require seeded faults, 24 hours of agent load and the full continuous shadow week, preserving every missing ID and stock comparison. |
| 2 | M1, M10 canonical inputs and IDE checks | **Critical, partial.** Canonical workspace support varies by class. [Launch policy](rabs-action/src/rust_analyzer_launch.rs) exists. No opted-in IDE caller was found in the launcher. | .12.2 proves actual kernel enforcement and observed closure below the 2% budget. **New .12.3 → .12.4** connects opt-in checks and compares a real language server across edits, cancellations and fallback. Keep ordinary IDE activity local by default. |
| 3 | M2, M6 process ownership, root permits and fleet singleflight | **Critical, partial.** [Daemon startup](rabsd/src/main.rs#L1297) connects local regions. [Separate server modes](rabsd/src/main.rs#L957) alone cannot establish one default authority across dispatchers. | .8 and .42 must show two independent edges, one producer, fenced stale authority, bounded jobserver use, cancellation, restart and zero leaked obligations. Include provisional descendants and competing destinations. |
| 4 | M3 atomic publication, retention and crash recovery | **Major, partial.** A durable coordinator and janitor run. Backend choice, latency and recovery still require separate evidence. | `bd-jl416`, **.43**, .8. Compare actual backends, restart under publication and GC races, check quarantine, pins and generation non-reuse. Keep authority unchanged without differential evidence. |
| 5 | M4 first served class | **Critical, functional subset with a measured loss.** Cross-root key fragmentation and full-project costs remain material. | `bd-jwes2`, .6.1 and `bd-yb4ib`. Repeat the real population, verification and hit ladder across paths. Compare byte identity and skipped compiler counts. Require <50 ms small hits plus unavoidable filesystem cost and <2% admitted non-tiny miss overhead. Retain the separate tiny-command bound. |
| 6 | M5 native dependencies and exact link | **Major, partial.** [Native and link integration](rabsd/src/coord/live_dependency/native_link.rs) now exists. Qualify its use by ordinary Cargo. | .7 must demonstrate a working linked binary and actual skipped native work, then invalidate on header, configuration, library and search-path changes. Compare diagnostics, exit, bytes and behavior. |
| 7 | M7–M8 native ATP control and data | **Critical, partial.** Standalone object service and coordinator commands exist. The production route, transport parity and sustained multi-host behavior need evidence. | .9, .10, .42 and [ADR 007](docs/adr/007-asupersync-revision-pin.md). Trace the negotiated transport on separate hosts, including fallback, reconnect, resumable transfer, backpressure, corruption and terminal release. Keep TLS/TCP and native QUIC results distinct. |
| 8 | M9–M10 canonical command and workspace execution | **Major, partial.** [Bounded command caching](rabsd/src/coord/canonical_local.rs#L215) and [workspace cache reporting](rabsd/src/coord/canonical_local.rs#L2532) exist. A prior interrupted suite gives no complete verdict. | .11.1, .11 and .12. Finish all canonical cases on matched binaries. Require stock parity across fresh, edit, relocation, error, early metadata, stale SDK and uncertain delivery, with explicit admission per class. |
| 9 | M11–M12 build-script and test-result reuse | **Major, incomplete.** Policy and execution support do not establish safe result reuse. | .12.2 precedes .13.1 and .14.1. Exercise actual build scripts and Cargo/nextest runners with changing environment, file reads, side effects, flaky and failed tests. Prove bypass where inputs cannot be bounded. |
| 10 | M13 branch switching ≥3× | **Deferred after loss.** [Snapshot results](benchmarks/M13_BRANCH_PING_PONG_REPORT.md) show 0.38× check and 0.28× build against exact-artifact reuse. | .15 retains the original kill decision. Keep shared serving off. Reconsider only with new paired evidence against exact artifacts and stock including storage costs. |
| 11 | M14 useful prewarm | **Unproven.** Watcher availability cannot establish foreground benefit. | .16 and .42. Use actual events and paired off/on traces. Require better foreground tails with bounded wasted CPU, bytes and storage. Foreground demand preempts speculation. |
| 12 | M15 inspect and explain a specific result | **Major, partial.** [Current why commands](rch/src/commands/why.rs#L36) support action, explicit miss comparisons, refusal and fragmentation. A supplied pair cannot identify which prior entry a live request considered. | **New .17.2 → .17.3 → .17.4.** Link operation, action, object and worker decisions. Verify read-only explanations, real critical paths, evicted history, namespace separation and unknown lineage after restart. |
| 13 | M16 frontier and warm served fraction >90% | **Unproven.** Serving telemetry remains descriptive pending review. | `bd-qyobv`, .18 and .18.1. Reconcile eligible rustc invocations against actual terminal delivery and compiler starts. Review frontier items independently and retain explicit deferrals. |
| 14 | W2 end-user gains across the corpus and fleet | **Critical, unproven.** Scheduler simulations, historical single-host results and loopback tests cannot establish distributed throughput. | `bd-3wscg` owns median ≥3× and p90 ≥2× edit/check/test. `bd-hjhe3` owns ≥3× useful throughput for 15 agents. **New .44** owns ≥1.5× cold wide workspaces after .8, .11, S8 and replay repair. |

### Operational requirements for a reversible canary

These are additional gaps for the operator running S7, S8 and W2. Keep this section until an isolated candidate has demonstrated recovery, rollback and trustworthy corpus selection.

| # | Target | What prevents qualification |
|---|---|---|
| 15 | B006 storm classification | **Wrong time origin.** [The recorder](rch/src/hook/rabs_recorder.rs#L107) timestamps after completion. [The overlap calculation](rabs-replay/src/scenario_labels.rs#L118) uses that value as a start. Capture launch time and version its meaning before selecting workloads. |
| 16 | B007 corpus custody | **Partial.** [Size rotation](rch/src/hook/rabs_recorder.rs#L155) cannot apply [age, reference and export policy](docs/rabs-corpus-policy.md#L32) to accepted records. Distinguish the bounded spool from retained evidence. Verify pins, minimization, redaction and approval before any export. |
| 17 | R009 and R012 compatibility and rollback | **Critical, incomplete.** The release rejects `rch doctor --fleet` and offers no RABS mode command. [Orchestration](rabs-protocol/src/rolling_upgrade.rs#L236) changes model state. Demonstrate compatibility across real versions, then prove a scoped rollout and one-command rollback survive service restart. |
| 18 | H012 and R004 quarantine recovery | **Critical, partial.** [Release validation](rabs-cas/src/metadata_store.rs#L4605) needs to distinguish a new incident on the same subject. [CLI tests](rch/src/commands/rabs_gc.rs#L2400) seed evidence directly. Produce verified repair evidence through the operator path and reject reuse after recurrence. |
| 19 | T001 and T053 test evidence | **Partial.** [Coverage collection](rabs-protocol/tests/coverage_ledger.rs#L25) scans source for test markers. Cross-check the full set of compiled suites and distinguish selected, executed, skipped and failed tests. Check causal diagnostics through the real test runner. |
| 20 | M9 bounded cache activation | **Partial.** [The local profile](rabs-cli/src/cargo_profile.rs#L980) rejects the daemon's documented `whole_command_cache` field. Carry the validated local setting to the service and verify both permitted and excluded work. Keep remote callers outside the policy decision. |
| 21 | R013 incident response | **Unproven.** [The handbook](docs/rabs-incident-runbooks.md#L365) labels rehearsal steps verified. [Structural checks](rabs-protocol/src/incident_bundle.rs#L660) cannot prove command availability. Rehearse all operations on disposable, isolated test data and mark unavailable actions explicitly. |
| 22 | R005, R006 and H023 storage maintenance | **Critical, partial.** [Operator planning](rch/src/commands/rabs_gc.rs#L240) builds a partial view and raises a zero budget to one. [Physical reclamation](rabsd/src/janitor/reclaim.rs#L1) requires exclusive ownership, fresh protection checks and durable intent. Reconcile through that owner. Measure physical bytes, metadata changes and bounded detail separately. Exercise scheduled verification with a damaged replica. |
| 23 | Required policy on warm workers | **Critical, partial.** [Reuse validation](rch-wkr/src/worker_cache/prepare.rs#L628) accepts dependency service and pool evidence without comparing the requested build and authorization to [the actual serving daemon](rabsd/src/coord/live.rs#L5355). Require matching policy for existing sockets as well as fresh startup. |

#### A single canary, from attachment through recovery

Use the same isolated two-generation fixture for the operator running .36.9, .36.12 and .36.13. Start an Advisory daemon, change the requested build and authorization to Required, then attempt a no-start attachment. Demand explicit ineligibility without changing or stopping the original daemon. Next start a matching service, run a verified dependency hit and compare the delivered bytes to stock. Repeat with a deliberately unavailable peer. Verify that rollback restores the previous route after restart without duplicating running work. A profile string claiming containment is a recommendation until an actual transition is observed.

On the same owned fixture, inject a bad replica, detect it through .26.23, inspect it through .36.4 and prove a matching replacement. Repeat the incident on the same subject and reject the first repair receipt under .26.12. Race a fresh pin or an incomplete inventory against .36.5 and .36.6. A displayed list limit of zero must preserve full totals, while a work budget of zero permits zero mutations. Never exercise these mutations on a shared store.

#### Boundaries that must survive restart

| Boundary | Positive case | Negative or recovery case |
|---|---|---|
| Recorder → replay | Exact, authorized, reconstructable input and an independent output digest | Unicode, escaping, compound shell input, redaction and unknown legacy timing. [Presentation argv](rabs-replay/src/lib.rs#L71) must never be treated as executable merely because it can be joined into a string. |
| Local launcher → canonical service | The same bounded read-only profile succeeds through both native local entry points, including a retained launch | A client cannot widen a remote server policy. Reject unsupported wire revisions with the actual compatibility reason. Verify daemon restart and stale service identity. |
| Delivery → quarantine → operator | Extend [the mixed-replica case](rabsd/tests/delivery_archive.rs#L375) from successful fallback to visible damage, verified repair, release and restored collection eligibility | The location flag set at [restore](rabsd/src/coord/delivery_archive.rs#L258) and the separate quarantine rows must agree. Neither a durable locator nor a supplied string proves verified bytes. A new incident invalidates prior evidence. |
| Maintenance → storage | One exclusive owner carries a complete inventory and live roots from decision to mutation | Failed directory reads, a truncated listing and mismatched path representations must never imply absence. Check old-schema inspection without migration, journal creation, repair or writes. |
| Incident → operator guidance | Bind the action actually performed to a revision, subject and observed outcome | [Generated defaults](rabs-protocol/src/incident_bundle.rs#L211) cannot establish successful containment. Mark absent evidence explicitly and rehearse all 13 classes using real or safely isolated adverse controls. |

Treat incomplete evidence as a reason to withhold qualification. Keep healthy fail-open compilation available where the original policy permits it. Avoid changing serving defaults or shared storage to demonstrate a control.

#### How to falsify a W2 result before trusting it

- **Time origin.** Two jobs running over [0, 100) and [100, 110) have peak overlap one. Substituting completion for start yields [100, 200) and [110, 120), an apparent peak of two. Use measured starts, end-before-start ordering at ties and monotonic elapsed times within a host. Never order raw monotonic values from different hosts. With uncertain clock offsets report the minimum and maximum possible concurrency. If those straddle 15, withhold the 15-agent classification.
- **Reuse.** At the action boundary count a delivered hit only after validated materialization and a proven compiler skip. Count actual starts, refusals and unresolved cases separately. For H hits and U unknowns among N eligible requests, the compatible served fraction spans H/N to (H+U)/N. Zero eligible requests give no estimate. An interval crossing 90% leaves that telemetry claim unresolved.
- **Divergence.** Run the original eligibility and sampling policy against recorded, stratified, independently checked deliveries. Recheck the promotion decision after restart and duplicate receipts. Keep sampling checkpoints distinct from evidence earned on a specific class and binary. Any observed incorrect serve still blocks promotion, irrespective of throughput.
- **Speed.** Pair live runs by workload, cache state, toolchain, host cohort and order. Resample whole sessions to preserve correlated edits. Compute p90 from the per-arm distributions within each replicate. Keep the ratio of p90s separate from p90 of pairwise ratios. Publish every excluded, contended and missing arm. Report a loss even when a smaller component improved.

#### Independent checks and their prerequisites

| Consumer | Required checks before drawing the conclusion |
|---|---|
| Store operator, .48 | .47 supplies the exclusive owner. .26.12, .26.23 and .36.4–.36.6 cover incident identity, periodic scrub and operator commands. Compare physical files and durable state to the actual operator view. |
| Replay and release, .49 | .20.6 and .20.7 supply start times, admissible inputs and retained evidence. Verify against independent workload starts before B013 uses the corpus. |
| Canary operator, .50 | .46 checks attachment, .36.9 checks fleet skew, .36.12 controls scope and rollback, and .36.8 plus .36.13 bind evidence to the runbooks. Test an unavailable peer and a successful recovery. |
| Test runner, .51 | .38.1 and .38.53 supply compiled inventory and actual suite events. Reconcile omissions, failed and interrupted cases without discarding the original exit code. |
| Cargo user, .52 | After .11.1, repeat the bounded profile through both installed frontends, including restart, changed source, an excluded operation and a refused remote policy override. |

### Order of work and stop conditions

1. **Repair measurement in parallel with provisioning.** Start `bd-qj90h`, `bd-qyobv` and .43 now. Pin source, binaries, input, workload strata and clocks. Report missing observations explicitly. Resolve S7 delivery and ownership before any sustained canary.
2. **Exercise the actual release decision.** B013 consumes measured replay. **New .45** joins B013, .43 and both reopened evidence tasks in an isolated wrapper → daemon → compiler → replay → staging test. Require a passing control and one-fault rejection cases against independently counted processes, verified bytes and declared denominators. A manually supplied healthy count cannot repair a missing observation.
3. **Make a fleet decision only on equivalent work.** For W2 use randomized pairs in one invocation with stock, live ordinary RCH, candidate and A/A. Include setup, queue, transfer, verification, delivery, release and failed attempts. Report per-project ratios, dispersion, tails, host pressure and retained storage. Stop expansion on divergence, unexplained gaps, lost ownership or a failed target. Preserve losses. Keep manual opt-out available until R012 demonstrates a real rollback.

The [core RCH review](PLAN_TO_MAKE_REMOTE_COMPILATION_HELPER.md) covers a separate false-success path in `rch exec`. For any RCH-backed arm, verify the expected payload actually started or was served under a recorded decision. Exit zero alone cannot qualify it.

---

## Reality check, gap analysis, and ambition-upgraded bridge plan — updated November 27, 2026

**Assessed revision:** `main` @ `3c96f315` (2026-11-27). Every claim below is verified directly against source files, manifests, live host state, and test execution — not docstrings, roadmap narratives, or closed-bead counts.

### Executive Truth (Zero-Spin Summary)

- **Bead-completion illusion vs code reality:** 516 RABS beads (nearly all Epic A–T children) are closed, while Milestones M4–M16, S7 (`bd-n8qt3`), S8 (`bd-rb754`), and W2 (`bd-yb4ib`, `bd-hjhe3`, `bd-3wscg`) sit open as **epic-level shells with zero open child tasks**. Between Nov 7 and Nov 27, major unrecorded progress landed in code (`rabs-cli` native Rust `cargo-rabs`/`rabs-cargo`/`rabs-recover`, native `rch-wkr worker-cache`, remote workspace library/DAG caching across 24+ classes in `rustc_request.rs`, live SQLite `rch why action|miss`, live `rch advise`, resumable uploads/downloads, nextest, multi-target, and 18,938 live corpus records on disk) — yet **121 of 231 foundation modules (~52%)**, **10 of 13 `rabs-scheduler` modules (75%)**, **7 of 15 `rabs-asupersync` modules**, and **100% of `rabs-replay`** remain library+tests-only with zero live binary callers.
- **Immediate red gates on `main`:**
  1. `rabs-protocol/tests/dependency_budget.rs` (A012, P0 `in_progress`) is violated in manifests: `rabs-sandbox` (8 > 4), `rabs-asupersync` (5 > 3), `rabsd` (17 > 13), `rabs-wkr` (13 > 9, including an completely unused `rabs-action` dependency!).
  2. `cargo fmt --check` fails on 19 RABS files + 5 RCH files.
  3. `rabsd/tests/canonical_check_local.rs:9569,9733` emits 2 `unused_mut` warnings that break `cargo clippy --workspace --all-targets -- -D warnings`.
  4. `bd-wwuez` (`rabsd` test compilation) was fixed in `e22efa85` and verified compiling (`cargo check --workspace --all-targets` exit 0 on `vmi1152480`), but remains open.
  5. `rabsd/src/coord/canonical_local.rs:2119` and `service.rs:1014` still hardcode `"workspace_cache":false` even though `rustc_request.rs:673–776` actively caches eligible workspace library/DAG units when remote workers are configured.
- **Shipped reality:** Latest published release (`v2.1.36`/`v2.1.37`) ships zero RABS binaries. `remote_compilation_helper` is not registered in DSR config. `install.sh --with-rabs` still hard-requires Python 3.9+ (`scripts/install-rabs` + inline `python3` probe), directly violating RULE 0.75.

---

### Vision Checklist (20 Testable Goals at `3c96f315`)

| # | Testable Vision Goal | Source | Status | Severity | Bead Coverage | Code Ground-Truth Evidence |
|---|---|---|---|---|---|---|
| 1 | Workspace compiles, passes `fmt`, `clippy -D warnings`, A012 dependency budgets, `rabsd` tests | `AGENTS.md`, A012 | `REGRESSED` | Critical | `rabs-root-4pidu.19.12` (A012), `bd-wwuez` | `cargo check --workspace --all-targets` passes (2 `unused_mut` warnings in `canonical_check_local.rs`); `cargo fmt --check` fails (24 files); A012 direct dep budgets exceeded in 4 crates (`rabs-wkr` has unused `rabs-action`). |
| 2 | **RULE 0.75 Rust-Only RABS:** zero Python in runtime, installer, deploy, bench, or guard blind spots | `AGENTS.md` RULE 0.75 | `PARTIAL` | Critical | **`NO_BEAD`** | Runtime (`rabs-cli`, `rch-wkr worker-cache`, `rabs-wrap`, `rabsd`, `rabs-wkr`) is 100% Rust. **Gap:** `install.sh --with-rabs` requires Python 3.9+ (`scripts/install-rabs` 1,594 LOC sending Python over SSH); `no_python_guard.rs` is blind to extensionless scripts (`install-rabs`, `cargo-rabs`, `rabs-recover` = 4,955 LOC!); `scripts/rabs_layer0_bench.sh` (1), `layer0_render.rs` (5), and 24 RABS `.py` files remain. |
| 3 | Tiny `rabs-wrap` (`<10ms` p95, `panic=unwind` I49, early `.rmeta` replay I12, nested wrappers) | Plan §10.10, §150 | `PARTIAL` | Major | Closed M0/C; `bd-rb754` | 3 runtime deps, circuit breaker, `metadata_protocol=1` wired live, `wrapper-release` has `panic=unwind`. Nested wrappers pass-through only; `rabsd/src/edge/shadow.rs` has 7 placeholder components; `rabs-wrap/Cargo.toml` comment still says `panic=abort`. |
| 4 | Canonical execroot & hermetic Linux sandbox + low-overhead observed-input closure | Plan Part VII–VIII, §151 | `PARTIAL` | Major | Closed M1/D/E; **`NO_BEAD`** for strictness/tracer | Linux `bwrap` + `--unshare-net` wired live in `rabsd`/`rabs-wkr`. **Gaps:** host `/usr` RO mounted unconditionally while `satisfies_strict_hermetic_linux()` returns `true`; Landlock probed never applied; `cgroup_envelope.rs` unused in `rabs-wkr`; `observation.rs` 0% wired & `strace`-only (+134.5% overhead); macOS has 0 canonical execroot. |
| 5 | Asupersync-native runtime island & unified daemon region tree | Plan Part V, IX, §152 | `PARTIAL` | Major | Closed M2/G; **`NO_BEAD`** for runtime proliferation | `daemon_runtime.rs` & `worker_transport.rs` use real `asupersync 0.5.0`. **Gaps:** 13/15 `rabs-asupersync` modules don't import `asupersync` (7 dead); `telemetry` region is empty stub; `rabsd`/`rabs-wkr` spawn fresh per-thread `RuntimeBuilder::current_thread()` (incl. per TLS session in `remote_service.rs:505`), bypassing `nested_runtime_prohibition.rs`; `ActionActorHost` (`Actor`) is test-only. |
| 6 | Durable CAS, metadata abstraction, packing/chunking & FrankenSQLite gate | Plan Part XI, §153 | `PARTIAL` | Major | Closed M3/H; **`NO_BEAD`** for pack/fsqlite gating | `RusqliteEngine` WAL `meta.sqlite` + atomic publish + pins + GC + quarantine + reconcile wired live. **Gaps:** `FsqliteEngine` & `authority_gate` have 0 live callers yet unconditional `fsqlite` leaks `asupersync` into `rch`; `pack`/`chunking`/`compression_policy`/`sparse_writer`/`l1_cache` 0% wired. |
| 7 | Registry/git dependency action cache with high cross-worktree hits & `<50ms` hit / `<2%` miss | Plan §154, §204 | `PARTIAL` | Critical | `rabs-root-4pidu.6` (M4), `bd-jwes2`, `bd-yb4ib` | Local metadata + remote `.rlib`/metadata serving wired live (default OFF). **Gaps:** `bd-jwes2` classic shared `deps/` layout fragments stable Cargo keys across worktrees (1/25 hit); whole-project warm RCH run slower than ordinary RCH (27.98s vs 22.80s); `bd-yb4ib` `PENDING`. |
| 8 | Native `CC`/`CXX`/`AR` subcompiles & exact link cache | Plan §155 | `UNWIRED` | Major | `rabs-root-4pidu.7` (M5, 0 children) | `native_wrappers`, `native_header_closure`, `link_invocation`, `linker_profiles`, `link_bundle` have 0 live callers. Only static `.a` archive closure inside rustc `.rlib`s (`native_archives.rs`) is live. No native/link wrappers exist. |
| 9 | Authoritative coordinator, cross-edge singleflight & global resource scheduler | Plan Part XII, §156 | `PARTIAL` | Critical | `rabs-root-4pidu.8` (M6, 0 children), `bd-hjhe3` | Single coordinator fencing + coordinator-side Cargo sharing (`--canonical-compile-remote-service`) live. **Gaps:** 10/13 `rabs-scheduler` modules (75%) unwired (`cross_edge_registry`, `hard_exclusions`, `health_policy`, `break_even`, `critical_path`, etc.); all 8 `CoordLive` root-broker methods test-only; no multi-host independent `rabs-edge` -> `rabs-coord`; `bd-hjhe3` `PENDING`. |
| 10 | Native ATP control plane (`RABS/1 over ATP/0`) & object data plane with control-under-bulk isolation | Plan Part X, §157–158 | `PARTIAL` | Critical | `rabs-root-4pidu.9` (M7), `.10` (M8) (0 children) | Real TCP + mTLS + SPKI-pinned `AtpFrameCodec` (`FrameType::Control` JSON lines) wired live. **Gaps:** ZERO QUIC/UDP, ZERO stream multiplexing, bulk chunks ride as 64 KiB hex-in-JSON inside `FrameType::Control` on the same TCP stream; `object_transfer`/`control_reserve`/`zero_rtt_policy` are uncalled toy structs; no multi-host ATP-vs-rsync benchmark. |
| 11 | Whole-command canonical remote execution over ATP | Plan §159 | `PARTIAL` | Major | `rabs-root-4pidu.11` (M9, 0 children), `bd-cargo-rabs-stdin` | Direct/daemon worker + remote coordinator canonical execution support `build`/`check`/`clippy`/`doc`/`test`/`nextest`/`run`/`bench`, multi-target, captured stdin, resumable transfers, live stderr, `TargetCache`. Execution-only (`CargoWholeCommandBounded` cache unimplemented); full suite & multi-host parity open. |
| 12 | Workspace `rustc` action plane with minimal closed-view & pipelining | Plan §160 | `PARTIAL` | Critical | `rabs-root-4pidu.12` (M10, 0 children), `bd-3wscg` | **Major unreported progress:** 24+ workspace library/DAG/generated/native/terminal metadata & rlib classes ARE wired into remote `rabs-wkr` caching (`rustc_request.rs:673–776`). **Gaps:** `canonical_local.rs:2119`/`service.rs:1014` still hardcode `"workspace_cache":false`; observed-input minimal closure unwired; workspace executables & proc-macro consumers stay fresh-only; `10^5–10^6` shadow & `bd-3wscg` `PENDING`. |
| 13 | Build-script run caching & hermeticity | Plan §161 | `UNWIRED` | Major | `rabs-root-4pidu.13` (M11, 0 children) | `docs/rabs-n001-feasibility-matrix.md` shows launcher-shim NO-GO on stable/beta (120s stall); canonical-driver seam unproven. All M11 cache modules have 0 live callers. Only post-hoc `OUT_DIR` capture for downstream `rustc` works. |
| 14 | Test-result cache (admitted side-effect-closed tests + nextest) | Plan Part XV, §162 | `UNWIRED` | Major | `rabs-root-4pidu.14` (M12, 0 children) | `canonical_local.rs:2113` hardcodes `"test_result_cache":false`. All 11 test-cache modules + `nextest_runner`/`nextest_serving_gate` have 0 live callers. Zero target-runner binary exists. |
| 15 | Incremental time travel (portable chunked incremental snapshots + ancestry) | Plan §163 | `PARTIAL` | Medium | `rabs-root-4pidu.15` (M13, 0 children) | Worker-local private `TargetCache` (incl. `incremental: true`) works on one worker, not portable CAS snapshots. `ancestry_index`, `ancestor_selection`, `incremental_gate`, `edge/snapshot_lineage` have 0 live callers; `live_dependency.rs:1805` hardcodes `incremental_snapshot: None`. |
| 16 | Speculation, critical-path scheduling & edit/git/CI prewarm | Plan §164 | `UNWIRED` | Medium | `rabs-root-4pidu.16` (M14, 0 children) | `CoordLive` speculation/prewarm/ROI/default-on-gate methods (`live.rs:2185–2871`), `edit_watcher.rs`, `critical_path.rs` have 0 live callers (100% test-only). Zero production event sources wired. |
| 17 | Fragmentation analyzer, `rch why`, `rch advise` & live observability | Plan §165 | `PARTIAL` | Major | `rabs-root-4pidu.17` (M15, 0 children) | `rch why action|miss|refusal` and `rch advise` (`cargo metadata` + `--timings`) are live. **High-leverage unwired code:** `rabs-key/src/{fragmentation, fragmentation_analyzer, fragmentation_dashboard, why, inspect, dag_browser}.rs` + `rabs-protocol::dashboards::ServedFractionTelemetry` have 0 CLI callers; `rch advise` omits proc-macro & test-dominance inputs; `rch rabs inventory` passes `None` for L1. |
| 18 | Evidence-gated frontier review (proceed/kill decisions) | Plan §166 | `NOT_STARTED` | Minor | `rabs-root-4pidu.18` (M16, 0 children) | No proceed/kill review executed; no REAPI gateway, RaptorQ/multipath WAN experiments, or cross-worker nested dispatch. |
| 19 | Runnable replay corpus harness & §6 quantitative gate enforcement (W2) | Plan §6, Part XX | `PARTIAL` | Critical | `bd-yb4ib`, `bd-hjhe3`, `bd-3wscg`; **`NO_BEAD`** for CLI | Live hook recorder collected **18,938 real invocations (10.6 MB)** in `~/.cache/rch/rabs-corpus/invocations.ndjsonl`, **but `rabs-replay` has 0 binary, 0 live callers, no paired stock-vs-RABS runner**, and 8/12 `BenchmarkReport` groups are hardcoded `NotInstrumented`. 8/11 `GATE_LEDGER.md` rows remain `PENDING`. |
| 20 | DSR release packaging, fleet rollout, stranded-work reconciliation & 24h/7d soak | Bridge S7/S8 | `PARTIAL` | Critical | `bd-n8qt3` (S7), `bd-rb754` (S8), `bd-qifta`; **`NO_BEAD`** for DSR registration | Zero RABS binaries in v2.1.36/37 release; no DSR registration; `scripts/rabs_fleet_deploy.sh` defaults to `target/release/rabs-wkr` (not `daemon-release`); `bd-qifta` strands +31k lines on `mac-studio`; 24h/7d shadow soak never run. |

---

### Ambition-Upgraded Bridge Execution Order (3 Ambition Rounds Synthesized)

Rather than writing new speculative layers while 52% of foundation modules and 75% of scheduler modules sit dead, the optimal path to **finishing RABS completely** follows four tightly sequenced waves:

#### Wave 1 — Restore Red Gates & Wire High-Leverage Finished Code (Immediate Bang-for-the-Buck)
1. **Close red gates & hygiene (`A012`, `bd-wwuez`, fmt, clippy, Python quick wins):** Verify/close `bd-wwuez`; remove unused `rabs-action` from `rabs-wkr/Cargo.toml`, unify `rustix` version, update reviewed `dependency_budget.rs` budgets & rationale so `A012` passes cleanly; fix `canonical_check_local.rs` `unused_mut` warnings and workspace RABS `cargo fmt` drift; remove Python from `scripts/rabs_layer0_bench.sh`, ratchet `no_python_guard.rs` down, and close its extensionless Python script blind spot (`install-rabs`, `cargo-rabs`, `rabs-recover`) so zero new extensionless Python can ever enter; fix `scripts/rabs_fleet_deploy.sh` default `daemon-release` binary path & stale `rabs-wrap/Cargo.toml` comment.
2. **Wire M15 live fragmentation, telemetry & corpus-aware `rch advise`:** Add read-only WAL snapshot queries in `rabs-cas/src/action_inspection.rs` (`inspect_fragmentation_window`, `inspect_cas_telemetry`); wire **`rch why fragmentation`** (driving `rabs_key::fragmentation::{aggregate, top_fragmenters}` over real `meta.sqlite` breakdowns, privacy-safe opaque digests only), **`rch rabs telemetry`** (driving real publication/serving/quarantine/divergence/GC/receipt counters + `ServedFractionTelemetry`), and **`rch advise --cas-root / --corpus`** (integrating live CAS fragmentation + real `invocations.ndjsonl` test-duration/proc-macro signals where present, preserving honest `evidence_limits`).
3. **Ship runnable `rabs-replay` CLI binary over the 18,938-record live corpus:** Add a zero-extra-dependency binary to `rabs-replay` (`inspect`, `stratify`, `pair`) that ingests real `~/.cache/rch/rabs-corpus/invocations.ndjsonl`, reports real tool/exit/latency/overlap-storm/redaction distributions, runs `rabs-replay` stratification, and executes paired `stock` vs `rabs-wrap`+`rabsd` runs with A/A variance control and byte-parity verification — directly unlocking `bd-yb4ib`, `bd-hjhe3`, and `bd-3wscg`.
4. **Fix truthful M10 `workspace_cache` reporting:** Update `rabsd/src/coord/canonical_local.rs` and `service.rs` so the event JSON truthfully reports when remote workspace library/DAG caching is active vs execution-only, while preserving explicit `workspace_binary_cache: false` and `test_result_cache: false` non-claims.

#### Wave 2 — Zero-Python Native Rust Installer, Sound Cross-Worktree Key Convergence & Live Scheduler/Runtime Unification
5. **Port `scripts/install-rabs` to native Rust (`rabs-install` in `rabs-cli`) & remove Python from `install.sh --with-rabs` (RULE 0.75 + S7):** Native archive packaging (`--package` + `--require-source`), atomic generation install (`--from-archive`/`--from-bundle`/`--from-build`), read-only `--verify`, and SSH deployment using `rch-wkr`/`rabs-install` native receivers instead of embedded Python over SSH; eliminate `python3` from `install.sh --with-rabs`; port `layer0_render.rs` GDB test off Python and systematically port the 24 RABS `.py` tests to Rust integration tests.
6. **Solve `bd-jwes2` (classic shared `deps/` layout key coupling):** Narrow `-L dependency=` keying soundly for actions whose extern closure is backed by coordinator-committed action records + `-Zbinary-dep-depinfo` post-execution verification on supporting toolchains (falling back conservatively to full directory inventory whenever any extern lacks closure proof), recovering cross-worktree hit rates on stable Cargo.
7. **Wire `rabs-scheduler` into live `rabsd` placement & unify Asupersync runtime ownership:** Connect `hard_exclusions`, `health_policy`, `break_even`, and `critical_path` to `rabsd`'s worker-pool selection and wire `CoordLive`'s Cargo root-permit broker into live daemon admission; replace per-TLS-session OS threads + `RuntimeBuilder::current_thread()` in `remote_service.rs`/`standby.rs`/`prepared_jobs.rs` with tasks on the daemon's single owned Asupersync runtime, wire the `telemetry` region, and close `nested_runtime_prohibition.rs`'s blind spot; feature-gate `fsqlite` in `rabs-cas` (`#[cfg(feature = "fsqlite")]`) so `rch` stops pulling `asupersync` transitively until FrankenSQLite passes H024 cutover; wire `rabs-cas::{pack, compression_policy}` for compact `.rmeta`/dep-info storage.
8. **Reconcile stranded `mac-studio` work (`bd-qifta`) & register DSR split-profile release (`bd-n8qt3`):** Harmonize `d26d4556`, register `remote_compilation_helper` in DSR building `wrapper-release` (`rabs-wrap`, `cargo-rabs`, `rabs-cargo`, `rabs-recover`) + `daemon-release` (`rabsd`, `rabs-wkr`, `rabs-cargo-root`, `rabs-delivery-cas`), publish a signed canary archive, and execute S8 (`bd-rb754`) fault-injection + 24h/7d shadow soak on real hosts.

#### Wave 3 — Native Multiplexed ATP Transport, Real Kernel Hermeticity & Remaining Served Classes (M5, M7–M8, M10–M14)
9. **True multiplexed ATP control-vs-bulk transport (M7/M8):** Replace single-stream hex-in-JSON bulk transfers inside `FrameType::Control` with genuine Asupersync native QUIC (or multiplexed control/data framing with reserved control credit & backpressure), verify control latency under bulk saturation, and run paired multi-host ATP-vs-rsync benchmarks.
10. **True cross-edge fleet coordinator (M6) & low-overhead (<2%) kernel hermeticity (M10/M11/M12):** Wire `rabs-scheduler::cross_edge_registry` into an explicit remote `rabs-edge` <-> `rabs-coord` protocol so 2+ distinct edge hosts collapse onto one primary attempt lineage; enforce Landlock + cgroup v2 in `rabs-wkr`, bind host-runtime epoch explicitly instead of falsely reporting `satisfies_strict_hermetic_linux() == true` over host `/usr`, and replace +134.5% `strace` with a low-overhead `fanotify`/`seccomp-notify`/eBPF observed-input tracer for minimal enforced closures.
11. **Expand served action classes with real end-to-end wrappers (M5, M11, M12, M13, M14):**
    - **M5:** Ship tiny `CC`/`CXX`/`AR`/linker wrapper entrypoints driving `rabs-key::{native_wrappers, native_header_closure, link_invocation}` + `rabs-cas::link_bundle`.
    - **M10 completion:** Expand remote workspace caching from library/DAG units to minimal-closed workspace binaries & proc-macro consumers after low-overhead input observation + `10^5` shadow gate.
    - **M11:** Resolve N001 at the canonical Cargo-driver seam (not the stalled launcher-shim path) and wire `build_script_cacheability`/`post_state_replacement` for `>80%` registry build-script coverage.
    - **M12:** Ship a real Cargo/nextest target-runner wrapper driving `rabs-key::test_*` + `nextest_serving_gate` with side-effect isolation and periodic fresh full-suite verification.
    - **M13:** Wire content-chunked portable incremental snapshots (`ancestry_index`, `ancestor_selection`, `incremental_gate`) and benchmark branch ping-pong (`>=3x` or invoke kill criterion).
    - **M14:** Connect `edit_watcher` + git/CI event hooks to `CoordLive`'s already-implemented speculation/prewarm/ROI engine behind `SpeculationDefaultOnPosture`.

#### Wave 4 — Quantitative W2 Gates & M16 Frontier Proceed/Kill Review
12. **Execute paired live-incumbent W2 gates (`bd-yb4ib`, `bd-hjhe3`, `bd-3wscg`) & update `benchmarks/GATE_LEDGER.md`:** Run `rabs-replay` on quiet drained windows with live incumbent (`stock`, `current-rch`) in the same invocation, A/A noise controls, zero divergence, and full denominators — reporting wins AND losses honestly.
13. **M16 Frontier Proceed/Kill Review:** Produce evidence-backed proceed/kill verdicts for REAPI gateway, RaptorQ/multipath WAN transfer, PGO/BOLT, macOS VM/chroot strict lane, and cross-worker nested dispatch.

*(Every wave item above is decomposed into granular, self-contained implementation + companion test/e2e beads in `.beads/issues.jsonl` with explicit dependency edges and zero cycles.)*

### Shipped & Verified Progress (2026-11-27 Checkpoint — Wave 1 Complete + Wave 2a M6 Live Wiring)

- **Wave 1.1 Red Gates & Rule 0.75 (`rabs-root-4pidu.19.25`, `rabs-root-4pidu.19.12` A012, `bd-wwuez` — CLOSED):**
  - Removed unused `rabs-action` dep from `rabs-wkr/Cargo.toml`, unified `rustix = 1.1.5` across RABS crates, reconciled A012 direct dep budgets (`rabs-protocol/tests/dependency_budget.rs`), updated stale `rabs-wrap/Cargo.toml` comment (`panic=unwind`), fixed `scripts/rabs_fleet_deploy.sh` default `target/daemon-release/rabs-wkr` path (`scripts/rabs_fleet_deploy_test.sh`: 197/197 pass), fixed 2 `unused_mut` warnings in `rabsd/tests/canonical_check_local.rs`, resolved 2 pre-existing strict-clippy errors in `rabsd` (`service.rs::receive_result`, `canonical_local.rs:5407`), and formatted workspace cleanly (`cargo fmt --check` exit 0).
  - Eliminated `python3` from `scripts/rabs_layer0_bench.sh` and hardened `rch-common/tests/no_python_guard.rs` with a shrink-only extensionless Python shebang scanner (`scripts/cargo-rabs`, `scripts/install-rabs`, `scripts/rabs-recover`), closing the blind spot (`no_python_guard`: 3/3 pass).
- **Wave 1.2 M15 Fragmentation, Telemetry & Corpus-Aware Advise (`rabs-root-4pidu.17.1` — CLOSED):**
  - Added read-only WAL snapshot inspectors `inspect_fragmentation_window` & `inspect_cas_telemetry` in `rabs-cas/src/action_inspection.rs` (schema 25 & 26 safe, zero file creation/mutation), zero-leak opaque-digest aggregation (`aggregate_borrowed`, `top_fragmenters_owned`) in `rabs-key`, and live CLI surfaces `rch why fragmentation`, `rch rabs telemetry`, and `rch advise --cas-root --corpus` (`rabs-key` 8/8, `rabs-cas::action_inspection` 19/19, `rch` 25/25 pass).
- **Wave 1.3 Runnable `rabs-replay` CLI & Live Corpus Inspection (`rabs-root-4pidu.39` — CLOSED):**
  - Added zero-extra-dep `rabs-replay` binary (`inspect`, `stratify`, `pair`, within A012 2-dep budget; `rabs-replay` 48/48 + `cli_binary` pass).
  - Live execution of `target/release/rabs-replay` against `~/.cache/rch/rabs-corpus/invocations.ndjsonl`: **18,959** parsed records (21 malformed, 3 redacted-argv, **0** secret markers), 10,855 exit-0 / 7,675 exit-nonzero / 429 signaled, **3,195,062,359 ms** (887.5 hrs) total wall time (`p50=29.8s`, `p90=467.7s`, `p95=863.2s`, `p99=1802.7s`, `max=6553.7s`), real compile-storm concurrency (`peak_overlap=12`, 14,790 overlapping = 78.0%), 10,855 intent-to-green loops (`p50=79.8s`, `p90=892.5s`, `p95=1643.2s`, 157 unresolved), 413 repos/worktrees, 4/10 tool contexts (`CargoWholeCommand` 18,932, `Nextest` 23, `NativeCc` 3, `Rustc` 1), stratified into 1,014 strata / 2,312 selected (cap 3/stratum).
- **Wave 1.4 Truthful M10 `workspace_cache` Reporting (`rabs-root-4pidu.12.1` — CLOSED):**
  - Replaced hardcoded `"workspace_cache":false` in `canonical_local.rs` and `service.rs` with truthful remote-pool-derived `workspace_cache` / `workspace_library_cache` plus explicit `workspace_binary_cache:false` and `cache_scope`.
- **Wave 2a M6 Live `rabs-scheduler` Placement & `CoordLive` Root-Permit Broker (`rabs-root-4pidu.8.1` — CLOSED):**
  - Wired all 4 `rabs-scheduler` policy modules (`hard_exclusions`, `health_policy`, `break_even`, `critical_path`) into live `DependencyWorkerPool::ready_worker_order` via `evaluate_worker_placement`, and wired `CoordLive`'s Cargo root-permit broker into `SharedRuntime::acquire_root` / `RootAdmission::drop`.
  - Fixed a real saturating-arithmetic overflow panic exposed in `rabs-scheduler/src/health_policy.rs` (`queue_depth * 10`) and hardened `break_even.rs` (`rabs-scheduler` 17/17, `rabsd` 36/36 pass).
- **Wave 2b M3/M8 Live H005/H021/K003 CAS Storage & Fresh-Eyes Hardening (`rabs-root-4pidu.10.1` — CLOSED; builds on `4a005c0f` `fsqlite` gating and `8f767b27` native `rabs-install` source-build phase):**
  - Combined with `4a005c0f`'s optional `rabs-cas/fsqlite` backend gating (keeping `fsqlite`/`asupersync` out of default `rabs-cas`/`rch` builds while preserving Rusqlite-vs-Fsqlite differential coverage under `--features fsqlite,test-support`), wired live H005 compression policy (`put_with_compression_policy`, `deflate-v1`), H021 small-object packing (`put_packed_members`, `pack-v1`), unified `read_verified_object` with non-quarantining `DecodedObject::UnsupportedEncoding`, encoded-representation bit-rot scrubbing (`verify_encoded_file_matches_layout`), deadlock-free non-nested `CoordL1Cache` (zero disk I/O on L1 hits, collision-free atomic `l1-inventory.snapshot` with accurate `live_entries`), `rch rabs inventory` L1 loading, and `rch rabs locate`/`verify` `pack-v1` support.
  - Hardened `rabs-replay` malformed `outcome_kind` counter accounting & `spread_pct`, `canonical_local` monotonic root-broker completion ticks, `rch advise` top-level Cargo value-taking & `=`-joined package flags, and restored `K004` rationale in `dependency_budget.rs` (`coverage_ledger`: 5/5).
- **Wave 2c M2/M6 Daemon Telemetry Region, ObligationDashboard Wiring, Client Runtime Consolidation & Hardened Nested-Runtime Gate (`rabs-root-4pidu.8.2` — CLOSED; builds on `9789d22e` single bounded `remote_service` runtime and `732ec12d` `poll_join` subsystem supervision + `Crashpack` receipts):**
  - Added `telemetry_work` and `LiveObligationTracker` (`ObligationDashboard`) to `rabs-asupersync/src/daemon_runtime.rs`, wired live `telemetry` subsystem work (`rabsd-telemetry-ready` / `rabsd-telemetry-drain` reporting `CoordLive::l1_stats()` + live obligation count) in `rabsd/src/main.rs`, and added `leaked_obligations` accounting to `ShutdownReceipt` (merged in `canonical_local.rs`) alongside `732ec12d`'s `poll_join` supervision and per-subsystem `Crashpack` receipts.
  - Consolidated duplicate `--job-*` client runtimes in `rabsd/src/prepared_jobs/{live,wait,follow}.rs` into `prepared_jobs::ClientSession`.
  - Closed the `nested_runtime_prohibition.rs` blind spot with a Rust-aware `#[cfg(test)]` stripper covering all 8 runtime-entry patterns (`RuntimeBuilder::current_thread`, `RuntimeBuilder::new(`, `block_on_top_level(`, `block_on_worker_runtime(`, etc.) plus anti-regression checks on `remote_service.rs`, `prepared_jobs/*`, and `secure_worker_delivery*`, and documented the truthful live-path vs deferred-policy module boundary in `rabsd/src/edge.rs` and `rabs-asupersync/src/lib.rs`.
  - Verified post-rebase across `rabs-asupersync` (188/188 passed, incl. all 17 `daemon_runtime` tests and `nested_runtime_prohibition` 4/4) and strict `clippy -p rabs-asupersync -p rabsd --all-targets -- -D warnings`.
- **Wave 2d Partial Progress on `rabs-root-4pidu.6.1` (Shadow 12-Slot Extraction) & `rabs-root-4pidu.41` (Rule 0.75 GDB-Python Removal) + Fresh-Eyes Pass 2 (`rabs-root-4pidu.6.1` IN_PROGRESS, `rabs-root-4pidu.41` OPEN):**
  - Replaced all 7 `shadow-v1:unresolved-until-phase-1` placeholder components in `rabsd/src/edge/shadow.rs` with real per-slot extraction driven by `rabs_key::invocation::parse` (handling `--extern`, `-L`/`-l`, `--cfg`/features/`--check-cfg`, `--target`, `--remap-path-prefix`/`-Z trim-paths`, `-C`/`-Z`/lints/`--cap-lints`, `--emit`/`--crate-type`/`--out-dir`/`-o`, volatile `--color`/`--diagnostic-width` presentation exclusion, and `--crate-name=build_script_build` classification, with unparsed fallback), keeping `projection_epoch = 0` and `grade = "shadow-upper-bound"` honest (`edge::shadow::tests`: 7/7 passed).
  - Eliminated all 5 embedded GDB-Python commands from `rabs-key/src/bin/layer0_render.rs` in favor of native GDB CLI (`set filename-display absolute`, `info line *$pc`, `print /d answer`, `continue`) and removed `rabs-key/src/bin/layer0_render.rs` from `PORT_DEBT` in `rch-common/tests/no_python_guard.rs` (`no_python_guard`: 3/3 passed; zero Python debt left in `rabs-key`).
  - Fresh-eyes Pass 2: invalidated stale L1 cache entries on `PublicationOutcome::Quarantined(_)` in `rabsd/src/coord/live.rs::commit_offer`; verified `cargo fmt --check` exit 0 and `cargo clippy --keep-going -j 2 -p rabs-key -p rabsd --all-targets -- -D warnings` exit 0.
- **Explicit non-claims (remaining open beads):** `rabs-root-4pidu.6.1` remains `in_progress` pending paired warm-RABS-over-RCH whole-project profiling against ordinary RCH (`27.98s vs 22.80s`); `rabs-root-4pidu.41` remains `open` pending `scripts/test_rabs_live.py` Rust port, `.py` suite coverage audit, and operator-approved `git rm` manifest; ignored Linux `bwrap` `canonical_check_local` E2E tests (`11.1`), legacy release packaging / retained images / SSH deploy (`40` remainder), live fleet rollout (`bd-n8qt3`/`bd-rb754`), and paired `rabs-replay pair` W2 gates (`bd-yb4ib`/`bd-hjhe3`/`bd-3wscg`) remain open.

---

## Previous assessment — November 4–7, 2026 (superseded where the November 27 section above differs)

**Active qualification checkpoint, November6 at09:55UTC:**

- [x] Repaired current-source native qualification DSRb63bc7b7 terminalSUCCESS0/
  2033s. Frozen f851-overlay-7ce350fd, full1769 tracked inputs. Actual
  wrapper-release production wrapper620360B/9d326cba, test binary1900888B/
  63a705a5; ALL121 wrapper cases121/121/zeroignored/5.09s, including all six
  substantive panic parents and their native socket/exec/unwind paths.
  Native transport binary440489800B/067da0a8, ALL17 worker_transport cases
  17/17/zeroignored/0.61s, including real loopback mutualTLS enrollment,
  wrong-role pins, cross-ALPN and untrusted-CA rejection. Combined Rustls
  artifact actually contains AWS-LC+Ring features. Test identities/protocol
  doubles retain their explicit unit-fixture class. Whole workspace fmt0/
  16.83s/check-alltargets0/647.98s/strictClippy-Dwarnings0/742.26s. Full1769/
  compiler/control14016B/10fd0fa9/all3 binaries before-after match. Every
  observed process census untruncated and drained. Final28260B/236c9a40.
  Fresh self-verification checked every predicate and current worktree's1768
  non-Plan files match the qualified snapshot exactly. Self-verification is
  recorded separately from independent release sign-off. Current source edit
  is one-word async ownership repair in an existing test helper. Originalf1
  compiler failure staysfailed, originalshipping CHECK ELF5s staysfailed,
  current full-daemon/all7/native5/fleet/performance/deployment remain open.

- [x] Actual shipping-profile user entrypoint DSR terminalSUCCESS0/189s.
  Captured Cargo invokes cargo rabs --rabs-canonical-local PROFILE -- check /
  check / build --bins through the exact frozen138461B/2da418fe launcher.
  ALL3 exit0,93.30/29.90/18.55s, fresh remote executions2/2/1 and advancing
  durable executed/released receipts, residual0. Returned4534792B/16695bb4
  program actually printed43, empty stderr. All3 clients/service/worker exit0,
  no forced shutdown. Clean worker final request1793951509579423605. Source1758,
  complete SDK5256/4270/1921340623B, ALL7/launcher/control20088B/6c1d99ac
  before/after match. Final21273B/5815a20e, producer19345B/c3c4a70b. Same-host
  private advisory-mode Linux proof, eligible metadata offloaded and other
  codegen explicitly local. No installation, latest-main or performance claim.
- [ ] Matching shipping-profile original native5 plus precise old-B1 negative
  FAILED, DSR a81b8962/native101/CLI6/798s, control37728B/b721429a,
  private runtime rv. Same source d4, matching
  original harness, source1067/component226/ALL7/compiler prerequisites and
  every original test assertion/clock preserved. Each candidate case once.
  - [x] Cold shared service1/1/zeroignored/186.2s, no observed owned residuals.
  - [x] Prewarmed service/restart1/1/zeroignored/182.4s, no observed residuals.
  - [ ] CHECK FAILED0/1/zeroignored/347.0s at every-eligible-unit assertion,
    remote3 versus required4. canonical_leaf edge ELF loader probe exceeded
    original5s and fell back locally while the other3 units executed remotely.
    Cargo0 does not qualify this case. This reproduces the intermittent loader
    blocker with the actual shipping profiles as well as generic release.
  - [ ] BUILD archive sampling/replay and actual delivered working binary UNRUN.
  - [ ] Shared flight/origin cancellation/surviving consumer binary UNRUN.
  - [ ] Precise old-worker productive-reconnect negative UNRUN after failure.
  - [x] Full1758/SDK5256/ALL7/harness/control after-audit matched. Clean worker
    journal final1793953472069155251 executed0/released/residual0; no observed
    owned processes remained. Compiler1067 prerequisite exists but the native
    controller did not reach its final joined compiler gate, field remainsfalse.
  - [ ] Inspect same-case ancestor-bound syscall samples to identify the loader
    boundary. Prior failing sample shows ldd descendant837021 accumulating
    kernelCPU58 to471ticks over4.14s, parent on anon_pipe_read and GNUwatchdog
    waiting. That is a lead, not a proven syscall or product repair. Preserve
    every original clock and the failed result. No unchanged retry earns green.
  Earlier generic-release dual-provider055ecbe1 remains FAILED. New explicit
  shipping-profile result cannot establish the cause or repair of its ELF5s
  stall, qualify a dual-provider daemon, latest main, fleet or performance.
- [x] Shipping CHECK syscall diagnostic98c712e1 settled DSR SUCCESS0/470s,
  actual original case1/1/zeroignored/408.9s. Control9747B/84d45877, source1758,
  fullSDK5256/tools/harness before-after match, no observed residuals.541 procfs
  samples/369669B/a0bd4d6f did not reproduce the high-kernel-CPU stall. Final
  report1631B/88fd719f. This diagnostic does NOT supersede the a81b8962 failure,
  prove a defect fixed or count as full native acceptance. A supplemental
  read-only stack observer settled with0 matching slow probes and made0
  privileged reads. No syscall cause established or new product fix claimed.
- [x] The TWO original previously UNRUN shipping native cases BUILD and
  sharing/origin-cancel settled DSR6f5d2cc8 SUCCESS0/630s, control38960B/5d883fa2,
  private runtime rvr. Each runs once, fail-fast, same source/harness/profiles/
  fullSDK/original assertions/clocks. The source-bound full1067 compiler gate
  joined only for this explicit subset. BUILD1/1/zeroignored/411.8s includes
  original archive replay/bytes and working delivered executable. Sharing1/1/
  zeroignored/149.5s includes original origin-cancel/survivor working executable.
  Both worker final receipts executed0/released/residual0, no observed owned
  roles. Original frozen1758/SDK5256/tools/harness/
  control aftermatch, compiler1067 joined. Final161231B/6cc1c016. Scoped subset
  passedtrue, full shipping_native_gate_passed
  remainsFALSE whatever this subset outcome; old-negative/failover remainheld.
  No failed case is resampled. Supplemental ancestry/birth/exact-owned-binary
  validated read-only observer settled with0 matching slow probes and0
  privileged reads. It added no test, signal, policy change or acceptance credit.
- [x] Preserve original f851 wrapper qualification DSRf1afc613
  FAILED/native1/CLI6/772s, control10782B/486542d2. Full1769 tracked files including
  Plan overlay, archive65341440B/aeba571c, separate immutable current-source root.
  This contains peer bc535921 containment, previously four socket-dependent
  tests blocked by executorEPERM. Build real production wrapper-release wrapper,
  then same-profile cfg(test) binary. Execute ALL existing wrapper binary unit
  cases including all six substantive panic tests and their driver, original
  assertions/clocks, no skip. Protocol/compiler doubles remain explicitly such;
  native Unix sockets/process exec/unwind proof is separate from real Cargo/TLS.
  - [x] Actual production wrapper-release build0/32.92s, test compile0/47.81s.
  - [x] ALL121 wrapper binary unit tests121/121/zeroignored/5.14s, including
    all six substantive panic parents and helper driver. Four formerly
    socket-EPERM-blocked cases executed on native Linux. Explicit protocol/
    compiler doubles, native sockets/exec/unwind. Driver alone earns no credit.
  - [x] Full current workspace fmt0/20.18s.
  - [ ] Workspace alltargets checkFAILED101/642.90s, new native TLS helper
    worker_transport.rs:1142 E0373, async block borrows inner-scope address.
    StrictClippy UNRUN after failure. Original compiler failure preserved.
  - [x] Full1769/compiler/control/tools afteraudit matched, observed residual0,
    observer never truncated. Failed report20302B/b607d4b0 retained.
  No old d4 receipts retagged, latest-main whole-system/daemon/fleet/speed/
  installation/release claims remain open, shipping CHECK failure remainsred.
- [x] Apply minimal one-word owned capture, run(async move {...}), to the
  existing native TLS client helper. Source lease3360, compiler diagnostic is
  the planted red. Preserve every original TLS assertion, enrollment/pin/CA/
  ALPN positive and negative, original15s exchange budget and all production
  transport code. Paired original native/compiler gates passed above.
- [x] Paired native DSR rabs_wrapper_tls_capture SUCCESS, full1769/archive
  65341440B/7ce350fd. Only worker_transport.rs and Plan differ from prioraeba,
  other1767 source/config/manifest inputs exact. Control14016B/10fd0fa9,
  private runtime rwt. Rebuild actual wrapper-release production/test binaries,
  rerun ALL121 original wrapper tests, then ALL worker_transport tests including
  real TCP mutualTLS with three native role-pin/ALPN/untrusted-CA tests and
  fresh-process BOTH-provider checks. Test CA/identities remain explicit fixtures.
  - [x] New wrapper production0/18.95s, test compile0/24.74s, identical121-name
    inventory and actual121/121/zeroignored/5.09s, observed residual0.
  - [x] Native transport test binary compile0/556.77s, unique complete17-name
    worker_transport inventory and actual17/17/zeroignored/0.61s.
  - [x] Full workspace fmt0/16.83s/check-alltargets0/647.98s/strictClippy0/
    742.26s on repaired snapshot, -Dwarnings preserved.
  - [x] Full1769/compiler/control/all3 binaries afteraudit, observed drain and
    fresh self-verification. Qualified report28260B/236c9a40 collected by DSR.
  UBS source-file scan0/0critical/159warnings/34info, including existing test
  assertions/unwraps and heuristic stream-lifecycle/string-allocation findings.
  This is a raw scanner success, not a warnings-clean or compiler pass.
- [x] Read-only exact-ID additive Beads reconciliation plan examined. It refuses
  12 conflicts, including ten comment-relation differences and two equal-time
  scalar drifts. Canonical M6 currently250 comments versus local263, so a
  source-authoritative relation replacement would lose13 local comments.
  No mutation/applied plan/forced export. Original ambiguous-base conflict
  remains unresolved and current comments stay local until a lossless merge.
- [x] Corrected actual split-profile ALL7 producer terminalSUCCESS0/24s,
  full1758/compiler/control10028B/682a9ec3 before/after match. Actual Cargo
  wrapper2.80s/daemon1.38s are cached maintenance. Seven native artifacts have
  exact expected wrapper(z/unwind/LTOoff) or daemon(3/unwind/thinLTO) profiles.
  Observed TLS graph is AWS-LC in wrapper profile and Ring in daemon profile.
- [x] Preserve eb55e52d attempt2 qualifierFAILED1/CLI6/498s even though BOTH
  Cargo commands actually0,4.804s/477.044s. Source/compiler/control afteraudit
  matched. Root's qualifier incorrectly required BOTH providers inside the
  daemon graph. The canonical installer profile split emits AWS-LC wrapper and
  Ring daemon graphs. Corrected gate accepts that exact observed split, rejects
  six missing/wrong/mixed-provider variants; one formerly admitted dual-daemon
  variant is now outside this exact shipping class. These are Cargo-record
  counterexamples, no additional TLS runtime tests. Original generic combined-
  provider runtime proofs remain separate. No product assertion, profile,
  feature, source, runtime clock or release policy changed to pass this check.

- [x] Shipping producer eb55e52d supported SAME-ID resume accepted, attempt2
  settled as recorded above. Its attempt1 timed out at the original3600s native deadline,
  CLI6/target5/3611s. Wrapper0/3.278s; daemon emitted actual rchd/rch-wkr/
  rabs-wkr/rabs-cargo-root artifacts, rabsd still missing, whole Cargo daemon
  exitUNKNOWN. No partial set was used for runtime. Full1758/control afteraudit
  matched and no observed process retained the exact owned cwd/TMPDIR. Logs
  preserved with -timeout-eb55e52d-attempt1 suffix and stable hashes/inodes;
  scratch likewise renamed on the same filesystem. Source/config/control/
  profiles/features/argv/jobs1 and per-native-attempt3600s remain identical.
  The logical build spans multiple attempts; no build-within-one-hour or speed
  claim. Every runtime Cargo300/helper600/loader5/SDK30min gate remains separate.
- [x] Reviewed existing scripts/test_rabs_live.py uniform-profile contract.
  Default daemon-release also applies to its Cargo-built wrapper. Its existing
  Rust consumer requires that exact CARGO_BIN_EXE identity. Keep that contract
  and its source/hash/jobserver/failure guards. Actual split shipping profiles
  are covered by the separate producer and real cargo-rabs user-entry run above.
  An additional runner mode is optional and would add orchestration complexity;
  inspection earns no code or acceptance credit. No runner rewrite is planned.

- [x] PROFILE QUALIFICATION CORRECTION. Root's earlier ALL7 producers used
  generic cargo --release, all opt-level=z/panic=abort. These are genuine
  generic-release-profile functional results. Calling those artifacts normal
  shipping-profile tools was too broad. Existing Cargo.toml/install.sh and
  scripts/install-rabs select wrapper-release (unwind/LTOoff) and daemon-release
  (opt3/thinLTO/unwind). Source/runtime receipts remain unchanged, while shipping
  profile, panic containment, performance and complete-current-main claims stay
  open. This correction supersedes every broader historical profile label below.
- [x] Corrected SAME-d4 shipping-profile ALL7 compile chain settled after
  cold623a9408 and eb55e52d attempt1 timed out,
  control7114B/
  301f30ec/dev49/inode14186202. Actual installer package/profile mapping,
  original manifest/pins/features/jobs1/DSR3600 retained. Require real Cargo
  artifacts from their respective profile directories and exact observed
  AWS-LC wrapper / Ring daemon split. The earlier BOTH-inside-daemon qualifier
  was defective as corrected explicitly above. Existing generic outputs remain
  preserved. Actual cargo-rabs front-door CHECK/CHECK/BUILD proof completed,
  retaining every original
  metadata/receipt/working-program predicate and complete SDK. Original combined
  3600s build bound remains unchanged for the fresh invocation.
  Frozen source isolates the profile change; latest main changes stay separate.
- [x] Preserve cold shipping-profile DSR623a9408 timeout, CLI6/target5/3611s.
  Wrapper Cargo actually0/2763.2s, daemon unfinished/exitUNKNOWN, no complete
  shipping report. No runtime dispatched from partial artifacts. Full1758 and
  control7114B/301f30ec independently after-audited, no live process in prior
  owned group2714548. Supported same-ID resumeCLI4 refused changed checkout
  commit/output identity. Only own logs and scratch renamed on the same
  filesystem to *.timeout-623a9408 and *-timeout-623a9408, original inodes and
  file hashes retained. New invocation uses identical source/control/config/
  commands/profiles/features/SDK/jobs1/3600 and existing Cargo cache. Cached
  compilation gets no performance credit. One local recovery command had a
  shell-quoting parse failure before any action; corrected heredoc executed.

- [x] One predeclared process/signal/close_range syscall trace settled through
  DSR on TS2. ObserverSUCCESS0/396s, actual cold Rust caseFAILED101/0passed/
  1failed/zeroignored/336.7s at original client300 during SDK transfer, worker
  highwaternull/no execution. Control9838B/80d08790,
  original d4/source1758/fullSDK/ALL7/harness and all original clocks retained.
  Timing-perturbing diagnostic only. A passing traced case cannot repair or
  supersede the failed055ecbe1 native gate. No kernel/utility/profile changes.
  Fullsource/SDK/ALL7/harness/control aftermatch, no observed owned residuals.
  Final1894B/90b962af; trace4727057B/a9581fc1 retained. ELF5s stall was not
  reproduced. This adds no corrected-defect or native acceptance claim.

- [x] MPDT peer11302 exact same-ID recovery completed through installed81aa,
  original60s bound, started05:00:02/terminal05:00:47. Delivered137 versus
  earlier daemon130 retained. Independent supported jobs read confirms finished,
  ACKtrue, all4 release/retirement flags true, wrapper absent/dead, journal
  errors empty. Zero test results. Earlier E504/unsettled-control failure remains
  recorded. No compilation replay, manual lock/namespace changes or peer signals.
- [x] Fresh Mac capacity check finds local and configured mac-mini-old system
  roots below original20GiB floor,16.55GB/15.94GB. Mounted FTRCH sparsebundle
  child denominators pass, but actual backing TRJ/data and Mac system-root
  admission remain separate. Retained bootstrap RCH2.1.34/earlier child120 is
  not a qualified updated client. No new Mac build/install was attempted.
- [ ] New main57b59315 loader-path isolation and bc535921 wrapper panic fence
  are outside frozen d4/source-entry qualification. Loader ABI contamination
  regression is distinct from the still-unresolved intermittent ELF5s timeout.
  Peer qualification coordination sent, no root whole-current-main claim.

- [x] Normal production operator CLI DSR a611cac1 terminalSUCCESS0/238s on TS2.
  CHECK41=139.45s, CHECK42=33.89s, BUILD43=18.49s, all exit0. Actual remote
  executed events2/2/1, advancing durable executed/released worker receipts,
  residual0. Returned4534792B program16695bb4 actually printed43 with empty
  stderr. All3 clients/service/worker exit0, no forced shutdown. Worker clean
  receipt matches final request1793939804118170579. Final9668B/7a2f2811.
  BUILD offloaded eligible metadata; codegen outside its closed-input eligibility
  remains on the edge and is explicitly reported as shadow/codegen-read-closure.
  This demonstrates actual normal-CLI operation, not full remote codegen or speed.
  Fixed
  sequence CHECK41, CHECK42, BUILD43 requires three advancing durable worker
  executed/released receipts, fresh remote-executed events, and an actually
  returned program printing43. Original Cargo300 and existing production client
  allowance4*300+600=1800 retained, wholeDSR3600. This separately tests the normal
  entrypoint; it cannot satisfy the failed integration helper300/native5 gate.
  Exact control15510B/9cf0d01b/dev49/inode14201914; genuine d4 ALL7, complete
  original1.9GB SDK and1758 source audited before/after. New owner-only runtime
  rcx and initially empty durable worker SDK cache. No preseed or local fallback
  accepted. Real TLS and ordinary CLI operations, no timing or fleet claim.
- [x] Fixed remaining-four native coverage DSR3043a09c terminalSUCCESS0/1401s
  on TS2, control36562B/
  fbdd3ae4/dev49/inode14207420, new private runtime rr. All original source,
  component226, compiler1067, ALL7/BOTH TLS, completeSDK and artifact guards
  retained. Each case runs once. Ordinary failures do not suppress later cases
  once observed owned roles have settled. Prior cold055ecbe1 remains failed,
  full_native_gate_passed=false, no retry-to-green or combined full-native claim.
  - [x] Explicitly prewarmed SDK service1/1/zeroignored/149.8s, three fresh
    real requests, reconnect frontier/coordinator restart, SDK reused all three.
  - [x] CHECK dependency sampling/replay/relocation and original invalidation
    assertions1/1/zeroignored/468.9s, no observed owned residuals.
  - [x] BUILD archive sampling/replay and actual delivered working binary
    1/1/zeroignored/506.6s, no observed owned residuals.
  - [x] Shared remote flight, origin cancellation, surviving consumer and
    actual working survivor binary, later fresh verification1/1/zeroignored/
    209.1s, no observed owned residuals.
  - [x] Final full1758/SDK/ALL7/harness/control audit and observed-role drain
    matched. Complete final report174018B/b793b004. Compiler gate complete.
  - [ ] Exact old-worker negative and two-worker failover remain held behind
    their original full-native prerequisite. Remaining-four results cannot
    satisfy that prerequisite or close M6.
- [x] TRJ d4 native5 DSR2b6c0825 settledFAILURE/native101/CLI6/555s. First cold
  service0/1/zeroignored/330.7s hit original client300 plus shutdown30 while
  uploading SDK. No compiler-admission/execution receipt, journal highwaternull.
  Worker11 standby heartbeats and service12 warming events do not satisfy
  execution. All1758/fullSDK/ALL7/control35926B/1d92ee1c aftermatch, clean worker
  shutdown and no observed owned residuals. Remaining4/oldnegative/failover UNRUN.
  Final61964B/b639ea7b retained. TS2's separate ELF5s failure remains unresolved.
- [x] MPDT peer reports export2/2 exit0/ACK/all4release at e724ba37. Subsequent
  intake11225 at0d6f20fa failed with monitor_unavailable/output scan deadline,
  not a test result. Supported same-ID recovery returned255/ACK/all4release;
  earlier daemon130 disagreement preserved. No root reexecution or peer-job
  changes. Installed81aa scans actual outputs under30s, so newer e371 cache
  exclusion has no demonstrated applicability and is not adopted as a fix.
  Peer measured TRJ load95 and IOpressure. No new RABS runtime is added there.
  Staged TRJ operator controller remains UNRUN. Omarchy copy completed and
  remains preserved; its explicit disabled setting still excludes runtime use.
- [ ] Source-monitor investigation must retain full output accounting, original
  growth/floor/deadline and host admission. No demonstrated scope-preserving
  repair yet. Installed Mac client remains81aa. Existing private receipt adapter
  has parser/argv proof only; peer owns actual source-qualified adapter/run.

- [x] Source-entry fix actual DSR terminalSUCCESS0/1508s. BOTH exact-old-
  production planted regressions101/[0,1,0], repaired ALL112/112/zeroignored.
  Real offline Cargo oracle retained. Workspacefmt0/17.0s, check-alltargets0/
  642.1s, strictClippy0/662.2s. Full paired1758-source/control9457B/025c823d
  before/aftermatch and atomic final report. d9c7d323 file matches repaired
  source15088273 exactly. Installed81aa and newer main boot-authority/release
  changes retain separate qualification scope. No new production edit.
- [x] Corrected syscall-census DSR terminalSUCCESS0/306s, actual cold-service
  1/1/zeroignored/228.3s. Full1758/completeSDK/tools/control9398B/f30d9dc7
  aftermatch, no observed owned residuals. It DID NOT reproduce the earlier
  loader stall and does NOT turn native055ecbe1 into a pass. Prepared process/
  signal strace diagnostic remains UNRUN while configured-host runtime takes
  priority. TS2 loader deadline cause remains unresolved.
- [x] Preserve syscall diagnostic setup failures.6c6aa579 refused existing
  scratch rd before any test.204aa9f4 sampler incorrectly asserted procfs UID
  through a nested loader exec transition, aborted controller and left2own
  worker/service roles orphaned. Exact boot/PIDns/UID/birth/executable hashes/
  private stream custody checked, both gracefully settled by held-pidfd SIGTERM
  within0.863s, no KILL. Cleanup receipt retained. Corrected sampler records
  procfs ownership/redaction; future tracing controller also joins child at exit.
- [x] Genuine d4 native5/oldnegative DSR2b6c0825 ran on existing configured
  TRJ and failed as recorded above. Control35926B/1d92ee1c/dev54/inode69460446. ALL7/harness
  retain original TS2 build provenance and exact hashes; full originalSDK and
  source1758 independently copied and audited on TRJ. All original Cargo300/
  helper600/GNU5/SDK30min/DSR3600/jobs1/concurrency4 and every positive/negative
  assertion retained. New private /bulk/rabs-lilacshore-native-20261106 and
  /bulk/rl6/n; actual parent /bulk SBH20GiB passes with4.8TB/31.6%free. Existing
  ZFSzstd7/syncstandard observed, no dataset/policy changes. DSR's existing
  configured20GiB system-root floor passes with94GB, while separate root SBH
  percentage observation is CRITICAL at8.99% and explicitly retained. All
  payload/runtime/Cargo-home/results/DSR scratch writes use independent /bulk.
  Normal DSR admission accepted; physical/source/SDK/runtime storage guards and
  all tool/native version probes passed. Cold-service case actually executed.
  This is single-host loopback correctness on TRJ, no speed/storm/fleet claim.
- [x] Alternative-host checks measured real namespace support but root storage
  refusal on hz1/hz2/hz3/hz4/ts1/ovh-a/vmi1149989/vmi1152480. Omarchy passes
  storage/namespaces but existing JE-approved disabled Surface/battery setting
  excludes runtime execution. Its copy-only staging is settling and preserved;
  no DSR host added or worker enabled. TRJ staging was retained when root
  percentage warning prompted this check. Existing configured DSR trj floor
  and isolated physical-volume admission determine the current run. Further9
  opaque inline probes were DCG-refused, UNRUN; literal TRJ/Omarchy probes were
  permitted. No allowlist, guard or global worker change.
- [ ] After native5/precise oldnegative genuinely pass, adapt and execute the
  existing two-worker failover case on the same admitted host, retaining its
  same-generation/distinct-attempt+lease/one-retry/working-binary/final-drain
  assertions. Preserve TS2 failure and diagnose it separately. Performance12
  and public6 remain gated on their own supported shared reservation, source
  lineage and live incumbent. Original whole-project23% loss still stands.
- [ ] Current main00963db3 boot-authority and2.1.36 Cargo edits differ from
  frozen d4 and paired source-entry snapshots. No whole-current-main claim.
  M6 stays in progress. JSONL merge conflict remains, no forced export.

These 08:24 results supersede the earlier pending markers below.

- [x] Corrected d4 normalALL7/BOTH TLS DSR5fee2740 terminalSUCCESS0/1819s,
  actualCargo1785.5s. Full1758/control5616B/07d1116b aftermatch. Genuine new
  production artifacts retain d4 source identity; no old tools relabeled.
- [x] Fresh d4 fullQA DSR terminalSUCCESS0/1776s, ALL1067/1067/zeroignored
  across9 retained inventories82/501/4/165/16/9/6/1/283. Actualfmt0/24.1s,
  workspace-alltargets check0/6.8s/strictClippy0/6.5s. Full1758/control10168B/
  930dc83a before/aftermatch, complete report atomically published. Cached
  compiler gates receive no performance credit.
- [x] Preserve interrupted d4 QA fb269769. Chat/tool interruption ended its
  local driver, remote owned controller/compiler processes subsequently absent.
  Actualfmt0/check0/Clippy0, ALL9 suites UNRUN, native exit UNKNOWN. Full1758/
  control afteraudit matched. Results and scratch preserved by same-FS rename
  *-interrupted-fb269769. Supported same-ID resume refused source/output identity
  after peer HEAD advanced. Fresh hot invocation above retains identical d4
  inputs, original3600s/jobs1/profiles/pins and every original predicate.
- [x] d4 native DSR055ecbe1 terminalFAILURE/native101/CLI6/405s. First cold
  service0/1/zeroignored/317.3s at prior-receipt assertion. Retained logs identify
  second request edge ELF revalidation exceeding original5s, followed by local
  canonical fallback/Cargo0. First request actually remoteexecuted/released,
  second request did not acquire fresh worker ownership. Strong test correctly
  refuses fallback. ALL1758/fullSDK/tools/control35227B/7676d69e aftermatch,
  no observed owned residuals. Other4native/oldnegative/failover UNRUN. GNU
  watchdog fixes owner-death cleanup but original loader deadline remains a
  real operational blocker. No specific uutils causal claim.
- [ ] ONE-case syscall diagnostic DSR launched03:18UTC, control9247B/733bc09a.
  Same d4 genuine tools/harness/fullSDK/original bounds. Existing process samples
  show GNUwatchdog waiting, ldd pipewait and a descendant accumulating kernelCPU.
  Ancestor-bound procfs syscall/status samples may distinguish the blocked call.
  No tracing/signaling/global changes or retry-to-green acceptance credit.
- [ ] Run the existing real two-worker failover/surviving-subscriber case AFTER
  native5/oldnegative pass. Prepared control9520B/3e5e8d35, original bounds;
  retain source/SDK/tool audits, same generation and distinct attempt/lease,
  exactly one retry execution, delivered working binary and final release.
- [x] High-value RCH source-entry repair d9c7d323 skips ordinary regular files
  during workspace wildcard expansion in BOTH filesystem and selected-tree
  validators. Explicit files and matched directories missing Cargo.toml remain
  errors. Two existing tests extended, including actual offline Cargo metadata
  oracle. Production change is two type predicates, no filename exception.
  Paired immutable red/green1758 snapshots differ from d4 only in that source
  file, all694 RABS/Cargo/toolchain closure inputs unchanged. Root did not commit.
- [ ] Qualify source-entry fix with BOTH planted red failures using exact old
  production prefix, ALL cargo_path_deps cases, workspacefmt/check/strictClippy.
  First DSR6276a015 FAILED setup before tests, isolated PATH omitted sbh.
  Absolute-sbh DSR761783c3 BOTHactual red cases101/[0,1,0]; first names .DS_Store
  and README, second names README/Cargo.toml. Launcher incorrectly required
  .DS_Store specifically in BOTH, so wrapperFAILED. Correct error-kind/file-kind
  predicate retains both planted fixtures and every positive/module/compiler
  condition. New control queued after syscall diagnostic, no source edit.
  No installed-client or RABS qualification credit from this source edit yet.
- [x] MPDT private transfer namespace guard actual publish/restore probe passed
  at owner-only TRJ /data/tmp/rch-mpdt-private-20261106. Original0775 namespace
  untouched. First own0664 archive correctly refused, retained; fresh0600 probe
  passed with exact10240B payload. Synthetic tar receipt qualifies cache guard
  only. Effective private config changes only transfer.remote_base; global
  config/workers/budgets/policy unchanged. Authorized AgentMail handoff5942
  received by TurquoiseDog. Peer owns its real Cargo run and ACK/releases.

The older 01:47 status entries below retain their original execution history.
The completed and dispatched statuses above supersede their pending markers.

- [x] API repair committed as2d073769: only cfg(test), canonical disk-budget
  route and typed AllWorkersBusy plus exact disk_headroom_reserved diagnostic;
  unchanged20GiB reservation asserted. Actual DSR API probe terminalSUCCESS0/
  406s, ALL283/283/zeroignored, all1758 source/control4518B/4e066ea8 aftermatch.
  New4a3f source differs3013 only inside API test module; production prefix and
  other1757 files identical. Genuine3013 normalALL7 tools keep original labels.
- [x] Full4a3f DSR8020b04b terminalSUCCESS0/3495s: ALL1067/1067/zeroignored
  across9 inventories82/501/4/165/16/9/6/1/283; fmt0/21.6s, workspace-alltargets
  check0/1021.2s, strictClippy0/977.6s. Full1758/control9844B/8704ba6e aftermatch;
  atomic final report110241B/28164e69. Source4a3f proof only, not new5007.
- [x] Native5 DSR08029b0b terminalFAILURE/native101/CLI6/909s: cold1/1/218.1s,
  prewarm1/1/158.5s, CHECK0/1/463.4s. Worker compiler actually0/releasedtrue/
  residual0; edge ELF runtime revalidation failed/exceeded original5s deadline.
  BUILD/sharing/oldnegative UNRUN. No observed owned residuals; ALL1758/fullSDK
  5256entries4270files1921340623B/tools/control33793B/b5904972 aftermatch.
  Receipt72667B/dc425b7f. This is a real acceptance failure, not a pass.
- [x] DSR55d12826 readiness refusal before any native execution: Tailscale SSH
  timed out. Isolated LAN config changes only ssh_host to existing same-host
  alias; full source/control/hostidentity and original20GiB admission retained.
- [x] Loader diagnostic: fixed10 original5s probes produced ONE124/6.116s with
  2492 stdout bytes. Host timeout is uutils0.2.2; code assumed GNU. Subsequent
  fixed10 paired old/GNU probes ALL20passed; process/signal-traced50 ALLpassed.
  Specific uutils defect is UNPROVEN; no retry-to-green/native qualification.
- [x] Superseded immutable500755cc source: parent4a3f plus ONLY manually edited
  runtime_cohort.rs, all1758 files/tar64737280B. Direct owned ldd group,
  unreaped leader pins signal identity, nonblocking capped pipes, both EOFs
  inside unchanged5s, distinct actual nonzero/timeout errors. No dependency,
  gate, kernel, global utility, or policy change. Four actual-process tests:
  fast0/7 streams; empty/spawnerror; both-lane overflow; live/exited leader
  with pipe-holding descendants must time out and settle.
- [x] New5007 components DSR0084fe67 terminalSUCCESS0/912s: ALL226 cases
  (runtime32/worker154/SDK40), zeroignored. Genuine5007 harness compiled/listed
  ALL5 native scenarios ONLY; no actual native result yet. Full1758/control
  8359B/1218eb50 aftermatch; receipt33591B/265fa617. Code committed42950473 by
  user/peer; root did not commit/push. Raw UBS0critical/282warning/138info.
- [x] Superseded5007 normalALL7/BOTH TLS DSR SUCCESS0/1827s, actualCargo1812.2s,
  control4824B/cb8274db/full1758 aftermatch. Compiler success does NOT overcome
  the actual crash regression below. Do not deploy or retag these tools.
- [x] Actual5007 owner-death diagnostic falsified that draft: both helpers
  alive5.515s after owning Rust test SIGKILL. Only owned processes interrupted;
  descendants cleaned via their held pidfds, all settled. Full1758/control/
  genuine compiled libtest aftermatch. DSR0 is expected-negative diagnostic,
  NOT a passing Rust test or product acceptance. Regression is root's own work.
- [x] Cancelled only own superseded5007 QA through existing DSR supervisor
  handler at01:05:44UTC: DSR169e3f33 terminal143/CLI6/1689s. Actualfmt0/21.4s,
  workspacecheck0/916.5s/strictClippy0/716.5s; ALL9 suites UNRUN. Preserve all
  logs and cancellation identity receipt. No peer signal or gate change.
- [x] Withheld5007 native5+oldnegative (prepared34338B/f4df2add); NEVER dispatched
  because owner-death regression disqualifies it. Earlier proofs remain scoped.
- [x] Corrected immutable d4ec1bb8 source, all1758/tar64737280B: ONLY two files
  differ from5007, runtime_cohort.rs and GNU prerequisite documentation.
  Independent capability-checked GNU watchdog restored, existing gnutimeout
  preferred; original total5s includes discovery, native64KiB/bothEOF retained.
  No dependency, installed utility, kernel, global policy, deadline change.
  User/peer commits383e8323/8d17703e; root did not stage/commit/push.
- [x] Newd4 components DSR76096f3c terminalSUCCESS0/1078s: actual226/226/
  zeroignored (32runtime/154worker/40SDK); genuine new5-case harness compiled
  and ALL5 listed. Harness760511704B/89a2e3ea, full1758/control8946B/df321829
  aftermatch. Compilation/listing is not native execution.
- [x] Actual d4 owner-death POSITIVE DSR196917ea terminalSUCCESS0/34s: owning libtest
  actuallySIGKILL/-9, allTHREE watchdog/shell/sleep heldpidfds exited without
  manual cleanup, observed upperbound2.014s <original5s (hash afterkill can
  delay observation, so this is not an exact exit timestamp). Full1758/control
  7622B/901ba62b/bin129662240B/e5660f67 aftermatch. Interrupted Rust test is NOT
  counted as a passing unit test; crash diagnostic only. First
  diagnostic DSR81a17912 failed setup: hashing129MB parent executable consumed
  original1s unit pause; owner was NOT killed, actual test settled1/1. Full
  source/control/bin aftermatch; no crash proof claimed. Corrected controller
  pins exact owned executable inode before SIGKILL and hashes its held handle
  afterward. Same source/test/timebound, first failure retained.
- [ ] Genuine d4 normalALL7/BOTH TLS DSR RUNNING since01:22, control5616B/
  07d1116b/dev49/inode14165904, original3600s/jobs1/profiles/pins.
- [ ] Fullworkspace/ALL9 d4 DSR RUNNING since01:28, control10168B/930dc83a/
  dev49/inode14142290; actualfmt0/21.3s and workspace-alltargets check0/793.5s.
  StrictClippy running; ALL9 retained inventories still UNRUN. New226/harness
  gate settled before dispatch. Cancelled5007 full1758/control afteraudit matched,
  zeroowned processes, canonicalroot preserved by non-destructive rename to
  *-retired-5007-crash-superseded. Fullnew1758 installed/audited; unchanged1756
  mtimes reused only after bytes/hash/mode equality. No oldproofs relabeled.
- [ ] Fresh d4 native5/oldnegative prepared35227B/7676d69e/dev49/inode14174304;
  requires allcurrent gates, old5007/3013/4a3f results will not be relabeled.
  Native requires COMPLETE newfullQA +normalALL7 +226/harness +positivecrash;
  retain final fullgate checks and original3600s/SDK/case bounds.
  Service/CHECK/BUILD/sharing all must pass, oldB1 must fail precise reconnect
  assertion; setup/loader/timeout failure cannot satisfy that negative. This
  sequential schedule removes our own compiler contention without claiming
  no peer load or absent swap. Runtime/docs leases2601/2602 released01:28;
  Planlease1771 remains held. Existing failover native test reviewed as possible
  next functional probe after required5; no new source or runtime claim from review.
- [x] Preserve prior fullQA143565f7 FAILURE: first8 suites784/784; API280passed/
  3failed/zeroignored. Two literal route mismatches, one human-message assertion
  contradicted existing typed busy/structured reserved-headroom contract.
  Production protections unchanged. Prior3600s timeout retained separately.
- [x] Preserve nativee83ba030 wrapper FAILURE despite all4 actual positives
  and precise old-worker negative passing. Launcher polled mutable QA progress
  while timeout results were preserved by rename; FileNotFound is our launcher
  error, not an overall acceptance pass. Full source/SDK/tools aftermatch.
  Fresh full execution required; no metadata-only promotion of failed run.
- [ ] SharedTRJ changed to0used/active[] but unreachable/stuck_detector; ordinary
  directSSH/toolchain probes succeed while automatic recovery remains quarantined
  for process_observation/SSH. Fresh01:36 recovery failedSSH, nextdue01:51UTC.
  Peerjobs30096150186950820/838 completion/ACK/release remains unconfirmed;
  root did not cancel peers. No drain/reservation or comparison/public6 run.
  Original whole-project23% loss stands. Existing12-run old/new/new/old plus
  same-invocation stock comparison remains prepared/unmodified; sourceB1 only,
  not d4. IsolatedLAN DSR config is only a TS2 transport change, not TRJ rejoin.
  Fresh Mac internal-volume SBH20GiB still FAILScritical at26.7GB/0.67%free;
  network /Volumes/trj-data has429.7GB and passes its own guard. No gates changed,
  storage deleted or claim of Mac qualification. Installed81aa already includes
  recovery-component-skip114812e3; missing that fix is not an established cause.
- [ ] M6 remains in progress: distinct-edge singleflight/authority/cancellation/
  root permits and15-agent multi-host >=2x storm/no-swap acceptance unproven.
- [ ] Beads merge refused ambiguous bases for bd-4x4qa/bd-p56r0/bd-satto.
  Both versions retained; no forced export/resolution or peer graph overwrite.

Earlier checkpoints below retain the failures and execution history. Their
then-pending statuses are superseded by the active checkpoint above.

- [x] Genuine oldB1-worker negative actual101/[0passed,1failed,0ignored]/165.3s,
  precise missing-productive-reconnect assertion; no observed owned residuals.
  New3013 all4native positives passed same stronger harness. Not a setup/compile/
  timeout negative. Native acceptance waits for identical fullQA retry; no gate
  waiver. Cached retry fmt20.1/check3.3/strictClippy3.8s all0, no speed credit.

- [x] New3013 BUILD actualPASS1/1/zeroignored/481.4s: original archive execution,
  replay and working delivered program. ALL FOUR new native positives passed,
  no observed owned residuals; genuine old-B1-worker negative now RUNNING.
  Native overall qualification still pending that negative and fullcompiler QA.
- [x] Preserve fullQA DSR2bd311b6 TIMEOUT at original3600s (native5/CLI6,
  whole3608s). Compiler gates all0, actual768 passes across5completed suites
  (82/501/4/165/16), metadata-replay only listed before interruption, remaining
  suites incomplete. NOT a full pass. Full1758/control8295B/1cac7b68 after-audit
  matched; no owned QA processes. Results/TMP renamed *-timeout-2bd311b6,
  original failure retained. No native/peer process touched.
- [ ] Identical fullQA source/control/version/jobs1/profiles/pins/3600s retry
  DISPATCHED23:07UTC, session98631; normal Cargo cache, no qualification or speed
  credit from cached compile time. Every ALL9 inventory/name still required.
- [x] MPDT peer diagnostic5397: final hook log line29 retains exact exit74
  RCH_GIT_ARCHIVE_CACHE_ERROR:writable directory namespace; initial contexts
  shorten it but inner stderr was not lost from final failure chain. Read-only
  TRJ census finds existing /data/tmp/rch/mpdt-dsr-ws0775; cache guard rejects
  any ordinary group-writable ancestor. Parent/data/tmp1777root is supported,
  rchparent0755. No chmod/delete/guard weakening/retry/policy change. Diagnosis
  sent TurquoiseDog; supported isolated-config correction remains under study.

- [x] New3013 original CHECK/replay/edit/relocation/invalidation/expected-failing-
  script case actualPASS1/1/zeroignored/576.8s. New native3/4; BUILD and genuine
  old-worker negative pending. These elapsed times are correctness receipts,
  NOT a same-invocation incumbent timing comparison or speedup claim.

- [x] Full1758-file live comparison22:49 corrects earlier narrow Rust/TOML/Python
  check: current main also differs in install.sh, remote_process.sh,
  source_cancel_settlement.py, source_claim_registry.sh, ssh.rs and their tests.
  Preserve all concurrent changes; frozen3013 does NOT qualify entire current
  RCH main. Complete RABS/Cargo/config/toolchain inputs still match3013 exactly;
  no RABS crate depends on rch-common. Native RABS proof remains source-bound;
  latest RCH embedded shell/installer/SSH changes require their own qualification.

- [x] New3013 prewarmed-service actualPASS1/1/zeroignored/166.1s, original full
  SDK/three fresh compiler executions/pinned reuse/restart and stronger immediate
  reconnect assertions. Native now2/4; CHECK/BUILD/old-worker negative pending.
- [x] Bounded supported TRJ `workers probe --no-self-healing`0/statusok at22:46:
  SSH/capabilities respond, root/current authority directories700/uid1000 and
  no unexpected ACL. NOT scheduling readiness or a source-write qualification.
  Authoritative scheduler stillunreachable/used6/active2; no reserve, enable,
  policy edit, peer cancellation or global daemon change performed.

- [x] New3013 cold-service real TLS case actualPASS1/1/zeroignored/228.1s,
  no observed owned residuals. Stronger assertions require every THREE fresh
  accepted/released compiler results exactly ONE delay0 productive reconnect;
  unchanged frontiers keep nonzero jitter. Heartbeats/coordinator restart and
  original compiled-output checks retained. Source-bound functional proof,
  not a timed speed comparison. Prewarmed/CHECK/BUILD/old-worker negative pending.

- [x] Current3013 strictClippy0/913.0s, following workspace/alltargets check0/
  1165.7s and fmt0/20.5s. All three compiler gates green; selected ALL9 actual
  inventories now executing/compiling, not yet counted as passed.
- [ ] New native control entered, full source/SDK/tool/storage guards and role
  versions0; original cold-service actual TLS test RUNNING. Worker source3013,
  genuine harness9ce1 explicitly recorded; no outcome claimed yet.

- [x] Corrected3013 normalALL7/BOTH TLS DSR668932c0 terminalSUCCESS0/2032s,
  actual Cargo0/2008.93s, all1758/control4277B/68162b71 aftermatch. Actual all7
  shipping roles normal optz/release, Rustls ring+aws_lc_rs. Receipt12524B/
  c0a04bad. New worker4259248B/aa64b215; new rabsd8178704B/9a418cdd. No speed
  claim from compile time; previous9ce1 E0425 failures retained.
- [ ] New native repeat DISPATCHED22:38UTC via DSR, session5374. Controller
 31861B/b2efacf6/inode14130296/dev49 joins native and fullcompiler completion
  inside original3600s; failed compiler command refuses, no compiler/test retry
  or time-limit extension. Service-first original4/old-worker negative/complete
  SDK unchanged. Genuine3013 production roles, genuine9ce1 closure-matched
  harness/194 component proof, no retagging. Actual outcomes still pending.
- [ ] Fullworkspace check0/1165.7s, fmt0/20.5s; strictClippy/ALL9 inventories
  continue. New native success also requires full compiler/retained9-suite
  proof; no overall repair qualification, useful-speed/fleet/release claim yet.

- [x] Current3013 fullworkspace/alltargets Cargo check0/1165.7s; fmt0/20.5s.
  StrictClippy now RUNNING; ALL9 Rust inventories still pending. Actual normal
  release rch executable compiled; ALL7 combined build not terminal yet.
- [ ] Final native service-first controller31399B/82d10745/inode14131720/dev49
  frozen/bound. Original4+old-worker negative/completeSDK/original3600s and every
  final compiler/complete-inventory gate retained; added-test ceiling corrected
  as below. UNRUN until normalALL7/BOTH TLS release terminal0.

- [x] Main advanced via peer/user commits b1fac447 (our reconnect/import/TLS
  assertions),26964bed (docs),6db3e9ea (Beads). Preserve ef0d2261/5d97a23e
  recovery/installer test work. ALL current Rust/Cargo/TOML byte-identical to
  frozen3013; TWO later Python test files differ and are not qualified by this
  Rust/native gate. No root commit/push. Seven leases for five committed code/
  docs paths released22:15; only active bridge TODO lease retained.
- [x] Brief TS2 SSH drop recovered via existing configured LAN route; original
  builds remain active, no restart/cancel. Host load158; actual vmstat second
  sample swap-in1936KiB/s/out344KiB/s. Correctness runs, NOT throughput/no-swap
  qualification. SharedTRJ still busy/unreachable with peerjobs; no reservation.
- [ ] Native follow-up uses service-first control30356B/6caeeb7d/inode14089288/
  dev49. Starts ONLY after authentic normalALL7/BOTH TLS and194 component pass;
  runs independent native tests alongside fullworkspace QA. EVERY original
  workspace checks/retained ALL9 coverage checked at final acceptance: missing/pending/
  failed compiler receipt refuses overall success. No final predicate waived,
  scope reduced, case dropped, deadline changed or earlier failure overwritten.
  Complete SDK/originalfour cases/old-worker negative still required. UNRUN;
  normalALL7 build and fullworkspace check continue under original3600s bounds.
- [x] Detect stale native consumer exact164 selector ceiling before execution:
  new disk_contention_selection_preserves_pressure_and_suitability_refusals is
  absent in B5 but present in current source. Consumer now requires EVERY B5
  name and exact zero-fail/zero-ignore execution of ALL unique current names,
  matching full QA's existing inventory policy. Admits added passing coverage;
  rejects missing old names, duplicate names, skipped/failing cases, missing
  suites, wrong source/control and incomplete compiler gates. No product gate,
  workload, failure, timing threshold, or prior test dropped. Final control
  fingerprint replaces unused6cae; all unused controllers retained.

- [x] New9ce1 worker gate DSR terminalSUCCESS0/728s: actual154worker+40SDK,
  zeroignored, all original names retained; stronger native harness compiled/
  original4 listed, NOT executed. ALL1758/control7074B/f1ed82c3 aftermatch.
- [x] Preserve new9ce1 ALL7 release FAILURE DSR2192f88f/native101/CLI6/472s,
  fullworkspace check FAILURE DSR042a585a/native1/CLI6/495s (actual Cargo101).
  Both exposed missing production WorkerId import at rch/src/transfer.rs4085;
  source/control aftermatch. Formatting0, no new fullQA or ALL7 pass claimed.
- [x] Manual missing-import fix under lease2271, pinnedrustfmt0. Freeze new
  source133b-overlay-301357fb5bbfc2ef770c3ef2d8922e040d42707dd963aec1f2a024abd8cacd8f,
  ALL1758/tar64727040B. Complete RABS/Cargo/config/toolchain closure identical
  to9ce1, so genuine9ce1 worker194/harness may be used with explicit original
  identity; never retagged. Current source differs only docs/Beads/transfer import.
- [ ] Replacement normalALL7/BOTH TLS DSR RUNNING control4277B/68162b71;
  fullworkspace/ALL9 gate RUNNING control8295B/1cac7b68, same original3600s/
  jobs1/defaultprofiles/pins. Full9ce1 source audit/no owned processes/retirement
  before stable QA root reuse; no snapshot mutation or failure overwrite.
- [ ] Native4+old-worker negative now bound to3013 release/fullQA and genuine
  closure-matched9ce1 harness. Control29023B/c1003571/inode14093272/dev49,
  UNRUN pending terminal prerequisites. Prior unused ce859 controller retained.
- [x] UBS proper manifest-aware baseline4critical/2328warning/585info versus
  new4/2334/587. Four existing test-executable findings unchanged. Delta exactly
  THREE stronger assertions/THREE bounded indexes and TWO Vec-collection info
  findings in TLS test helper; no suppressions/scanner-clean claim. Earlier
  manifest-less baseline13 critical was misclassified integration-test panics,
  retained, and is not the comparison used. Transfer import scan also performed.

- [x] Original B1 native4 DSR terminalSUCCESS0/2042s: actual CHECK1/1/822.28s,
  BUILD1/1/711.57s, cold-service1/1/247.26s, prewarmed-service1/1/170.86s,
  ALLzeroignored/no unrun cases/no observed owned residuals. ALL1758 source,
  control26460B/c75dc60c, ALL7 normal tools and complete original SDK5256entries/
  4270files/1921340623B aftermatch. Native receipt169506B/553c3e2c. Same-host
  authenticated loopback functionality ONLY; earlier whole-project loss stands.
- [x] Freeze new reconnect repair plus stronger original TLS assertions:
  source133b0a30-overlay-9ce1dee7150e6af022cb560e6ded906b33ce3f04f61bfd5fd406c6cd8df042ff,
  ALL1758 files/tar64716800B. Separate immutable source; old native baseline kept.
- [ ] DSR normalALL7/BOTH TLS rebuild RUNNING, control4285B/39d869be;
  worker154/SDK40/harness RUNNING control7074B/f1ed82c3; fullworkspace fmt/check/
  strictClippy/ALL9 inventories RUNNING control8286B/a1cdd873. Formatting0;
  no completed latest-source compiler or component pass claimed yet. Original
  3600s/jobs1/profiles/pins unchanged. Full B5 source1758 audit, no owned processes,
  non-destructive retirement before stable QA path reuse; unchanged mtimes kept.
- [ ] New native4+old-B1-worker negative PREPARED control28457B/ce859b0c/
  inode14116772/dev49. Requires all three new qualification jobs terminal0;
  complete originalSDK/bounds/guards retained. Same stronger real cold-service
  test must reject old worker specifically for missing productive reconnect;
  setup/compiler/deadline failure cannot satisfy negative. All4new positives
  and negative remain UNRUN. No current-worker fix qualification yet.
- [ ] Warm comparison ready but undispatched: sharedTRJ used6/active2 at21:55,
  preserve peer jobs; no reservation/drain. Public6/cache4/break-even remain held.

- [x] B5 retry DSR18363244 SUCCESS0/1659s: ALL1064 selected cases/zeroignored,
  all nine inventories (82/501/4/164/16/9/6/1/281), fullfmt/check/strictClippy0,
  ALL1758/control7547B/abc1f3cb aftermatch. Receipt110154B/1d130ff4.
- [x] Producer contract DSR14918ff7 SUCCESS0/75s: actual7/7 preview tests,
  including real held-mutex contention/gaps; source/control aftermatch.
- [x] Preserve comparison DSRdf4b5b0e FAILURE6/487s. Seven Cargo checks0,
  ALL11 fresh=false/ALL8metadata stockequal. Five actual8hit/8serve checks,
  including THREE genuine newB1 checks, prove serving; final old traced restart
  hit shared10s identity-probe deadline and fell back12shadow/0serve. Old-d and
  finalstock UNRUN: NO complete timing verdict. Old daemon restored/idle,
  allthreadsdetached/source+tools+control unchanged; sharedTRJ enabled fresh
  healthy/used0/active0 at21:18, END5225. Both warm traces exceeded30s: partial,
  so observed new0FICLONE is NOT complete syscall-absence evidence.
- [x] Read actual probe policy: failed observations retry after30s; no latched
  forever claim or product probe edit. Normal literal untraced sysroot/version
  queries0/0.120s and0/0.097s. Dynamic Python probe command was DCG-blocked and
  did not run; resolved with statically explicit read-only executable commands.
- [ ] Warm comparison PREPARED, not dispatched: worker control18790B/cf8801d4/
  inode25308/dev191; relay2069B/25bcd7f8/inode14098880/dev49. Add exactly one
  untraced fresh-target prime per restart, ALL12 checks still require ALL11
  fresh=false/ALL8stockequal and EVERY RABS prime/warm/measured8serve/0exec.
  Same original cache, deadlines,30s samples, profiles/pins/sampling policy;
  primary old/new/new/old measurements unchanged. Verify actual tracer ancestry/
  allthreads before Cargo; record full-window versus partial coverage explicitly.
- [x] Native B1 CHECK scenario PASS1/1/zeroignored,822.28s: real dependency
  execution/cache replay/edit/relocation/invalidation/expected failing script.
- [x] B1 native4 baseline completed all four as above. Original3600s overall/
  Cargo300/helper600/fullSDK unchanged; no performance/fleet claim.
- [x] Match live durable journal request1793914321153640738: compiler0,
  executedtrue/residual0/stopnull/retained-result acknowledged+released. SAME-ID
  reconnect nevertheless says completed_deliveryfalse/delay24123ms/session-error.
  A later transport failure was incorrectly gated by outcome.is_ok() despite
  the existing stricter durable advancing-frontier proof. Preserve snapshot in
  native results/live-worker-requests-2132.json and held worker stderr.
- [ ] UNQUALIFIED runtime repair under lease2240: use existing advancing durable
  delivery proof for reconnect classification; preserve every ACK/release,
  request identity, anti-replay, cancellation/uncertainty and persistence check.
  Error remains logged; no deadline, jitter ceiling, execution/replay authority,
  hash, sampling or source/target guard changed. This is a separate lever from
  B1metadata copy policy; do not attribute B1 timing to the newer worker.
- [ ] Strengthen existing real TLS cold/prewarmed service scenarios under2244:
  each of THREE actual fresh result receipts must earn exactly ONE zero-delay
  completed reconnect; unchanged frontiers must have nonzero jitter. Existing
  heartbeat/owner-byte/restart/compiled-output checks and waits retained.
  Local pinnedrustfmt0. Require fresh normal build/full compiler gates, worker
  inventory and native replay, plus old-binary negative before closure.
- [ ] Compile and run this new worker repair; preserve current baseline and
  peer commits81d54e78/133b0a30. Public cache4/same-invocation ordinaryRCH and
  population-cost/break-even remain unrun for B1; native baseline still running.

- [x] Preserve B5 DSR38bda00e TIMEOUT at original3600s: workspace/alltargets
  check0/1409.17s, fmt0/16.09s, strictClippy0/1437.87s; CLI test executable
  was still compiling, ZERO completed inventories. CLI6/native5, not green.
  ALL1758/control7547B/abc1f3cb unchanged, owned source/job/TMP processes absent.
  Results/TMP preserved by rename to *-timeout-38bda00e; local receipt
  terminal-metadata-privatecopy-b5-timeout.json/cc589fb5. No threshold changed.
- [x] SAME B5 full9 gate retry PASS, same source/control/version/3600s,
  normal Cargo cache. Retry fmt0/20.89s, workspacecheck0/2.73s, strictClippy0/
  2.64s; ALL1064 cases passed as above. Cached QA speed earns no RABS win.
- [x] Stage genuine B1 candidate privately at worker bin-metadata-privatecopy/
  rabsd:8178704B/a362888a,0500,uid1000/single-link and release receipt checked.
  NOT started. Exact B5quality receipt and terminal DSR success still required
  before prepared9-case comparison; shared TRJ remains unreserved.
- [x] Shared main advanced independently to e8671b02 and includes our changes
  plus concurrent disk work. Preserve it; no root commit/push or relabeling.
  Freeze exact e867 source1758files/tar64870400B/ec28a8dd. Its UNUSED quality
  controller6551B/efbb5a29 and config are preserved, superseded by frozen7be1
  including the preview repair. Current prepared controller8171B/9bc308ea/
  inode14093656/dev49 requires matching194-pass component proof plus B5pass,
  then full compiler gates/ALL9 suites retaining EVERY B5test name. Source
  installation/execution HELD until B5terminal/audit/quiescence/retirement.
- [x] Review UBS delta: five added test assertions and one fixture expect explain
  all six added warnings (6672→6678); four critical shell-fixture findings are
  unchanged from baseline. No suppression and no scanner-clean claim.
- [x] Preserve separate old native worker gate FAILED150/151. Code confirms
  its collect_prefix assumes lossless bytes,
  while production Lane::record uses try_lock and explicitly reports contention
  gaps. A legitimate repair must account exact data OR explicit gaps, retain
  complete output/hash checks and detect invalid queries consuming the cursor;
  merely accepting offset5 or sleeping is insufficient. Failed raw frame was
  not retained: contention is source-supported diagnosis, not captured causation.
- [x] Manual TEST-ONLY repair under lease2062 accounts all prefix bytes by exact
  returned hex slices OR exact explicit gaps; unchanged3s/no-progress bound and
  full retained output/hash/terminal/lease assertions. Three new cases exercise
  mixed data/gap and planted silent-consumption/substitution refusals. No runtime
  edit or performance credit. Local pinnedrustfmt check0; UBS1critical/140warning
  versus baseline1critical/126warning. Existing panic is in cfg(test) module;
  added warnings are four assertions, three bounded slices and seven unwraps
  in test accounting. No new runtime panic and no scanner-clean claim.
- [x] DSR7fbd9186 preview components SUCCESS0/1037s: frozen7be1,1758files,
  control7369B/0d7dbcb2, source/control aftermatch. Actual154/154worker +40/40
  SDKpool, zeroignored, every original151 name retained. Four original native
  cases compiled/listed, ZERO native scenarios executed. Normal3600s/profiles/
  pins/jobs1. Local collected components_linux_amd64.json28350B/907fadf5;
  genuine harness760638200B/7d21f895. This is component proof, not useful RABS.
- [x] Native4 consumer DISPATCHED and all4PASS as above: control26460B/c75dc60c/
  inode14095288/dev49, original four CHECK/BUILD/cold/persistent-service cases,
  normal genuine B1ALL7/bothTLS tools and matching7be1 harness. Complete original
  SDK5256entries/4270files/1921340623B, original Cargo300s/helper600s/SDK30min/
  concurrency4/DSR3600s and all storage/source/ownership guards. B5full9 and
  matching component PASS are prerequisites. Same-host loopback scope only.
- [x] Read-only Mac dependency attribution: retained NFS asupersync checkout
  78b6463 has unresolvable HEAD, zero indexed paths and no .cargo-ok. This is an
  incomplete Git checkout, not a valid prepared dependency tree; it does not
  independently establish why the prior timed-out run stalled. No Mac build,
  storage-policy change, checkout overwrite or root-pressure bypass performed.

- [x] Retain ad13d607 FAILURE: all783 core/RABS/regression tests pass, API
  277/280pass/3fail/0ignored,266.15s; all1758 source/control aftermatch.
  All3 failures are unchanged history-reaping ownership guard refusing
  fixture0664 under observedumask0002 (15 retained matching fixtures audited).
  No assumption that these were environmental or an optimization failure.
- [x] Observe API test using actual shared job-leases, then finishing naturally.
  Identity-fenced cancellation found PID already absent BEFORE opening pidfd:
  NO signal sent. No shared-history loss established. Preserve failed receipts.
- [x] Manual repair: valid journal fixtures explicit0600; census directory
  bound to DaemonContext at launch using SAME default resolution; test contexts
  get private roots. New real two-context/fresh-journal/malformed isolation test.
  No reaping/inode/bytes/permission/retention/assertion predicate relaxed.
- [x] Freeze B5source b5dba07c,1758files/tar66375680B. RABS dependency closure
  EXACT genuine b1bc production inputs; additional differences are only
  rch hook tests plus rchd api/main/cancellation. Normal ALL7/bothTLS b1bc
  artifact stays authentic, never relabeled current RCH production.
- [x] Retire failed bcd source non-destructively after ALL1758 hashes/process
  quiescence: source-metadata-privatecopy-apifmt-20261105-retired-ad13d607.
  Reuse canonical build pathname for B5; preserve unchanged bytes/mtimes and
  advance changed-file mtimes so Cargo honestly rebuilds. Retirement receipt
  in job-metadata-privatecopy-lease-quality-20261105/source-retirement.json.
- [ ] B5 full quality RUNNING, control7547B/abc1f3cb, source b5dba07c.
  First timeout retained; unchanged retry compiler gates all0 as above.
  SAME original3600s,
  normal profiles/pins/jobs1, ALL9 inventories/zeroignored and compiler gates.
  Runner also uses private RCH/XDG/socket state, never a substituted HOME.
- [ ] Local per-context scan-permit follow-up is NOT qualified yet. Context
  clones share the same one-scan quota; independent daemon contexts do not
  interfere. Extend the same isolation regression with held-permit refusal
  through a clone and independent-context progress. It changes only RCHd,
  outside b1bc RABS dependency closure. Full latest-source gates remain required
  before committing/pushing this follow-up; no current-head green claim.
- [ ] After B5terminal0, run genuine b1bc RABS comparison/public probes using
  exact B5proof. Preserve RABS and unrelated RCH qualification boundaries.
  Comparator now16980B/97062a25/inode26183/dev191; public29208B/5107f556/
  inode14105346/dev49. Older UNUSED controls preserved via rename.
- [x] Refresh UNUSED relay: canonical SSH rename timed out; dependent copy
  correctly refused existing0400 file. Preserve old08b9 via confirmed rename,
  then copy/verify new2053B/2f284974/0400 sequentially. It expects comparator
  97062a25/inode26183. Public config now pins29208B/5107f556/inode14105346.
  No workload executed; all readiness/performance/ownership gates unchanged.
- [ ] Real SAME-invocation old/new/stock, exact8serves/all11fresh/all8bytes,
  complete trace coverage, then PUBLIC exact8commit/2x8verify/8serve plus
  ALL6 ACK/all4release. Fresh reservation only AFTER qualification; no peer
  cancellation/timeout/policy changes. Include population cost/break-even.
- [ ] Qualify latest scan-permit follow-up, review final UBS vs baseline,
  fresh ownership guards, commit only remaining owned changes, push main and
  legacy mirror if needed. Existing e867 shared commit is preserved.
  M6/fleet/native/Mac acceptance remains open; no closes or wins claimed.

**Build/check checkpoint, November5 at17:49UTC (work ongoing):**

- [x] Genuine normal combined ALL7/BOTH TLS prebuild b1bc: DSRb3ba3c4a
  success0/1346s (Cargo1339s). All1758 inputs/control aftermatch. Candidate
  rabsd8178704B/a362888a; optz/LTO/strip and ring+aws_lc_rs unchanged.
- [x] Preserve original current-head E0716 failure DSRdfcb2894. Manual
  tests.rs lifetime binding keeps every existing assertion; cfg(test)-only.
- [x] Corrected846 quality DSRd6654e8e FAIL: fmt0/14.657s, fullworkspace
  alltargets check0/551.487s, strictClippy101/104.634s. Existing current-head
  ApiRequest ReleaseWorker520B exceeded enum variant lint; zero tests ran
  after failfast. All1758 inputs/control aftermatch; never report green.
- [x] Manual api.rs repair under lease1928: box ReleaseWorker at parser,
  unbox before unchanged handler/tests. No lint allow, protocol/assertion,
  ownership/release/refusal gate or RABS dependency change.
- [x] Freeze1758-file9a7e9ead source/control6625B/b28c4afb, preserving actual
  b1bc production provenance. Only additional differences tests.rs/api.rs;
  rabsd dependency closure still exact. Do not relabel b1bc rchd API-fixed.
- [x] Preserve9a DSR3926fa72 fmtFAIL1/17.15s: two API line wraps; no
  compiler/tests ran. Apply exact rustfmt line wraps manually, freeze bcdcd250
  (same1758files). Fullquality control6625B/fdca5f1f; original9a retained.
- [x] Fullbcd compiler gates PASS: fmt0/16.44s, workspace/alltargets check0/
  666.88s and strictClippy0/679.03s. No lint suppression or threshold change.
- [x] Preserve DSR25750882 TIMEOUT at unchanged3600s: first CLI test executable
  cold build2021.44s, then82SSH0/84.40s,501key0/3.78s,4realrustc0/2.57s.
  Exactly587 tests/zero ignored passed; selector was compiling, six suites
  remain UNRUN. This is NOT whole qualification success. Post-timeout audit
  confirms all1758 inputs/control unchanged and no owned processes active.
  Preserve results/TMP by rename to *-timeout-25750882; no deletion/overwrite.
- [ ] SAME frozenbcd source/control/full9-suites gate retry RUNNING, SAME
  original3600s deadline/normal profiles/pins/flags/jobs1; reuse normal Cargo
  artifacts, rerun ALL compiler gates and all tests. Count repeated tests ONCE
  in eventual successful invocation. No gate relaxed or result relabeled.
  Retry now passes fmt16.25s/check1.80s/strictClippy1.93s and ALL751 core
  tests (82/501/4/164, zero ignored). Selector cold executable502.86s,
  actual164tests2.27s. RABS adapter/regression/API inventories still pending.
- [x] UBS source+test raw1:4critical/3497warning/2114info, EXACT unchanged
  HEAD-baseline counts; all4 are existing shell fixture calls. API scan and
  baseline both0critical/1991warning/656info. No scanner-clean claim/suppression.
- [ ] After quality0, privately install genuine candidate and freeze old/new
  balanced live comparison with ordinary Cargo incumbent in SAME invocation.
  Require all9 fresh targets, all11 units/8 registry bytes, actual8serves,
  old FICLONE positive/new zero; fenced own-daemon lifecycle and full after-audit.
  Check trace coverage/positive activity against each warmup duration before
  inferring that zero observed calls covers its complete materialization.
- [ ] Then public RCH cache4/full-project stock comparison with ACK/all4release.
  Prior23% loss remains; no useful/fleet/native-M6/release qualification yet.
- [ ] From that SAME-invocation public result, report first-three-round
  population/verification cost and whole-workload warm-run break-even against
  ordinary RCH. A warm-only win cannot establish practical net benefit.
- [x] README exposes opt-in profile; revise existing worker-cache guide to
  replace stale unavailable-Rust/GitHub-workflow claims with observed DSR
  functional proof AND23% performance loss. Current optimization stays pending.
- [x] Read-only Mac attribution: old NFS stage has Cargo package-cache and Git
  checkout state, without registry/src or target artifacts. Investigate dependency
  preparation rather than infer Cargo never ran from absent compiler output.
- [x] Check configured alternate mminiold: reachable, pinned08-31 installed,
  32GiB RAM/51%free/no build processes. Its configured ExtData mount is absent.
  Existing APFS image passes SBH20G, but physical USB backing FAILS unchanged
  threshold14% (7.488%free/1.198TB). Do not use child image to hide physical
  pressure; no Mac build/threshold/config/deletion action taken.

**Measured lever and active builds, November5 at17:14UTC:**

- [x] Worker/Cargo diagnostic DSR96bd70a4 completed0/63s: six Cargo0,
  all11fresh/all8stock-equal; FOUR candidates each8hit8serve/execute0.
  Stock5.9758/5.9264s, candidates10.4337(traced)/8.9332/9.6835/8.8828s.
  Still a performance LOSS. Daemon-only trace omitted relevant syscalls;
  do not mistake overlapping Cargo-family wait totals for wall time.
- [x] Request/reply DSR66efb23e completed0/48s: three Cargo0, exact8serves,
  all11fresh/all8equal/inputs+tools unchanged/every daemonthread detached.
  Locate the wait AFTER hit acceptance and BEFORE metadata notification.
- [x] Full syscall DSR4d688c05 completed0/57s: three Cargo0, exact8serves,
  all11fresh/all8equal/inputs+tools unchanged/every daemonthread detached.
  Actual FICLONE request0x40049409:32calls/4.764249s/max0.595589s;
  remaining17ioctls0.000260s. fsync32/0.880734s;statx42204/0.773054s.
  Byte-pointer-only traces retain no frame/environment payloads. This proves
  a CoW materialization bottleneck; SQLite/runtime speculation is unproved.
  Original16:54+30min reservation ended4858; sharedfreshhealthy/used0/active0.
- [x] ONE manual runtime edit under lease1922: output_install.rs selects the
  EXISTING verified PrivateCopy path for metadata/dep-info-only output sets.
  Sets containing archive payloads keep verified CoW. No threshold, cached
  probe, assertion, hashing, authority, custody, sampling or durability change.
  Ordering/tie-breaking/RNG stay exact; every private staged byte is still
  hashed and the same input/installation guards apply. Expected byte identity
  must still be proved by the live comparison. Impact4*confidence5/effort1=20;
  score is prioritization only, not a speed result. UBSraw0/critical0/warnings190.
- [x] Freeze CURRENT committed4d7927d3 plus that ONE code overlay:1758files,
  tar66375680B/b1bc1700; output_install50893B/d39c0705. RABS/Cargo/toolchain/
  config dependency closure compared byte-for-byte to prior3f: ONLY that file
  differs. Existing e019 daemon remains authentic incumbent, not relabeled.
- [ ] DSR normal combined ALL7/BOTH TLS prebuild RUNNING (control4398B/cd190c5e).
- [ ] DSR full quality RUNNING (control5484B/ba102bec): fmt already actual0/
  15.10s; full workspace/alltargets check, strictClippy, >=751 prior core tests
  plus existing output-install/metadata-replay/handshake inventories pending.
- [ ] After BOTH terminal0 and source/control/tool after-audits, install candidate
  privately and run old/new in SAME comparison invocation. Keep the same cache
  origin and real mandatory verification evidence; stop only verified own idle
  daemons via process identity fencing. Record startup/warmup separately, include
  all costs in evidence, fresh targets/all11/all8byte checks/actual8serves.
- [ ] Rerun genuine public cache4 and full-project live-stock comparison; require
  every ACK/all4release. No useful/fleet/release/M6 closure before its evidence.

**Attribution checkpoint, November5 at16:48UTC (work ongoing):**

- [x] Full public functional-pass/performance-loss receipt pinned:
  DSR682dd5d8 completed0;9635892B/f65bae60. Prior23% loss remains a loss.
- [x] Preserve DSRb597592b public profiling FAILURE: ordinary-RCH stock sync
  hit unchanged81000ms limit, CLI103/job30096584700067841 terminal1/ACK/
  all4release/execution_started=false. ZERO RABS/trace runs. Source/tool/control
  aftermatch, privatequiet/exit0, END4803/sharedfreshhealthy0. No timeout change.
- [x] Preserve worker-local diagnostic failures: DSR122422ba operator quoting
  SyntaxError before workload; corrected relay DSRb61186d7 correctly FAILS its
  warm-cache premise. Stock7.579s; actual candidate103.448s/execute8+commit8,
  served0. ALL11fresh/ALL8metadata stockequal/source+tools unchanged. Daemon
  CPU1.37s over103.47s, insufficient to identify the waiting cause. INT/I1
  collector emitted attach lines without a summary; all daemonthreads freshly
  proved TracerPid0. END4822/sharedfreshhealthy0. No optimization credit.
- [x] Collector control: TERM/I2/explicit output produces actual syscall
  summary on own idle daemon and proves every thread detached. Read upstream
  SQLite WAL/FULL durability documentation and actual bundled SQLite3.53.2;
  production code/storage/policy unchanged. Do not infer the bottleneck yet.
- [ ] DSR worker-cache-profile-cont (START4828) follows the eight ACTUAL new
  commitments, with two mandatory8/8 verification rounds before two8/8 serves,
  both live stock comparators, six fresh targets/ALL11fresh/ALL8byte equality.
  First verification95.157s actual; second pending. Trace only real serves,
  summary-only wall-time I/O, original300s Cargo/SBH20G/30min cutoff. Worker-side
  diagnostic scope is distinct from public RCH qualification and utility wins.
- [ ] Obtain ranked syscall evidence, then choose ONE measured lever; full
  durability, sampling, input/source authority and compiler gates stay binding.

**Latest execution checkpoint, November5 at16:22UTC (November5 local):**

- [x] RABS PUBLIC ORIGINAL cache4 genuinely PASSES, DSR e89442c3 terminal0:
  ordinary-RCH stock7.0416s; RABS17.6119/13.1234/16.7058/8.1068s.
  Exact original execute+commit, two execute+verify, then execute0/hit1/served1;
  all5 ACK0/all4release,50420B/c94e3e58 stock metadata,3automatic refreshes,
  private dispatcherquiet/exit0/source+tools unchanged. Rust e019 + launcher3f
  provenance retained separately. Terminal215734B/3603d3b3. END4677/sharedhealthy0.
- [x] Launcher quality3f DSR controlfix terminalSUCCESS:340/340 across SIX
  suites/zero skipped, original-launcher negative raw1/expected1, full fmt0/
  14.05s, workspace/alltargets check0/413.51s, strictClippy0/430.30s. All Rust
  inputs match e019, whose actual normal ALL7/BOTH TLS/751 proof stays authentic.
- [x] Preserve d2679a89 larger-probe COLLECTOR FAILURE: real stock0/18.810s,
  ACK/all4release,11 actual fresh Cargo records plus successful build-finished
  in RCH stderr; stdoutempty. ZERO candidates run. Restore sharedhealthy0/
  END4713. Fix ONLY operator parser to read both streams and distinguish full
  target identities; actual binary metadata is zero bytes and still counted.
  Registry-library zero/missing output still refuses. ALL11/ALL8 retained.
- [x] New SAME-invocation real FULL rabs-key workload FUNCTIONAL PASS:
  TWO bracketing ordinary-RCH stock runs plus FOUR RABS runs, six independent
 1752-file source trees/targets. Every run reports ALL11 fresh compiler units
  (8 registry libs,2 workspace libs,1 binary), all8 library metadata exactly
  stock-equal, all6 jobs finished/ACK0/all4release. RABS r0execute8+commit8,
  r1/r2execute8+verify8, r3execute0+hit8+served8.4automatic refreshes and ZERO
  operator refreshes. Private dispatcher quiet/exit0; all after-audits match.
  START4735/END4764, shared freshly restored healthy/used0/active0.
- [x] Report PERFORMANCE LOSS separately: stock22.7476/22.7957s;
  RABS96.8010/121.2769/105.6317/27.9816s. Warm/mean-stock1.22879,
  about23% SLOWER despite8 genuine serves. No useful/speed/fleet/release claim.
  This is one complete workload observation, not a percentile study.
- [ ] Highest-priority next work: bounded source-bound overhead attribution
  on this exact warmed public path before any optimization.
  - [ ] Freeze scenario/output contract and retain the SAME workload/normal
    binaries, exact source/tool/host/storage fingerprint; no kernel tuning.
  - [ ] Inspect existing CPU/I/O/latency observability and available tools;
    distinguish daemon work from Cargo/RCH/transfer and syscall wait.
  - [ ] Run one bounded diagnostic with complete terminal/release evidence;
    label profiler timing diagnostic, never a normal-profile speed result.
  - [ ] Rank observed CPU/I/O/contention costs; falsify speculative explanations.
  - [ ] Choose ONE measured high-return lever; preserve sampling, byte checks,
    source authority, durability, memory/storage guards and original clocks.
  - [ ] Requalify code and rerun live incumbent/candidate SAME invocation;
    retain any loss without retuning gates. Statistical latency/tail claims
    require their own repeated study; do not invent p95 from these samples.
- [ ] Broader native worker150/151 preview failure remains OPEN; current-source
  SDK40/harness/native4 HELD/UNRUN. Mac frontend still pending. M6/S7/M8 OPEN:
  no distinct-host canonical compiler,15-agent storm/singleflight or >=2x win.
- [x] Complete Python UBS scope:23critical/60warnings/402info versus untouched
  two-file baseline23/59/400, raw1 both. No new critical finding or scanner-clean
  claim. Extensionless launcher scanned via exact readonly .py byte copy.

**Earlier execution checkpoint, November5 at15:44UTC (retained):**

- [x] Core e01923f8 DSR5a75f4b8 terminalSUCCESS; independent normal ALL7
  prebuild7bda062b terminalSUCCESS.751 tests/fullfmt/check/strictClippy,
  BOTH TLS providers, versions/wrapper and all1752/control/tool after-audits.
- [x] Original actual public cache4 DSRfb84b2f8 remains FAILED: stock0/7.934s;
  r0execute1+commit1/16.794s; r1/r2execute1+verify1/13.707s and14.829s,
  SAME actionkey a47a1cf6. This proves host-placement key stability in practice.
  r3serve-fault: tempfile staging names the RETIRED first r0 source TMPDIR;
  fallback compiles0/6.995s. NO hit/served/cache-benefit claim. All5 jobs
  finished/ACK0/all4release, all metadata50420B/c94e3e58 stock-equal,
  dispatcher quiet/exit0/source+tools unchanged. Shared restored healthy0,
  START4653/END4654. Current reservation NONE.
- [x] Read retained actual daemon log: FOUR automatic typed-stale capacity
  refreshes,86563B/198fa298. NO operator refresh command. This positive runtime
  evidence is separate from the failed cache-serve acceptance.
- [x] Manually fix ONLY scripts/cargo-rabs startup: new daemon child TMPDIR
  uses verified persistent private StartupLock.path. Cargo env and attached
  daemon policy stay exact. No replay validator, clocks or source-custody edit.
  Add real-child/socket/temp-file lifetime test to existing Python test file;
  fixture scope explicitly does NOT prove RABS serving.
- [x] Freeze3f3d387d source1752/archive65832960B, ONLY those two Python files
  differ from e01923f8. ALL Rust/Cargo/worker-adapter inputs identical; retain
  AUTHENTIC e019 normal binary source tags, never relabel/rebuild for a Python
  fix. Corrected launcher138461B/2da418fe staged in fresh bin-temp with seven
  unchanged Rust binaries; private state-temp VIRGIN. Manifest e5a0a447.
- [x] Original-launcher negative fails the exact new lifetime test. Initial
  DSR7d2aecbf control wrongly expected JSONDecodeError; actual failure is a
  socket TimeoutError after failed explicit-dir staging. Preserve that control
  failure. Correct ONLY operator classifier; source3f3d387d unchanged.
- [x] New launcher quality: ALL340 tests PASS/zero skipped across SIX suites:
  99 main,15 environment,22 incarnation,16 job-controls,59 local,129 canonical.
- [ ] DSR rabs_daemon_temp_main543_quality_controlfix ACTIVE, version
  2.1.35-daemon-temp.3f3d387d.ce4cb46e, control8540B/ce4cb46e/inode13943564.
  Original-launcher negative raw1/expected1 retained; new suites0; repeat full
  compiler gates over byte-identical authentic Rust root still required.
- [x] Fresh ORIGINAL public4 job-public-daemon-temp-main543 prepared,
  control20759B/ac3d3b39/inode13943730/mode0400, qualified Rust e019 + launcher3f.
  DSR configured but HELD until quality terminal0. Fresh five projects/targets,
  state-temp/transfers-temp/pools-temp. No tee, no operator refresh, same ladder,
  stock metadata, all ACK/releases, original60s readiness/30min window required.
- [ ] Run actual public4 after quality0, restore shared fleet on any outcome,
  then full real rabs-key six-run comparison with TWO bracketing stock runs.
- [ ] Broader native qualification still FAILED/HELD at worker150/151 preview
  case; SDK40/harness/native4 UNRUN for e019. No assertion relaxation made.
- [x] UBS raw1 preserved: first Python scan covered only extensioned test;
  complete two-file scan uses byte-identical readonly cargo-rabs.py copy,
  sha2da418fe, and reports23critical/60warnings/402info. No scanner-clean claim.

**Earlier execution checkpoint, November5 at15:21UTC (retained):**

- [x] e01923f8 core ALL751 tests PASS/zeroignored: SSH82, key501,
  actual-rustc4, selector164. Full workspace/alltargets fmt0/15.16s,
  check0/418.60s, strictClippy-Dwarnings0/432.54s. Normal ALL7 pending.
- [ ] DSR normal ALL7 prebuild runs the SAME frozen source concurrently with
  check/Clippy at jobs1 per invocation, normal profiles/BOTH TLS providers;
  control4217B/ea3705bc/inode13907962/mode0400. It intentionally warms the
  release target: later original producer release duration may be incremental,
  NEVER a build-speed improvement. Public consumers require actual terminal0.
- [x] Preserve extra components DSR e037d9b6 as FAILED: worker150/151,
  zeroignored; output_preview_session_tests live-preview terminal-race case
  expected offset0 but observed5 at line348. Production preview is explicitly
  lossy/nonblocking; no test relaxation or speculative product edit made.
  SDK40/harness/native4 remain UNRUN for this source, broad native gate HELD.
- [x] Freeze ORIGINAL public stock+4 consumer: job-public-handoff-fence-main543,
  control19601B/4792c519/inode13866220/mode0400; require751/static/ALL7,
  actual automatic capacity refresh, exact stock metadata and every ACK/release.
- [x] Prepare full actual rabs-key workload: SIX identical1752-file worktrees
  (10512 files), fresh targets, virgin project cache. TWO live ordinary-RCH
  stock runs bracket FOUR RABS runs in SAME invocation. Count every Cargo
  compiler unit including workspace/build scripts, forbid CargoFresh, compare
  ALL registry metadata and record all decisions/misses/ineligible units/times.
  Require preceding original4 acceptance on identical tools/source first.
  Controller22307B/967199ac/inode13926936/mode0400, HELD/UNRUN.
- [ ] After actual producer0, stage only matched tools to private bin-handoff,
  obtain real zero-active/drained shared reservation, run original4 then full
  real-project comparison under original30min bounds. Restore shared worker
  and send terminal/drain evidence on EVERY outcome. No TRJ reservation yet.
- [ ] Native4 current-source controller24776B/bf10ba6b prepared but HELD:
  requires both full751/compiler/ALL7 producer and full151/40/harness components;
  the failed worker test cannot be skipped to run a claimed qualified consumer.
- [x] Scoped UBS remains raw1:41 critical shell-execution findings versus40
  untouched baseline,985warnings/594info. Added fixed-input refusal-test shell
  launch reviewed; no scanner suppression or clean-scanner claim. M6 OPEN.

**Earlier execution checkpoint, November5 at14:48UTC (retained):**

- [x] Preserve df55536c DSR ced45635 as terminal FAILED:81/82 SSH pass,
  zeroignored. All new handoff/permissions negatives and six original failed
  fixtures pass. Empty legacy cancellation still fails its obsolete assertion
  that the cancelling fence disappears; later key/QA/release UNRUN.
- [x] Establish this is a test-contract defect using original commits:
  2f61575e added the absent-fence assertion on October12;2070d439 deliberately
  retains and confirms permanent cancellation fences since October30, preventing
  receipt collection from reviving delayed acquires. Production script unchanged.
  Replace absence with EXACT complete fence bytes, no claim/pending/source
  rights, delayed-acquire refusal, then retire the receipt without deletion and
  require delayed-acquire refusal AGAIN plus exact receipt reconstruction.
  Win/lose split: valid permanent-fence retention becomes a pass; missing,
  malformed, roots-mismatched or authority-granting outcomes remain failures.
- [ ] New frozen e01923f8 DSR rabs_handoff_fence_main543_build,
  2.1.35-handoff-fence.e01923f8 launched14:56UTC. Archive65832960B/e01923f8,
  control14102B/3489223a/inode13850150/mode0400;1752 files, ONLY ssh.rs test
  changes beyond df55536c. Same82/501/4/164 denominator, all original clocks,
  profiles/storage/ownership/static/release gates. Public consumer moved to
  fresh job-public-handoff-fence-main543, still HELD/UNRUN pending terminal0.

- [x] Retain handoff b49c16db DSR b03b1dfd as FAILED: source SSH suite
  74/81 PASS,7 FAIL, zeroignored. BOTH new handoff regressions and the existing
  supervised claim/release/caller-loss test pass. Subsequent key/selector/
  compiler/release work UNRUN; all1752-source/control after-audits match.
- [x] Inspect the actual failing fixture objects: private test parents and
  registries were0775, pair locks0664 under the inherited creation policy.
  Production custody correctly rejects group/other writable parents/records.
  An optional umask diagnostic was blocked by automatic review and never run;
  read-only dcg explain subsequently allows it, but direct evidence suffices.
- [x] Manually establish0700 fixture directories/0600 positive records, use
  the existing independent source-lock fixture helper for all pair cases,
  preserve malformed bytes and require their specific malformed-record refusal.
  Add planted0770-parent and0620-owner negatives: neither may grant/mutate
  source or repair an unsafe record. NO production validator or umask change.
- [ ] Qualify frozen df55536c (only ssh.rs fixture changes beyond b49c16db):
  source1752, archive65822720B/df55536c; controller14132B/f9246ed0,
  inode13860916/dev49/uid1000/mode0400. DSR
  rabs_control_handoff_testfix_main543_build,2.1.35-handoff-testfix.df55536c
  launched14:47UTC, original3600s/jobs1 and parent49+scratch78 SBH20GiB.
  - [ ] ALL82 SSH tests FIRST, zeroignored, all old cases plus new negatives.
  - [ ] Key501/actual-rustc4/selector164, zeroignored.
  - [ ] Full workspace/alltargets fmt/check/strictClippy, normal ALL7/BOTH TLS
    providers, versions/real wrapper, source/control/tool after-audits, terminal0.
  - [ ] Stage only these matched binaries into fresh private worker paths;
    rerun live stock plus ORIGINAL four-round cache ladder, with no diagnostic
    tee, no operator capability refresh and no path-padding workaround.
  - [ ] Require actual automatic refresh, live stock metadata equality,
    every job ACK/all4release, dispatcher quiet, shared fleet restored.
  - [ ] Larger real workload with SAME-invocation live incumbent; native
    service requalification after final production code; Mac frontend remains
    separate. M6 stays open until its actual multi-host/storm requirements pass.

**Earlier execution checkpoint, November5 at14:20UTC (retained):**

- [x] Key-only0f56d77d DSR terminalSUCCESS:501/501 library+4/4 actual-rustc,
  fmt0/15.11s, workspace/alltargets check0/476.51s, strictClippy0/483.76s,
  normal ALL7 release0/977.82s with BOTH Rustls providers, six versions/real
  wrapper0, all1752/control/tools after match. Terminal68601B/610eb77b.
- [x] Combined automatic-refresh5c32809b DSR terminalSUCCESS: same505 tests
  plus ALL164 selector tests PASS/zeroignored; fmt0/15.49s, check0/455.19s,
  strictClippy0/469.16s, normal ALL7 release0/932.58s, both providers,
  versions/wrapper0, all after-audits match. Terminal83240B/13ad19d3.
- [x] Preserve actual public key-fix DSR6accd22d as FAIL: stock103/2.75s
  BEFORE Cargo/source acquisition, invalid release frame from source holder;
  all4 cache rounds UNRUN. Job30096418035204097/rchw-123deaa6... finished,
  ACK1/all4releases, preparation cancelled/source cancellation settled,
  execution_startedfalse. Private dispatcher0/quiet/source+tools unchanged;
  shared restored healthy0/END4650. Terminal75603B/93f450d2. Never credit
  cache reuse or performance from the qualified binaries alone.
- [x] Seven tiny source-derived transport controls pass but DO NOT reproduce
  the failure (terminal3558B/b48d1a0e). No speculative parser edit follows.
- [x] ONE actual compiled-path wire diagnostic reproduces103/3.25s. Private
  PATH tee executes real SSH, retains original/transmitted bytes privately,
  replaces ONLY the fatal diagnostic with same-length length/blank reporting.
  No guard/status/clock changes, raw values never printed, Cargo given unknown
  flag so no compiler can run. Invalid frame11B/nonblank; source-session input
  81931B=81920+11. All jobs ACK/all4release, dispatcher0/quiet; shared restored
  healthy0/END4652. Terminal30500B/efb830ee is diagnostic, NOT product acceptance.
- [x] Preregister the precise shell-buffer-boundary prediction: bootstrap
  114673B followed by26B heartbeat should leave11B after the8192-byte read
  boundary. Actual bounded no-lock/no-Cargo diagnostic confirms73/11B, while
  adjacent114647B and114699B controls return0/exact readiness+release. This
  identifies shell read-ahead consuming the first heartbeat prefix.
- [x] Manually fix ONLY source_lock_holder.sh+ssh.rs: monitor announces control
  ownership BEFORE heartbeat transmission; client still requires the separate
  exact source-ready marker. Both frames share original byte bounds and one
  acquisition deadline. Release parser, ownership,90/10s liveness, release/
  output limits and finite-RPC/Windows branches retained. Add computed8/16KiB
  boundary regressions and missing-handoff/wrong-source-ready planted negatives.
  Local fmt/diff/shell syntax0. No diagnostic tee/text patch enters this source.
- [ ] Qualify new1752-source543-control-handoff-b49c16db: ONLY these two files
  differ from qualified5c32809b. Archive65822720B/b49c16db; controller13944B/
  d81fd9a0/inode13885734/mode0400. DSR rabs_control_handoff_main543_build
  dispatched14:18UTC, original3600s/jobs1/parent49+scratch78 SBH20GiB.
  - [ ] ALL inventoried SSH/source-lock tests FIRST, including both new tests.
  - [ ] Key501/actual-rustc4/selector164 zeroignored, full fmt/check/strictClippy.
  - [ ] Normal matched ALL7 with both providers, versions/real wrapper, every
    source/control/tool after-audit and actual DSR terminal completion.
  - [ ] New fresh public stock+ORIGINAL4-round cache ladder, direct launcher,
    no diagnostic tee and NO operator capability-refresh commands. Require
    actual daemon automatic refresh, exact live stock bytes, every ACK/all4
    release, original readiness/30min reservation; settle/restore on any outcome.
    Older source5c public controller19528B/b2187d98 is prepared but HELD/UNRUN:
    it has the unchanged faulty source-lock path; never blindly launch it.
  - [ ] Larger actual project with SAME-invocation live stock comparator and
    declared complete workload/cache coverage. One-crate reuse is not practical
    throughput/fleet proof. Reassess native service cases after final code.
- [ ] Native Mac frontend remains unqualified. Fresh read-only storage check
  finds existing owned NFS mount backed by real TRJ /bulk ZFS, UID501/mode700,
  parent and mount SBH20GiB0, prior lock-contention proof retained; physical USB
  ExFAT also admits20GiB. Earlier native Mac DSR0190c286 remains TIMEOUT4620s
  with no compiler output; do not infer compiler execution or success. No new
  Mac build/global export/configuration/install or storage-gate exception made.
- [ ] M6/S7/M8 stay open. No current public hit, larger-workload speedup,
  distinct-host canonical compiler,15-agent storm/singleflight or release claim.

**Earlier execution checkpoint, November5 at13:16UTC (retained):**

- [x] Earlier543-reopen-testfix full-SDK native acceptance is genuinely4/4,
  including actual delivered-program42/43, cold service and prewarmed/
  coordinator restart. These precede the host-placement/admission follow-ups;
  keep their authentic source, denominator and same-host qualification limits.
- [x] Diagnose the public namespace failure using own-child syscall traces:
  registry fsyncs took microseconds, but the old private transfer-directory
  fsync took20.562s against the unchanged15s namespace limit. The physical
  parent bulk pool is a healthy rotational-disk mirror, compressionzstd-7 and
  syncstandard. Receipt-mode topology ALREADY maps to the worker staging root;
  absent /build was not the defect. No production namespace edits were made.
- [x] Create private physical bulk/rabs-lilacshore-rch-fast-20261105, dev191,
  compressionoff/syncstandard, preserving parent properties and ALL durability
  barriers. Both parent and child pass original SBH20GiB; child free-percentage
  is not extra capacity. Unchanged diagnostic namespace body returns0/1.167s;
  separate trace sees staging fsync44.637ms. These source-derived diagnostics
  are not compiled public-RCH proof; the actual stock run below supplies that.
- [x] Actual current-binary public stock Cargo check completes0/7.69s through
  ordinary RCH on TRJ. Source receipt joins its finished job, terminal ACK0,
  all four ownership releases, and worker itoa metadata50420B/
  c94e3e58deea2b27f90a4fa2eadc564e3bc712c1a1a54122093f00b0bdf45505.
- [x] Retain first fast public candidate refusal103/0.10s BEFORE any worker
  grant: daemon explicitly says capacity sample stale after budget release.
  This is not an insufficient-space verdict. Supported real capabilities
  refresh supplies a new live sample; do not weaken the freshness guard.
- [x] Fresh-capacity continuation executes TWO actual public RABS compiles:
  0/21.21s and0/16.49s, each execute1+committed1, exactly matching stock bytes,
  ACK0 and all four releases. The original cache ladder FAILS at round1:
  expected verified1, observed committed1 with a different action key. Rounds2/3
  remain UNRUN. No hit, practical cache benefit or speed win is claimed.
- [x] Read actual retained CAS key_breakdowns:11/12 components match exactly;
  ONLY environment differs. Source, invocation, toolchain, policies, outputs,
  dependencies and Cargo layout projection match. No speculative environment
  exclusion or selection.rs production change was made.
- [x] End both previous reservations and restore shared TRJ healthy/used0/
  active0, private RCH authority terminal0, no jobs/leases/ownership failures.
  START4643/END4644 and START4645/END4646 retained. Private RABS daemon remains
  idle solely to inspect its retained cache; it is not a shared installation.
- [x] Finish named two-build compiler-environment diagnostic, DSR9075b5e6
  rabs_public_main543_environment_diagnostic/control22385B/69e1bc11, proxy3223B/
  3787d3a8. Actual rustc request bytes are forwarded unchanged; compare values
  with one ephemeral in-memory HMAC key, report differing NAMES only, never
  record raw values. Fresh projects/targets r2/r3, exact stock metadata and
  all original source/tool/storage/admission/ACK/release checks remain required.
  This is diagnostic-only, not a relaxed rerun of the failed cache ladder.
  Supported new shared reservation at12:57:54UTC, no-new-Cargo after13:27:54UTC
  (30min), START4647. Settle both jobs, stop only owned proxy/private dispatcher,
  then restore shared scheduling and send END even on failure. Actual two
  checks0/19.86s and0/20.57s, metadata equalstock, ACK0/all4releases; HMAC
  comparison identifies GOCACHE/GOMODCACHE/GOPATH/TMPDIR/SSH_CLIENT/
  SSH_CONNECTION/XDG_SESSION_ID plus already-handled CARGO_TARGET_DIR/PWD.
  Diagnostic overallFAIL: second capture was not acknowledged and not-published;
  proxy logged client BrokenPipe. Do not call its socket transport qualification.
  No rerun: actual request comparison already supplied the named diagnostic.
  Shared restored healthy/used0/active0, dispatcher0/proxy0, END4648. Old private
  RABS daemon later reports open_flights0/preparedactive0/queued0 and is retired
  with boot/namespace/birth/UID/executable-hash-checked pidfd SIGTERM; pidfd
  terminal-ready. Preserve all original files/cache; no bare-PID signaling.
  Terminal192204B/3a02bd77; stale-capacity76324B/4de54b16;
  failed original cache continuation161992B/ea28f859 retained locally.
- [x] Use the observed differing names to make the smallest safe cache-key
  correction. Preserve execution values and env!/option_env! read vetoes,
  including absent reads; bind changed semantics to a fresh policy identity.
  Exactly seven HOST_PLACEMENT_NAMES, no broad SSH/XDG/RCH/Go exemption.
  Every live profile wraps its full environment dataset in the new distinct
  rabs.live-dependency.environment.v1 domain and binds the exact name list,
  even when all names are absent. Old publications cannot satisfy that policy.
  Near-name/custom variables remain exact-keyed; complete execution unchanged.
- [ ] Finish fresh DSR build/check/strictClippy and affected tests, then rerun
  the ORIGINAL four
  fresh-target execute/commit/two-verify/hit+serve-with-zeroexec ladder. Never
  replace it with CargoFresh, key equality alone or same-host native proof.
  - [x] First new-source DSR2aa38b3a:501/501 library tests PASS, actual real-rustc
    conformance3/4FAIL because NEW test argv omitted Cargo --cap-lints=allow and
    planner correctly rejected it before compiler execution. Production checks/
    release UNRUN. Add only that missing setup argument; no assertion/planner
    relaxation. Preserve terminal52223B/665c3f9e and the partial local packaging
    archive from a directory-entry assertion (no remote code/compiler ran).
  - [x] Freeze1752-source testfix0f56d77d (65812480B archive), ONLY test setup
    differs from10a68450. Ordinary production code is unchanged between them.
    Controller13254B/aef311e1/inode13843344/mode0400, original3600s/jobs1,
    actual parent49 and scratch78 SBH20GiB guards. New DSR
    rabs_host_placement_main543_testfix_build dispatched13:09UTC.
  - [x] New exact source:501/501 library PASS/zeroignored;4/4 real-rustc
    conformance PASS/zeroignored. New oracle actually compiles placement-only
    variants to identical metadata, then proves all seven present AND absent
    option_env! reads produce real dep-info that the publication guard rejects.
    Full source/read closure is not claimed from the test's membership callback.
    Fullworkspace fmt0/15.11s; check/strictClippy/normalALL7 still pending.
  - [ ] Finish workspace check and strictClippy, matched ALL7 ordinary release
    (both actual Rustls providers), six versions/real wrapper and terminal source/
    control/tool after-audits. Do not reuse old binaries under the new source tag.
    Check0/476.51s and strictClippy0/483.76s now PASS. Normal ALL7 release is
    ACTIVE; source/control/tool final audits and terminal qualification pending.
  - [ ] New public run uses fresh private state-placement/bin-placement/pools-
    placement under real dev191; independent stock plus4sources/targets, direct
    ordinary launcher socket, NO diagnostic proxy. Prepare while compilation
    runs; start shared reservation ONLY after actual current producer qualifies.
- [ ] After the first complete public cache ladder, test a larger actual
  project workload with a live stock comparator in the SAME invocation. A
  one-crate served hit proves reuse, not practical wall-clock/fleet usefulness.
- [ ] Separately assess automatic one-shot real capacity refresh for a stale
  post-completion sample. The explicit supported refresh worked; retaining its
  freshness/admission gates is mandatory. Cache-key correctness comes first.
  - [x] After key501/real4 passed, manually implement ONLY selection.rs:
    collect typed Stale exclusions; use the existing shared-pool, background-
    permitted, generation-fenced live capabilities probe once; rerun every
    admission gate with the shared refresh allowance consumed. Unknown and
    insufficient samples do not trigger it. A failed/obsolete probe retains
    refusal; no accounting/expiry/floor/pressure/topology bypass.
  - [x] Strengthen the existing completed-budget regression with an actual
    SshPool whose connect timeout is zero: failed refresh must stay bounded
    and still report stale capacity. This is a unit negative, not remote-
    service qualification. UBS selection raw0/critical0/700warnings/189info;
    no scanner suppression. Code remains unqualified until DSR completes.
  - [x] Freeze source543-stale-capacity-5c32809b:1752 inputs, ONLY selection.rs
    differs from0f56d77d; all key policy/tests/production inputs otherwise
    identical. Archive65822720B/5c32809b, controller13486B/4ec6d701,
    inode13804374/mode0400. DSR rabs_stale_capacity_main543_build dispatched
   13:26UTC, original3600s/jobs1, parent49 AND scratch78 SBH20GiB.
  - [ ] Finish ALL inventoried selector tests plus key501/real4, full workspace
    fmt/check/strictClippy and normal ALL7 with both Rustls providers, actual
    versions/wrapper, source/control/tool after-audits. Earlier key-only
    producer continues independently; never relabel either source's evidence.
  - [ ] Run a fresh ORIGINAL public stock+four cache ladder with this combined
    source and REMOVE operator capabilities-refresh calls. Require real daemon
    refresh logs between settled jobs, same bytes/ACK/all4releases, no fallback
    or changed test ladder. Restore scheduling after terminal settlement.
- [ ] Collect remaining terminal receipts and update M6 evidence. M6/S7/M8
  stay open: cross-host canonical compiler, singleflight/storm,15-agent speed
  targets and signed release are not proved by these native/public diagnostics.

**Earlier execution checkpoint, November5 at12:22UTC (retained):**

- [x] Current-main543 producer573ecefe terminalSUCCESS: ALL7 ordinary release
  binaries built0/1184.13s, actual combined Rustls retains ring AND AWS-LC,
  all40 pool tests PASS/zeroignored, six versions and real wrapper/rustc0.
  Ordinary native harness rebuilt/listed; current worker-main inventory is151,
  not the older150. All1752 source/control/tool after-audits match. Terminal
  41623B/305d47ee; source543-reopen-current-0c5cd88a, no later peer edits folded in.
- [x] Preserve storage experiment f197bad6 as terminalFAIL: original cold CHECK
  PASS1/1/raw0/zeroignored/679.4878s including all cache/edit/relocation/
  invalidation/expected-failing-script assertions, unchanged300sCargo clocks.
  Original BUILD FAIL0/1/raw101/127.1047s: Cargo built and delivered real
  archives/executable, but old fixture's workspace-publication assertion failed
  BEFORE executing program42/43. Never claim that program ran. Current committed
  fixture already adds real native search/generated inputs while retaining the
  exclusion assertion; prove that current behavior with a fresh actual run.
  SDK/source/control/tool after-audits match, no observed owned roles remain.
  Terminal40658B/8793e8e6. Earlier compressed cold timeouts remain losses.
- [x] Current-source QAac2715f5: fmt0/17.17s, fullworkspace/alltargets check0/
  590.97s, strictClippy101/381.54s on ONE unused integration-test adapter.
  Worker151 was UNRUN after that failure. Remove only the obsolete four-line
  closed_workspace_metadata_dag_files wrapper; all callers already use the
  generic helper. No assertion/fixture/production/clock/profile/lint suppression
  changed. Local fmt/diff checks0. Freeze1752-input testfix1bb1b30d with exactly
  that integration-test file different; authentic ALL7 production source tags
  stay0c5cd88a because all other inputs/manifests/lock/profile are byte-identical.
- [x] Finish DSR5afa491c testfix qualification launched11:31:24UTC: fresh full
  fmt/check/strictClippy, actual ALL151 worker-main plus40 pool tests zeroignored,
  rebuild ordinary native harness from fixed test source and list original4cases.
  TerminalSUCCESS11:54:25UTC: fmt0/14.49s, check0/477.00s, strictClippy0/479.17s,
  worker151PASS/zeroignored/36.28s body, pool40PASS/zeroignored/1.39s body,
  fresh ordinary harness0/102.28s and all4 exact native names listed. All1752
  source/control/tool after-audits match. Terminal26698B/c45312d5.
  Control14050B/12b2bc2a/inode13829342/mode0400, original3600s/jobs1/concurrency4,
  source/build/report49 and private TMP78, BOTH parent/scratch SBH20GiB required.
- [x] Finish current native original CHECK, BUILD/
  delivered-program42/43, cold service and prewarmed/restart service in order.
  Staged controller25648B/77c948e4/inode13755360/mode0400; original full SDK77,
  runtime78, parent49 AND both children SBH20GiB, no SDKtrim/prewarm of cold
  cases/hash skips/time extension. All source/control/SDK/tool after-audits
  required. DSR e97d7e30 dispatched11:54:27UTC ONLY after QAcompleted0; complete
    SDK before-audit and all version/actual-wrapper/compiler probes pass. Actual
    DSR e97d7e30 terminalSUCCESS12:19:57UTC: FOUR original cases4/4/raw0/zeroignored:
    CHECK629.885s; BUILD/archive/delivered-program42/43 in508.003s;
    cold shared-service190.982s; explicit prewarmed shared-service142.453s.
    Both service cases execute THREE actual Cargo requests including after a
    graceful coordinator restart. Every original acceptance assertion and
    300/600/3600s limit retained. Full SDK/source/control/tools after-audits
    match; each case has no observed roles remaining and observer_errors[].
    Terminal63490B/17a4104b3b2017b122843f6e4f71016c505ad74d28ff16445b7174f866e9edce.
    This is current-source SAME-HOST loopback-TLS functional proof, not public
    ordinary-RCH/cross-host cache, fleet storm/speed or signed-release acceptance.
- [x] Review UBS raw1: four preexisting variable-executable test launches.
  Delivered service binary comes from one named Cargo artifact, rejects every
  non-Normal relative component and requires canonical path equality. Warm and
  native worker paths are explicit trusted test environment inputs canonicalized
  before launch. Delivered-program path is fixed under the test-owned target,
  checked regular/nonempty/executable. These findings predate the four-line
  removal; retain scanner nonzero and its2172warnings/556info, no suppression or
  scanner configuration change. This review is not a scanner pass.
- [ ] After terminal native evidence, update M6/remaining blockers and select the
  next practical gap. Distinct-host/publicRCH/fleet/15-agent/throughput/release
  acceptance remain unproven; same-host fixtures cannot close those milestones.
  - [x] Fresh read-only TRJ check: shared worker healthy/used0/active0, physical
    ZFS /bulk device54 passes original SBH20GiB at35percent/~5.42TB free and
    memory PSI0. Earlier refused normal roots do not establish /bulk admission.
  - [x] Stage ONLY private new /bulk/rabs-lilacshore-public-main543-20261105:
    seven exact current normal tools plus matching frozen cargo-rabs launcher,
    full byte hashes/regular-file/UID/nlink/execute-bit checks; readonly500,
    prepared-tools manifest SHA ddb2bbee7f08f9733ecc9dd79718b56003f936c65c284f041b40fb42f05da17d.
    Services/builds started0; no global installation/configuration changed.
  - [x] Execute original public ordinary-RCH stock plus4 cache ladder using
    current matched binaries, fresh independent sources/targets, actual execute/
    commit/two verify/hit+serve-with-zeroexec and exact stock metadata. Retain
    all ACK and four ownership-release gates, truthful slots, supported bounded
    shared reservation and SAME-ID recovery. Preparation failure before Cargo
    remains an actual failure; no fallback, CargoFresh or native pass substitutes.
    DSRc531c8b4 launched12:02UTC, control18887B/6beff6f6/inode13758714/mode0400.
    Fresh supported shared TRJ drain12:02:12UTC/used0/active0; original no-new-Cargo
    cutoff12:32:12UTC. Actual config/probe/readiness PASS, but STOCK FAIL103/17.42s
    BEFORE Cargo: NamespaceInitialization pre-admission refused, no source or
    execution grant, RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED status0/deadline-or-
    external-interruption after about15s. Public RABS ladder0/4/UNRUN. Preserve
    this current-client loss; newer client alone did not fix the peer's88240
    failure at the same boundary. Terminal59988B/6e6f4094, DSRFAILED12:03:02UTC.
    Ran alongside native on a DISTINCT physical compiler/storage host;
    current-source QA0 is mandatory, no quiet-window or paired speed claim.
    Staging/qualification does not credit older RCH47/reference8 as current.
  - [x] On public completion/failure, settle every owned job via original SAME-ID
    recovery as needed, require private pool/lease/ownership quiescence before
    stopping private authority and restoring shared TRJ scheduling. Send END
    to notified peers (START4641/END4642). Private pool active/queued/leases empty,
    ownership_failedfalse, private daemon0; supported shared enable0 and fresh
    TRJ healthy/used0/active0 at12:03:44UTC. Reservation is ENDED, no new public
    Cargo queued. No source/execution grant existed to replay or recover.
  - [ ] Diagnose current namespace supervisor with smallest real printf payload,
    unchanged15s timer, separate own-child syscall trace and direct-dash control.
    First DSRfd9015a1 failed ONLY operator quoting before any worker payload;
    retained. Correct substitution order and parse the rendered program before
    dispatch. Tiny production control with normal/directdash/Bash-login/Bash-plain
    all returns exact readiness0/~0.26-0.32s; traced probes separate. Do not call
    these printf controls actual namespace initialization. Source review confirms
    receipt mode ALREADY remaps worker namespace to existing /bulk staging root;
    absent /build is NOT the cause and configuration stays unchanged.
    Source-derived semantic rendering of frozen namespace body (not captured
    compiled Rust bytes) reproduces untraced73/16.147s; separate trace returns
    actual metadata-lock-busy76/5005ms. Diagnostic collection DSRf3d11efb0 is
    NOT product success. Terminal1434B/73098700. Read-only lock inspection later
    sees no owner, so contention source/lifetime remains unresolved. Probe5 now
    adds read-only lock-owner identity/wchan observation and fsync/flock syscall
    timing; control6743B/4d59af8d/inode13842726. No source grant/Cargo, production
    edits, missing durability barrier, registry relocation or timer changes.

**Earlier execution checkpoint, November5 at10:52UTC (retained):**

- [x] Controlled-source native851eada4 terminalSUCCESS: original prewarmed
  case1/1/raw0/zeroignored/652.146s, THREE fresh actual remote Cargo checks
  1m51s/1m32s/1m56s, all below original300s. Each SDK pinned/reused; runtime
  firstcaptured/laterreused, coordinator restart before third, no observed owned
  roles remaining and no observer errors. Full originalSDK/source/control/tool
  after-audits match. Terminal39136B/9f4f10cc. This remains abea controlled
  source; do not relabel it as current main543 or a fleet performance win.
- [x] Kernel diagnostic15fb09ac terminalSUCCESS: existing exact benchmark1/1,
  zeroignored, whole originalSDK before/after matches, no lost perf samples.
  Own target PID/birth/UID/executable verified;15s at99Hz cycles:k,40.59s command
  including setup/collection, no global sysctl changes. ZFS Zstd decompression
  dominates the sampled kernel stacks (topfour related self symbols50.21percent).
  This identifies a concrete read cost; traced timing is not a code-speed win.
  Terminal37401B/14aa32cc; fullbenchmark176.58s, report1.35s.
- [x] Apply ONE measured private-storage maintenance lever: create own physical
  ZFS source77 and short-runtime78 datasets on SAME existing healthy USB buildpool,
  compressionoff and syncstandard ONLY on these new private datasets. Existing
  parent/peer properties unchanged. No RAM/loop/sparse/fake capacity; full
  original5256entries/4270files/1921340623bytes copied independently, verified
  before execution, no exclusions or golden refresh. Parent49 SBH20GiB must pass
  alongside both children so their different free-percent denominators cannot
  mask pool pressure. Short runtime paths preserve original108-byte socket bound.
  Parent normal build still uses49; disclose concurrency, no quiet-window win.
- [ ] DSRf197bad6 tests this STORAGE lever using exact already-qualified abea
  normal tools/190 bodies/QA, deliberately isolating it from12k current-main code
  changes. Original CHECK then BUILD/archive/program Rust cases and300sCargo/
  600shelper/combined3600s unchanged; no prewarm or skipped verification. Launched
  10:38:32UTC, controller25618B/b0bd4e4c/inode13742694/mode0400.
  - [x] Original cold CHECK/cache/edit/relocation/invalidation/expected-failing-
    script case now PASS1/1/raw0/zeroignored/679.49s wholecase; every original
    per-command300s/600s bound retained. Fourteen actual worker acquisitions
    observed by10:46:55; full case subsequently passed. Earlier two compressed
    second-dependency timeouts remain losses, not renamed successes.
  - [ ] Original BUILD/archive/cache/delivered-program42/43 case is now ACTIVE.
    It must actually deliver and execute the linked program, not merely compile
    metadata. Whole DSR/source/control/SDK/tool after-audits remain pending.
- [ ] Current-main543 normal producer DSR573ecefe launched10:27:53UTC; all40
  pool tests PASS/zeroignored/1.85s after210.40s compile/list. ALL7 normal release
  is active; fullproducer and subsequent fullworkspaceQA remain pending. New
  current native consumers will use qualified normal tools and actual full-SDK
  storage; old controlled-source and storage results cannot establish current
  source, distinct-host, publicRCH,15-agent, throughput or release acceptance.

- [x] DSR1dbd8bd5 terminalSUCCESS: untraced SAME-invocation LIVE old/new normal
  full-SDK CLI reopens, fixed OLD/NEW/NEW/OLD order:66.957/44.946/44.582/66.983s,
  33.16percent lower mean reopen time. System CPU126.73/84.58/84.11/126.65s.
  Whole original5256entries/4270files/1921340623bytes before/after every call,
  original cache inodes unchanged, independent complete source-copy inodes,
  exact output SHAfc53 and producer/quality/control/tool audits PASS. This is
  measured bounded durable-reopen MAINTENANCE, not cold/build/fleet speedup.
  Terminal9663B/bdac67ee. Initial mutable-SDK refusal3621803b remains retained.
- [ ] Original new-normal prewarmed case DSR851eada4 launched10:09:48UTC,
  controller23663B/9a860bb8 and entire frozen original SDK, unchanged clocks.
  Earlier own watcher mistook DSR transitional targets-complete for terminal;
  no native process had launched then. Corrected follow-through waits ONLY for
  actual completed0/failure. This is operator recovery, not a product failure.
- [x] Forward-integration scope audit: current main543cd2c contains63 Rust/
  manifest/lock changes and FIVE new source inputs beyond the dfa control base.
  Earlier190-body/normal/native/CLI results cannot be relabeled current main.
  Freeze ALL1752 git543 inputs plus ONLY our2 durable files: archive66283520B/
  0c5cd88a77ce7f8f9c1cea5a76b89ca4caeff463a9a7b66c19501a972ad7ab4b,
  source543-reopen-current-0c5cd88a. All copied readonly on healthy ZFS49 with
  exact per-file byte/mode audit; working checkout and peer changes untouched.
- [ ] Finish current-source ALL7 producer, pool40 and ordinary original harness,
  then fullworkspace/alltargets check/strictClippy/fmt and ALL actual worker-main
  tests. Inventory the complete current binary in producer, require identical
  source-bound list and zeroignored full run in QA; do not assume old150 count.
  Controls11440B/870f2675, buildinode13753252/quality13753254/mode0400;
  original3600s/jobs1/concurrency4/SBH20GiB. Sequentially queued after separate
  old-source native/kernel tasks settle. These current jobs are NOT launched yet.
- [ ] Run original named native consumers using current1752-source normal tools
  after current producer/QA0. The older source's extra cold controller78a213d0
  remains staged but UNLAUNCHED; supersede that stale-source retry with current
  qualification rather than spend another runtime attempt on a12k-line-old tree.

**Earlier execution checkpoint, November5 at09:55UTC (retained):**

- [x] One unchanged-code cold retry after observed memory PSI eased: DSR854ca6b8,
  original complete SDK and CHECK+BUILD pair, same original300sCargo/600shelper/
  combined3600s limits. CHECK again FAIL0/1/raw101/334.851s including setup:
  first dependency executed remotely, second times out. BUILD/delivered program
  remains UNRUN. All original SDK/source/control/tool after-audits match.
  Lower observed memory pressure alone did NOT resolve the cold gate. Preserve
  both cold losses; no further blind retries or claim that durable reopen fixes it.
- [x] Finish DSR0e244b14 normal producer: terminalSUCCESS, all40 pool tests
  PASS/zeroignored, ALL7 release0/2168.5s, six versions and actual wrapper/rustc0,
  ordinary native harness0/177.9s and all4 original exact case names. Actual
  release Rustls retains BOTH ring/AWS-LC. Complete1747 source/control/tool
  after-audits match. Producer26504B/245a49c7, no newer main edits folded in.
- [x] Finish sequential DSR88e2f527: terminalSUCCESS09:47:50UTC, fullworkspace/
  alltargets check0/709.75s, strictClippy-Dwarnings0/954.78s, fmt0/16.49s,
  full150worker main PASS/zeroignored/34.71s. All1747 source/control after-audits
  match. No exclusion or test-scope change; prior parent242 remains separate.
  Terminal3894B/48758588; worker libtest34.71s, full command35.59s.
- [ ] Execute untraced same-invocation old/new normal full-SDK warm CLI
  comparison after exact quality success: fixed OLD/NEW/NEW/OLD process order,
  complete SDK/cache/inode audits, existing published4GiB-cache image, original
  guards unchanged. Initial DSR3621803b refused BEFORE any worker launch:
  installed root30 bin/cargo changed1454B/d5966567 to1561B/b854c942 while this
  task was validating. Preserve refusal and peer installation, do not refresh
  expected inventory. Materialize complete ordinary independent source from the
  original retained fc53 SDK onto ZFS49 with cp-a/reflinknever; all original
  byte/namespace/execute-bit and distinct-inode audits still required. Fresh
  comparison launched09:54:56UTC/localPID16195, control9073B/2c856136,
  inode13735096/mode0400. Original SDK is relocated whole, never trimmed.
- [ ] Requalify original native prewarmed3-request/service-restart case using
  matched new normal tools. Prior dfa warm3/3 is not a new-source runtime pass.
  Staged original-case controller23663B/9a860bb8/inode13772068, original clocks;
  sequential watcher16276/session97199 launches only after new comparison0.
  Earlier native controls stayed UNLAUNCHED. Superseded own kernel watcher788
  was stopped only after exact parent/start/executable proof; no peer signaled.
- [ ] After that native terminal0, profile the exact already-qualified whole-SDK
  verifier child with existing sudo/perf, PID/birth/UID/executable verified, only
  15s/99Hz/kernel cycles. No global sysctl change: paranoid4 remains. Controller
  6781B/0244be31/inode13712852, original3600s/jobs1/concurrency4/SBH20GiB.
  This separate diagnostic cannot contaminate untraced CLI/runtime timings.
- [ ] Then run original cold CHECK followed by original BUILD/archive/delivered
  program cases with this qualified source and complete frozen SDK. Staged
  controller25083B/78a213d0/inode13754256/mode0400, fresh p4 scratch, no original
  Rust-case or300sCargo/600shelper/combined3600s modification. Input topology49
  differs from earlier root30 attempts; preserve both losses and do not attribute
  a changed result to the durable optimization, which cold does not execute.
- [x] Extend read-only capacity check: hz1/2/3/4, TS1, all8 configured VMI
  normal /data roots and ovh-b fail unchanged14percent/20GiB SBH admission;
  ovh-a SSH authentication denied, therefore capacity there is UNVERIFIED.
  Do not relabel daemon "healthy" as fresh SBH admission. No test placed on
  these refused roots, peer-private volumes untouched. TS2 writable ZFS49 stays
  admitted; its actual physical pool is USB Lexar E300 at5000Mbps, not RAM/loop
  storage. Root30 is read-only SDK input; its7.81percent free cannot admit builds.
- [x] Inspect the failed cold attempt's actual owned-process samples rather than
  infer a compiler failure: whole SDK upload reaches1.921GB at about166s, first
  actual remote dependency completes later, second reaches retained acquisition
  before the300s command expires. At333.4s the worker has6118user/31731system
  CPU ticks; coordinator6397user/14523system ticks. Kernel work dominates these
  owned processes. TS2 has SHA-NI and no user CPU quota/throttling; observed
  CPU PSI is low. These are diagnostics, not proof of a particular kernel cause;
  ZFS read_bytes counters alone cannot establish physical cache residency.
- [ ] Next cold work must target measured transfer/kernel/read cost while keeping
  every whole-SDK byte, acquisition/pre/post verification and original clocks.
  Do not remove seal/adoption/execution boundaries merely to pass300s. Current
  source already pipelines bounded64KiB chunks with exact per-range ACK debt;
  increasing a protocol limit or blindly trying a larger hash buffer is not a fix.

**Earlier execution checkpoint, November5 at08:44UTC (retained):**

- [x] DSR620a7f69 verifier syscall diagnostic terminalSUCCESS,1/1/zeroignore,
  226.0s under strace. Whole original SDK before/after matches. Aggregate
  concurrent read latency372.319s/211090calls; openat2+statx+close15.245s;
  fadvise1.848s. Futex225.839s includes waiting libtest owner, not a root cause.
  Summed concurrent latencies are not wall time; traced64/256 comparisons are
  NOT speedup proof. Reads dominate; dropping namespace barriers is not justified.
- [x] Read-only topology/capacity diagnostics: TS2 buildpool has recordsize128KiB,
  compressionzstd-1,primarycache/secondarycacheall,atimeoff. Memory-pressure
  stalls were high (full39percent then~29percent), despite~83GB global available;
  user slice high190GiB/max220GiB unchanged. No peer kill, priority, cgroup,
  storage-property or memory-limit change. TS1 low current memory PSI but normal
  /data SBH20G refuses at2.61percent free/~52.5GB versus original14percent; no
  build placed there and no peer-private mounted volume borrowed.
- [x] Implement ONE bounded durable-reopen read reduction: open_toolchain already
  hashes every byte during this same reopen; inspect original uid/mode/nlink/type
  permissions, then validate THAT original full inventory's stronger generation/
  directory/alias barriers. No memo, refreshed witness, later-acquisition or
  pre/postexecution hash skip, helper increase, pin/profile/SDK/clock change.
  Add real late held-writer restored-byte, transient-restored-membership, equal
  replacement, cancellation and read-only-file regressions. Local fmt/diff0;
  UBSraw0/0critical/329warnings/65info, without suppressions.
- [x] Scope correction: original cold NativeWorker deliberately has no durable
  cache. This change helps durable prewarming/restart, NOT that cold gate; do not
  label it a cold fix. Cold seal/adopt/revalidation still needs its own measured
  lever. Earlier cold0/1 and prewarmed3/3 remain separate results.
- [x] Freeze exact qualified fixture52 plus ONLY two durable implementation/test
  inputs: source dfa-reopen-once-abeaa4d3/all1747/archive65771520B/abeaa4d3.
  Earlier088 source/controller stayed UNLAUNCHED; final only avoids a needless
  test Vec allocation. DSR0e244b14 starts08:31:32UTC; control10313B/30e7b816,
  buildinode13707430/mode0400, original3600s/jobs1/concurrency4/SBH20GiB.
  ALL40 SDK-pool tests PASS/zeroignored/2.2s after307.5s compile/list. Normal
  ALL7 rebuild and ordinary harness active; actual release Rustls must keep BOTH
  providers. Parent242 bodies are not relabeled as this new source's results.
- [ ] Finish normal producer, then sequential fullworkspace/alltargets check,
  strictClippy/fmt and full150worker main. Exact terminal producer gate queues
  quality only after success, limiting simultaneous compiler load.
- [ ] Run untraced same-invocation LIVE old/new normal full-SDK warm CLI reopens
  with complete source/cache/inode audits; this is MAINTENANCE, not fleet win.
- [ ] Requalify original native prewarmed3-request/service-restart case with
  matched new normal tools; retain original cold0/1 and every pending cold/cache/
  archive/program/publicRCH/cross-host/15-agent/signed-release requirement.

**Earlier execution checkpoint, November5 at08:06UTC (retained):**

- [x] Original cold pair a3d2bf4d terminalFAIL: CHECK0/1/raw101/336.5s including
  setup. Original Cargo300s expires during SECOND dependency canonical_dep.
  First canonical_leaf actually executes remotely, returns nonfresh metadata
  and acknowledges a327B metadata prefix; second request admitted then retains
  execution uncertainty after cancellation. This is further progress than old
  d157 first-dependency timeout, still not a passing cold command. BUILD/program
  remains UNRUN because original pair stops on failure. Complete original SDK/
  source/control/tool after-audits match, observed owned roles gone; final second
  journal unresolved/execution-completion-failed is not a compiler pass. Keep
  prewarmed3/3 native success separate from cold0/1.
- [ ] Profile actual verifier syscall cost on the complete retained SDK with
  the existing frozen same-invocation benchmark binary; diagnostic only, no
  timing-win claim under tracing. Preserve original bytes/names/barriers and
  one optional helper. Choose a production change only from measured cost.

**Earlier execution checkpoint, November5 at07:58UTC (retained):**

- [x] Original prewarmed shared-service native DSR3126b885 terminalSUCCESS:
  case1PASS/0FAIL/0ignored/raw0/581.164s. THREE fresh Cargo checks succeed in
  2m25s,1m35s,2m03s, each below unchanged300s. Third follows graceful service
  restart. Each requires exactly one real worker dispatch/execution, fresh
  monotone request/receipt and nonfresh Cargo artifact; no action-cache/local
  execution substitute. All three SDK acquisitions are reused/pinned; first
  runtime captured, later runtime reused. Actual warm CLI publishes original
  fc53 SDK4270files/1921340623bytes. Idle authentication/heartbeats preserve
  journal identity; worker boot/incarnation stay constant through service restart.
  Final worker receipt executedtrue/exit0/residual0/no stop reason/result released.
  Original full5256entry SDK/source/control/tool after-audits match, observed owned
  roles gone; independent sampler is supplementary. Terminal61725B/9830344d.
  This proves a useful complete-SDK prewarming + loopback authenticated Linux
  worker/service path. Distinct-host compiler, ordinary public RCH path, cold
  full cache/archive gates, worker-process restart, fleet speed and release remain
  separate and unqualified. Earlier d157 timeout0/1 remains retained.
- [x] After exact warm terminal success/cleanup, original cold CHECK+BUILD pair
  DSRa3d2bf4d launched07:57:20UTC, same normal bank/controller24657B/31a77d53,
  original cold-controller inode13798990/mode0400 and private pc scratch. Original
  whole SDK,300sCargo/600shelper/combined3600s/jobs1/concurrency4 gates unchanged.
  CHECK body is active; archive/working-program case still UNRUN at checkpoint.
- [ ] Finish cold CHECK and archive/delivered-program cases; if red, preserve
  exact phase/census and profile measured bottleneck. No timer/SDK/hash weakening.

**Earlier execution checkpoint, November5 at07:46UTC (retained):**

- [x] DSR63003776 terminalSUCCESS:242/242 components, zeroignored; fmt0/
  17.77s, full workspace/alltargets check0/874.00s, strictClippy-Dwarnings0/
  904.07s. All1747 source/control before/after audits match. Terminal qualifier
  35908B/5a5fdf08; exact production remains dfa, only closed-metadata test fixture
  differs (52e901de). Original live baseline149/1 remains separately recorded.
- [x] Stage and byte-verify exact dfa normal seven tools/harness with repaired
  source/qualifier and original complete SDK inventory. Automatic terminal-state
  gate launched original prewarmed native case07:46:18UTC, controller24657B/
  31a77d53/dev49/inode13766072/mode0400. Original3600s/jobs1/concurrency4,
  Cargo300s, SDK30min, service/heartbeat/shutdown limits and storage gates retained.
- [ ] Finish actual prewarmed service native case; require first SDK reuse,
  three distinct actual worker executions, idle heartbeats, service restart,
  exact outputs and cleanup. No result yet; do not infer pass from qualification.
- [ ] Then run original cold CHECK+BUILD pair with same production bank, original
  SDK and original combined3600s. Sequential functional diagnosis, no speed claim.

**Earlier execution checkpoint, November5 at07:23UTC (retained):**

- [x] DSR63003776 same-invocation original worker baseline149PASS/1knownFAIL
  preserved; repaired worker150/150, coordinator transport24/24, admission18/18,
  TLS transport13/13, pin7/7, scanner5/5 and complete real-filesystem25/25 PASS.
  Total242 component bodies, zeroignored/failed. Actual installed full-SDK case
  copies/verifies complete tree, compiles metadata with retained rustc, moves
  owner without changing root/compiler inodes, compiles again and revalidates
  retained bytes/original source; realfs287.64s. This is native retained compiler
  proof, not authenticated remote Cargo/cache proof. Fmt0/17.77s.
- [ ] Finish repaired-source full workspace/all-target check and strict Clippy;
  current check is active, no final qualifier pass yet. Original3600s unchanged.
- [ ] Exact terminal DSR success plus matching242-body/native SDK/control/source
  receipt triggers staged original prewarmed service. Then original cold CHECK+
  BUILD pair, sequential for diagnosis; each retains original inputs/clocks.
  No newer concurrent main edits are folded into this frozen dfa experiment.
- [x] MPDT4508 supplied exact88240 source/reviews; independently rehash Mac CLI
  11329040B/11ae58ad and exact control18220B/ae6412dc. Line368 confirms observer0
  plus result-file requirement. Darwin review explicitly excludes external
  Cargo/Linux; no Linux pass inferred. Reply4512 delivered into MPDT mailbox
  after approved contact. Their established TS1job24438 is compiling; preserve
  active route, no duplicate build/upgrade/dispatch. TRJ stalled phase unresolved.

**Earlier execution checkpoint, November5 at07:00UTC (retained):**

- [x] DSR81e4b380 normal current ALL7+harness terminalSUCCESS: normal release
  build0/1187.64s, versions and actual wrapper/compiler0, ordinary harness0/
  126.41s, all4 exact native names. Complete before/after source/control/tools
  match. Terminal20377B/2f7d1d79. Production source remains exact dfa32.
- [x] DSRb5637f2b full workspace check0/557.92s, strictClippy0/598.34s and
  fmt0/15.27s. Scanner5/5 PASS. Real-filesystem suite24PASS/1FAIL/0ignored:
  root launcher used include-ignored without required RABS_TEST_TOOLCHAIN_ROOT.
  Installed compiler case fails before copying/compiling; original test is
  correct and remains unchanged. Overall101/DSR6 retained; not full green.
- [x] DSR42eaa08a repaired full worker150/150 PASS after SAME invocation old
  baseline149PASS/1knownFAIL. Coordinator transport24/24, admission18/18,
  transport13/13, pin7/7, scanner5/5 PASS. All zeroignored. Same operator SDK
  environment omission produces realfs24/1 before required compiler case;
  full QA later in this controller UNRUN. Preserve failed whole receipt.
- [x] Launch63003776 at06:58:38UTC on EXACT SAME repaired source, explicitly
  supply complete original installed SDK (no trim). New controller8923B/
  a6104dac; only fresh job, required SDK env/assertion and honest scope change.
  Original3600s/jobs1/concurrency4/SBH20GiB/defaultprofiles unchanged. Repeat
  live baseline, all component modules, ALL25realfs including actual retained
  rustc compile/relocation, full workspace check/strictClippy/fmt. No skipped
  ignored body or zero-run credit. Current run remains active/unqualified.
- [ ] Finish63003776 and stage matching qualifier with exact dfa normal roles
  and unchanged ordinary harness. Original native cases remain UNLAUNCHED;
  earlier5f7/e3d controls are retained superseded, never marked executed.
- [x] User-authorized MPDT coordination: inspect AgentMail4427/4486 and actual
  private88240 pre-grant refusal log; observer0 plus missing namespace result
  correctly refuses success. Fifteen-second deadline plus escalation is
  consistent with observed16s, not proof of initializer phase. Current source
  differs in line numbers; requested exact88240 source/manifest before causal
  claim. Asked existing RCH owners for already-qualified route only; no new
  build/dispatch/peer cancellation/global daemon/config/locks changed.

**Earlier execution checkpoint, November5 at04:26UTC (retained):**

- [x] Freeze committed dfa32f4c, ALL1747 files, archive63662080B/59bfbb66;
  no manual production overlay. Includes431 parallel verifier, e87 nonblocking
  pressure sampler and515 retained worker admission. DSR81e4b380 normal ALL7
  plus harness and DSRb5637f2b full QA launched04:13:38UTC; controller8920B/
  53e0b5c5, native3600s/jobs1/concurrency4/root20GiB unchanged. Full workspace
  check0/557.9s and fmt0/15.27s; strict Clippy and normal build remain active.
- [x] Run current real worker component suite: declared150,149PASS/1FAIL/
  0ignored,35.9s. Concrete fixture defect: closed-metadata rejection test
  advertises only ClosedMetadata but negotiates ordinary Metadata. Correct
  production fail-fast guard refuses that unavailable session before reading
  its malicious frame. No compiler/fleet pass, later component modules UNRUN.
- [x] Repair ONLY that fixture's advertised capabilities to include its actual
  Metadata negotiation alongside ClosedMetadata; preserve executor panic,
  exact context-version error, unknown request status and unadvanced journal.
  Production authorization and all clocks unchanged. Local fmt/diff PASS.
  New frozen source dfa+52e901de has exactly ONE changed test file; all other
  1746 files match the normal producer. Archive65761280B/aa900d63; original
  failing source/binary retained privately (752071160B/55338b72).
- [x] Launch same-invocation fixture qualification04:24:13UTC, control8576B/
  4c5d008e, original native3600s/jobs1/concurrency4/SBH20GiB. Unchanged LIVE
  old150-test binary reproduces149PASS/1knownFAIL/0ignored as required. Then
  repaired full150, coordinator transport/admission, TLS13, pin7, scanner and
  real-filesystem cases plus full workspace check/strictClippy/fmt are required.
  Changed admissibility: valid ordinary Metadata session can reach its intended
  closed-frame rejection test; unsupported selected modes remain refused by
  unchanged production code. This is fixture repair, not product capability.
- [ ] Finish normal producer and repaired-source qualification, then bind
  production tools/harness to dfa and test-only repair qualifier separately.
  Native launcher refuses anything except the exact single test-file delta.
  Previously staged5f7 runtime controls remain UNLAUNCHED/superseded; fresh
  controls preserve the original actual CHECK/BUILD and warm-service bodies.

- [x] Finish DSR56c5601e: full workspace check and strict Clippy PASS, normal
  SEVEN release roles PASS, actual Rustls artifact retains BOTH ring/AWS-LC,
  ordinary canonical harness compiles and all four exact native names exist.
  Source/control/tool after-audits match. Native overall0; terminal receipt
  `terminal-main-tls-pin-guard-build.json` (29342B/ae38f26e).
- [x] Exercise original cold CHECK+BUILD with those exact normal binaries:
  DSRf91c15ca FAIL, CHECK0/1/raw101/358.891s; BUILD/program UNRUN. Actual TLS
  worker startup, admission, pinned/adopted complete SDK and captured runtime
  work; no crypto panic. The unchanged Cargo300s deadline expires. Execution
  completion later fails/retains uncertainty; it is not a compiler pass.
- [x] Exercise explicit full-SDK prewarm/shared-service: first attempt6f56b769
  refuses an existing scratch directory before any native case (operator
  staging error, preserved). Retry884ad905 uses a fresh short path, with only
  job/path/context changes and all original bounds. Case0/1/raw101/464.120s:
  real warm succeeds, TLS worker remains ready through six idle heartbeats,
  FIRST SDK acquisition is pinned/reused and runtime is captured. FIRST real
  Cargo client still expires at300s; later requests/service restart UNRUN.
  Executed/cancelled exit130 receipt is not compilation success. Complete
  original SDK/source/tool after-audits match in both actual runtime runs.
- [x] Correct stale TRJ status reporting:06f80ff7 had already failed its exact
  inventory preflight (72810 installed entries versus original5256), before
  any warm invocation. c630127d subsequently failed original30min warm bound
  on the original retained ZFS SDK; second process UNRUN. Root mistakenly
  treated partial run.json as active instead of terminal DSR state; disclosed.
  TS2b874727f complete-SDK CLI capture/reopen remains separately PASS.
- [x] Test then abandon256KiB verification buffer experiment: DSRc4dcdecb
  terminal0; six scan unit cases plus two explicitly invoked native comparison
  cases PASS. SAME invocation has LIVE64KiB two-reader incumbent versus256KiB,
  four complete-SDK pairs and identical file/ordered digests. Only1–2.5percent
  improvement; experiment removed manually. Current module matches committed
  431c01f1 exactly (68702B/9f8b6b36); no peer changes discarded. Prototype
  source and proof retained. This is not a fleet or end-to-end win.
- [x] Identify the larger already-implemented gap: failed cold/warm binaries
  predate431c01f1 bounded parallel verifier. The live full-SDK serial comparison
  measures about44s versus22s per scan; every byte/stamp/namespace barrier and
  ONE optional process-wide helper remain. Current code needs normal combined
  binary qualification and original runtime execution, not another microbuffer.
- [ ] Freeze current committed source, compile normal ALL7 and ordinary harness;
  execute existing scan and real-filesystem tests without zero-run credit.
- [ ] Complete current full workspace/all-target check, strict Clippy and fmt.
- [ ] Run matching original full-SDK CHECK+BUILD and separate prewarmed shared
  service with unchanged300s/600s/3600s bounds, SDK, profiles and storage gates.
  Require actual compiler success, outputs/replay, cleanup and terminal receipts.
- [ ] If still red, profile the failed phase and fix that measured bottleneck;
  do not skip full verification, add SDK memoization, trim SDK or relax clocks.
- [ ] Public ordinary-RCH cache ladder0/4, worker restart, cross-host compiler,
  M6 two15-agent/no-swap-collapse runs and signed S7 two-host installation remain
  UNRUN/unqualified. Existing Beads remain open; no overall operational claim.

**Earlier execution checkpoint, November5 at02:38UTC (retained):**

- [x] Qualify the actual full-SDK warm CLI on TS2, DSRb874727f (launched
  02:30:46UTC; controller9239B/d04d1bd1). Sourcebf76 normal worker from the
  explicitly retained partial/timeout producer; its FIVE warm implementation
  inputs match the current TLS-repair source exactly. Independently match the
  installed TS2 SDK against the original TRJ inventory: ALL5256entries/
  4270files/1921340623bytes, no missing/extra entries,95.153s. Read input only
  from root30; every job/cache/temp/report write stays on healthy guarded49.
  First actual CLI warm raw0/147.600s; second independent process raw0/101.838s.
  Both publish the exact fc53f78505ccb9172d4e33f1e8550e5996d954d51662a2d95ab685f5be6b7142
  SDK identity. Independent complete byte/mode/symlink checks pass on each
  published tree; all4270 files have independent source inodes, nlink1/no write
  bits, and EVERY published inode is unchanged after second-process reopening.
  Complete original source after-audit matches before; controller/worker match.
  Terminal native overall0. This is genuine durable SDK preparation/reopen
  proof on a different physical host/storage, not a code-speedup, TLS/Cargo,
  native-worker restart, action-result-cache, fleet or signed-release pass.
- [x] Current d157 integration full workspace/all-target check0/677.503s,
  strictClippy-Dwarnings0/692.029s, fmt0/19.120s; transport13/13 and corrected
  pin-profile7/7, zeroignore. The same-invocation old guard4pass1fail remains
  separately required and retained. No gate/pin/profile change after freezing.
- [ ] Finish56c normal SEVEN-role build (active at02:38), verify actual release
  Rustls artifact retains BOTH providers; normal harness and four exact lists.
  Then run the ORIGINAL fullSDK CHECK+BUILD within the original combined3600s,
  plus the separate fullSDK-prewarmed three-request/idle-TLS/service-restart
  case. Both controllers23638B/4728decb are staged on TS2, with exact original
  SDK identity/root30 read-only and all writes49, but remain UNLAUNCHED until
  producer terminal0 and matching normal seven tools/harness are installed in
  the private input bank. No global install/service/fleet changes.

**Earlier execution checkpoint,02:27UTC (retained):**

- [x] Retain f2235581 TLS repair run FAIL:13/13 transport PASS, including
  real-PKI fresh-process unset/preselected-AWS probes with BOTH backends;
  feature-profile4/5 FAIL because its aggregate count still requires the
  unused dev edge intentionally removed by41970726. Source/control after-audits
  match. Full QA/seven-role build/native runtime were UNRUN in this attempt.
- [x] Correct only that stale guard: exactly one production dependency per
  consumer; exact version/revision/repository for every declaration;3..4 total.
  Do not restore test-internals merely to satisfy a counter. New snapshot
  9d78+d1576060/all1747/FOUR manual inputs, archivefa6ff624; DSR56c5601e
  launched02:13:26UTC, control12820B/46b52bac, original3600s/jobs1/concurrency4.
  SAME invocation runs unchanged baseline guard:4pass1fail/raw101 with identical
  production pin lines; corrected guard7/7 PASS, transport13/13 PASS, zeroignore.
  New negatives cover version/revision/repository drift in production/dev,
  missing production and duplicate production. Previously admitted four-edge
  valid configuration remains valid; current intentional three-edge state is
  newly admitted; wrong pins, missing/duplicate production and>4 remain refused.
  UBS guard raw0/0critical/30warning/10info; fmt0/19.12s. Human commit8e72e9c2
  preserves the source repair and guard; root did not stage/commit/push.
- [ ] Finish56c full workspace/all-target check (active at02:27), strictClippy,
  ALL7 normal release roles retaining BOTH actual Rustls providers, ordinary
  harness and all4 exact case lists. Then original fullSDK CHECK+BUILD and
  separate prewarmed3-request/idle-TLS/service-restart native cases remain
  mandatory; earlier e1a runtime staging stayed UNLAUNCHED after its guard fail.
- [ ] Finish actual full-SDK CLI capture/reopen: c630127d launched02:05:06,
  controller7968B/64c8c0b8. Full original input5256entries/4270regularfiles/
  1921340623bytes verified around02:25; first real warm is running. Python
  preflight was observed in Dstate on ZFS reads, not in RABS execution. Process
  read counters are not verified SDK progress. No capture/reopen success yet.
- [ ] Finish separate original-installed-SDK read-only topology CLI probe,
  launched02:23:46UTC, controller9219B/efd1d204. Original Btrfs36 root SBH
  FAILS unchanged14percent threshold (9.25percent free/97GB), so no build,
  cache, temp or report output is directed there. Read its complete original
  SDK under the same exact inventory checks; all writes remain private on
  healthy ZFS54 under original20GiB SBH. Earlier retained-copy run remains
  independent and active. No SDK trim, storage-policy/property change, fake
  filesystem, cancellation, hardware/code speedup or TLS/Cargo/release claim.

**Earlier execution checkpoint,01:52UTC (retained):**

- [x] Consume the seven-role retry b7acde59 SUCCESS: normal build0/707.9s,
  six version probes and actual wrapper/compiler0; original native harness
  compile0/135.0s and two exact native case lists. Diagnostic-only bf231ad5
  also SUCCESS: ordinary harness0/1506.9s, fmt0/22.1s, full workspace/all-target
  check0/641.3s, strictClippy0/790.5s. Source/control/tool audits match.
  These are build/static receipts, not native Cargo or TLS proof.
- [x] Run the original two-case full-SDK consumer with those matched tools:
  DSRe2f2fa04 FAIL, CHECK0/1/raw101/173.886s; BUILD/program UNRUN. The actual
  combined seven-role worker listener panics in rustls0.23.45: Cargo enables
  both ring (Asupersync) and AWS-LC (RCH/reqwest), while the pinned acceptor's
  required-client-auth verifier infers a process provider. This is a concrete
  startup failure, separate from the older isolated04ffa helper600s timeout.
  Original complete SDK5256 entries/4270 files/1921340623 bytes and source/tool
  before/after audits match; observed owned processes retired, independent
  sampling remains supplementary. No compiler/cache success from this run.
- [x] Repair provider initialization in the sole RABS TLS adapter, preserving
  any application-selected provider and the existing required mutual-auth,
  CA/ALPN/5s handshake policy. Keep exact Asup78b64636 and rustls0.23.45;
  expose already-linked ring/std directly, and enable already-present AWS-LC
  in dev tests to reproduce the real combined feature union. Add a genuine
  fresh-process/real-PKI regression for unset and preselected-AWS defaults,
  two repeated factory calls, preserved ALPN/timeouts/provider identity.
  Factory proof alone is not a network handshake or compiler execution.
- [ ] Qualify TLS repair snapshot9d78eb1c+e1a23b9c/all1747 with only THREE
  manual TLS inputs; archive65689600B/SHA671f6b44, frozen controller9705B/
  SHA33fcd906. Native DSR launched01:52:17UTC/PID21149, original3600s/jobs1/
  concurrency4/root20GiB. First complete adapter worker_transport module and
  unchanged feature-profile contract; then full check/strictClippy/fmt, ALL
  seven normal roles, requiring actual release rustls artifact to retain BOTH
  ring and AWS-LC, ordinary native harness and all four exact case lists.
  UBS on the three TLS inputs reports0 critical/124 warning/35 info; local
  fmt/diff0. Native compilation/tests remain pending at this checkpoint.
- [ ] Run matching combined-role TLS/compiler/cache CHECK and BUILD with the
  original complete SDK and original300s/600s/combined3600s clocks. Also run
  the separate explicit-prewarm shared-service case, requiring persisted
  full SDK, first-request reuse, three fresh real worker executions, idle
  heartbeats, service restart and cleanup. No four-role-only substitution,
  timer increase, reduced SDK, action-cache substitute or provider removal.
- [x] Retain warm-only a4e95463 terminal FAIL: native timeout5/3603s at the
  original3600s cap during ordinary harness compile. Before timeout: fmt0/
  16.9s, full check0/1146.8s, strictClippy0/1001.4s, all38 SDK-pool cases PASS/
  2.803s (35 existing plus3 new), zero ignored/failed; normal four-role build0/
  993s, version/actual compiler probes0, three real CLI negatives raw2/2/1.
  The harness/case lists remain UNQUALIFIED; no terminal producer0 receipt.
  This source predates the TLS repair and cannot qualify combined startup.
- [ ] Separately exercise the actual normal warm CLI from that exact partial
  producer against the COMPLETE original SDK on TRJ: first durable capture,
  then a second-process reopen with complete independent byte/namespace/mode/
  symlink verification and all4270 published regular-file inodes unchanged.
  The FIVE warm implementation inputs match the newer TLS snapshot exactly.
  Preserve producer timeout and original bounds; this proves only the SDK
  preparation capability, never network/worker restart/Cargo/action-cache/
  performance/fleet/release. New private job-full-sdk-warm-cli-20261105 inputs
  are staged; native execution remains pending at02:05UTC.

**Bounded real-work and honesty audit, resumed work through02:05UTC:**
README purpose: transparently offload agent compilation and return its outputs
without saturating the workstation. Four work items: adapter startup repair
USER (implemented, not yet qualified/shipped); regression/build qualification
ENABLER; actual full-SDK runtime execution ENABLER; plan/Beads tracking PROCESS.
No quota is inferred from that tally. Last four actual commits include the warm
feature and three tracker/docs commits; the root made no commits or closes.
Verdict DRIFTING: operator scaffolding and receipts have consumed too much work
while the native capability remains red. Correction: freeze additional report
machinery and focus the next block on completing these actual SDK/TLS/Cargo
executions and fixing their concrete failures. A two-minute working demo of
the current combined build is not yet available. Omitting the process item
would not change runtime behavior. Prior seven-role build enabled the actual
e2f2 failure reproduction; newer enablers have not yet produced a runtime pass.
Oldest user-facing acceptance remains usable M6 fleet builds, not more closes.

Honesty questions1-6: No weakening (checked full0b3 warm/test diff, current TLS
diff, immutable original consumer clocks and unchanged feature-profile gate);
no success mock (checked real filesystem/PKI/subprocess paths); no golden
regeneration (checked touched-file diff); new ignored native warm case retains
the original cold case and is explicitly invoked by name, not counted by a
zero-run result. No new suppressions, feature removal or tolerance changes
(checked manifests, lock edge and frozen controls); no zero-run green is
accepted (compiled names and exact libtest denominators are mandatory).
Questions7-12: Native TLS-repair compilation is still PENDING, older257 and
newer38 component passes are separate source/proof scopes. Producer timeouts,
e2f2 actual crypto panic, legacy-receipt KeyError and staged-tar directory
refusal are retained; the last two are operator errors, not product evidence.
No closure/requirements rewrite/golden or stderr suppression (checked root
commands, full captured logs, Bead comment and current plan). The corrected
legacy admission accepts only its exact known receipt hash and all original
zero checks; the staging correction accepts only manifest files plus their
ancestor directories. No runtime gate was changed by either correction.
Questions13-17: solo execution; no subagent results or agreement accepted as
proof. Question18: case sets/module selectors fixed before execution; compiled
names are inventoried before running, not chosen after results. Question19:
the partial producer must never be described as successful because its warm
binary is used for a narrower diagnostic; its timeout is explicitly required
and recorded by that diagnostic. Question20: strongest current new evidence is
the reproducible combined-build panic, not an unobserved repair pass. Prior
full-SDK native successes remain revision-bound. Disposition: corrections and
failure chains disclosed in commentary/M6; countermeasures against proof-class
inflation, zero-run greens, gate weakening and scope-splitting remain enforcing.

**Earlier execution checkpoint (retained):**

- [x] Retain normal-seven producer f904aaff FAILED: native timeout5/3604s,
  overall6/3607s at the unchanged3600s limit, while compiling rchd. No complete
  seven-role artifact bank or runtime pass. Read-only post-timeout source-CWD
  probe sees no matching live processes;16 denied reads elsewhere limit the
  global census. No peer job was signaled. Retry the SAME seven-role command
  on genuine completed Cargo outputs, original profiles/features/jobs1/3600s:
  DSRb7acde59, launched00:50:06UTC/PID41867, new controller4e3e3f78/7419B.
  The failed first build remains a loss; no cold-build or speed claim.
- [x] Wire an explicit rabs-wkr --warm-toolchain SOURCE operator mode into
  the existing durable SDK capture/publish implementation. Require existing
  CACHE_DIR and nonzero CACHE_BYTES configuration; retain its exclusive lock,
  full source/content/generation checks, quota and publication. Refuse private
  fallback as a successful warm. The mode has a fixed existing30-minute SDK
  budget, preserves native source-path bytes, and creates no worker incarnation,
  execution journal, compiler execution or action publication. Local fmt/diff0.
  New positive/restart, full-cache, cancellation and corruption cases use the
  actual filesystem/cache; no golden or success fixture is substituted.
- [x] Add a separate actual installed-SDK native prewarm/service test. It
  invokes the real worker warm CLI, then requires all original service checks:
  authenticated idle heartbeats, three fresh Cargo requests/worker receipts,
  service restart, ordinary300s clients and cleanup. Each worker acquisition
  must be pinned/reused, including the FIRST one. The original cold service
  case/default configuration and original full check/build gates remain intact.
- [ ] Qualify this new warm feature before any operational claim: source
  f67bf10d+bf76b73a/all1747, FIVE manual inputs, archive65669120B/SHA07ab7831.
  DSRa4e95463 launched00:55:21UTC/PID54655, controller180c1c3b/10269B,
  original3600s/jobs1/concurrency4. Require full workspace/all-target check,
  strictClippy/fmt; all35 existing pool tests plus3 new =38; ordinary FOUR
  release roles, actual version/compiler probes; CLI negatives raw2/2/1; ordinary
  harness compile and exact4 native case lists. Listing/building is not runtime.
  Earlier local3bcc archive stayed UNRUN, superseded before staging only to
  include API error documentation. No dependency/profile/feature/gate changes.
- [ ] Then run the matching new warm roles/harness against the COMPLETE
  original1.921GB SDK and real TLS/Cargo on TRJ. Require actual persisted bytes,
  exact input inventory before/after and all three fresh worker executions.
  Keep prewarmed capability separate from the original cold pass/fail, from
  original cache/archive delivery, public worker-cache0/4, fleet and release.
  Read-only ZFS facts: TRJ bulk uses zstd-7/1M records, dedupoff/copies1/checksumon;
  no storage property is changed. Next sampler separates user/system CPU to
  investigate the observed SDK cost rather than guessing its cause.
- [x] Preserve terminal receipts locally for current static QA (2766B,
  SHA96c250fa), expanded components (44584B/SHAf5bbd0a5), and isolated04ffa
  runtime failure (23983B/SHA99481818). M6 receives the exact pass/fail scopes;
  no Bead closure. Later read-only samples show the worker still traversing its
  own uploaded SDK at689s, after the coordinator's600s deadline; upload/seal/
  publication is a stronger investigation lead than the open SQLite descriptors.
  These samples do not establish which upload phase or syscall consumed time.
  Process write counters reach about945MB, which is NOT a verified receiver
  progress receipt. Read both exact pinned sources: SDK upload already allows
  30 minutes (source upload5 minutes/enclosing input35 minutes); the separate
  native Cargo300s and helper600s are shorter. Do not infer that the protocol's
  upload deadline expired, or increase any bound to manufacture a pass.
- [x] Run UBS on the two changed Rust files: raw0, three critical command-site
  heuristics,2733 warnings/816 info. Inspect all three critical sites: existing
  canonicalized selected worker and actual test-built/delivered executables at
  canonical_check_local.rs987/4385/4821; unchanged from8e2e. They intentionally
  exercise real executables, with fixed fixture/output-root checks and cleared
  environments. No suppression, scanner setting change or fake fixed program;
  this review is not a claim that every legacy warning has been resolved.
- [x] Bind the concurrently committed5f4c005a diagnostics to exactly ONE test
  file over frozen f9bf: snapshotb6d47e0c/all1747, archive65648640B/
  SHA3ff15ba9. All production files are byte-identical. Stage new private inputs
  without changing the running normal producer. Launch native DSRbf231ad5 at
  00:12:47UTC/PID67189, controllerdb13cc11/6866B, original3600s/jobs1/
  concurrency4. Ordinary harness compile plus full check/strictClippy/fmt are
  REQUIRED; the three actual service/check/build cases are listed, not run here.
- [ ] Consume terminal bf231ad5 and f904aaff results before the next native
  runtime. Use their exact qualified harness and normal shipping roles, full SDK
  and new private short scratch path on TRJ. Before launch, refine execution
  order to reproduce the ORIGINAL full inline check/cache failure first, then
  original archives/delivered executable42/43, BOTH within the original combined
  3600s cap and original Cargo300s/helper600s limits. The earlier proposed extra
  service-first case would consume that same cap and avoid the newly diagnosed
  helper boundary; keep persistent service/idle TLS/three fresh checks/restart as
  a separate REQUIRED gate, with its original startup/heartbeat/client clocks.
  No original case is replaced or narrowed. Stop on a failed case and label
  remaining cases UNRUN. Improve supplementary
  sampling with bounded per-thread wait channels and explicit denied-read rows;
  this still cannot replace native receipts/cleanup or independent census.
- [x] Qualify the current integration after moving the test-only file-reuse
  constant import into worker_pool_tests, without suppressing warnings.
  Frozen source8e2e2618+f9bf1d26/all1747 files: native DSR0d483f93 SUCCESS,
  full workspace/all-target check0/585.9s, strictClippy-Dwarnings0/552.1s,
  fmt0/17.9s. Earlier6426 check0/720.8s/fmt0/18.1s/Clippy101 unused-import
  failure remains retained. Human/concurrent commits preserved prior formatting
  fixes and tracker/TODO updates; root did not stage/commit/merge or restore an
  old Git index. Frozen f9bf archive65648640B/SHA37bb652a, indexf4ce85b0.
- [x] Run the expanded current SDK/worker/coordinator bank: DSR7709347e
  SUCCESS,256/256 component cases plus original actual native COW1/1 =257.
  Groups: identity1, wire14, worker-upload54, SDK-pool35, sandbox24 (including
  actual complete installed-SDK compiler), sender28, entire remote module100.
  Zero failed/ignored. Actual EXDEV case passes using existing healthy ZFS49
  cache and ZFS54 upload fixture on TS2, each original20GiB SBH gate0. No new
  filesystem, RAM-backed storage, capacity override or weakened inode/byte gate.
  All104 old cases accounted:102 unchanged names and two explicitly reviewed
  replacements for the intentional copy-to-owned-move change. Restart/reuse
  now also checks every inode; generation-refresh rejection and charged pending
  custody remain. New actual EXDEV copy-fallback/independence case is mandatory.
  First0651 failure remains:15 cases passed,54 worker cases compiled/listed
  but UNRUN because the two old literal test names had changed. Corrected
  operator admits ONLY those two mappings and rejects any other missing case;
  all listed current cases, including ignored native cases, execute. Also fix
  the operator's nonexistent remote::tests selector by selecting the WHOLE
  remote module. Product assertions/features/deadlines unchanged.
- [x] Retain failed SDK preparation comparison27ba5785: oldAC82 CLI hits its
  original600s limit, raw124/600.073s, new preparer UNRUN, only1/4 calls started.
  Controller completes full source1740/SDK5256-entry/control/tool after-audits;
  all match. Terminal6801B/SHA23847e19. DSR classifies child124 as native
  timeout5/851s and FAILED6; it did NOT hit the outer3600s cap. No ratio or
  optimization win is claimed, and no budget is raised.
- [x] Retain failed isolated04ffa full-runtime run0af9aa07: check0/1/raw101/
  696.896s, original600s helper deadline followed by cleanup. Archive/program
  UNRUN; zero worker toolchain acquisitions/executions and journal last=null.
  Source/control/SDK/tool after-audits complete separately. Observed root-role
  residuals{}, but74 PermissionErrors limit independent descendant census;
  do not label it complete or claim the timed-out native cleanup predicates
  passed. Samples show Cargo planning around199s and actual Cargo around214s;
  coordinator still holds private worker-admission meta.sqlite/journal at610s.
  Open descriptors identify an investigation boundary, not a proven SQLite
  root cause. SDK copying alone is not an established repair for this failure.
- [ ] Complete current ordinary SEVEN-role release producer f904aaff, launched
 23:47:54UTC/PID14170: rch/rchd/rch-wkr and four RABS roles, ordinary canonical
  harness and exact check/build case lists. Sourcef9bf/all1747, controller
  9b47d1b5/7197B, original3600s cap/jobs1/concurrency4, genuine private Cargo
  reuse. Default features/profiles and all gates retained. This BUILD-ONLY
  stage is not runtime, file-checkpoint resume, public RCH, fleet or release
  qualification; no installed/global daemon/configuration changes.
- [x] Improve native timeout diagnostics in the existing canonical helper:
  preserve the EXACT600s predicate, original64MiB drains and all cleanup/output
  assertions. On failure only, report residual count and at most64KiB of each
  already-drained stdout/stderr stream; read failures retain the timeout cause.
  Local fmt/diffcheck0. Earlier helper asserted before reading captured output,
  hiding the coordinator's real failure details. This is a test-only diagnostic
  change; native compile/Clippy and a new harness/source binding remain REQUIRED.
- [ ] Compile the diagnostic harness with its precise test-only overlay and
  use it against matching current normal binaries. Then run real shared-service
  requests, complete inline check/cache and archive/program42/43 gates with
  original clocks; keep each scope and denominator separate. Public worker-cache
  ladder remains0/4; file-checkpoint TLS resume, distinct-host compiler execution,
  15-agent performance, installation/supply-chain and release remain open.
- [x] Recheck actual Mac storage instead of relying on old notes: original
  SBH20G check still refuses native build storage (86.6GB/2.17% free versus
  original8.06% threshold). No threshold change or cleanup/deletion. Retained
  private Mac copies are older85dc code; do not infer source from directory
  labels. Linux DSR validation continues; no GitHub Actions.

**Current execution TODO, November4 at23:02UTC:** stock passes; the first public
RABS round failed before execution with E2BIG. Two-layer transport fixes that
kernel boundary, but the follow-up guard comparison is RED: preceding9478/8,
candidateb606/8, two original6s pipe/deadline checks time out. Candidatec72 restores
FD3 to its original command-level scope and now passes8/8 guards alongside8/8
live reference controls. All47 candidate cases and both normal tools now pass;
full workspace check, strictClippy and fmt also pass in a second bound DSR stage.
TRJ settled naturally to healthy/used0/active[]; supported drain succeeded at
13:43:09UTC. The c72 public stock+four-round diagnostic started13:43:30UTC,
original30min no-new-Cargo cutoff retained. Stock passes0/78.031s/ACKtrue;
controller then fails on its own wrong release-field path before any RABS Cargo.
Continuationc92fb0e7 started13:47:52UTC from that completed stock, with lower
outer3000s DSR cap preserving the original window. Round0 is RED: preparation
cleanup unconfirmed, Cargo not run, CLI1/durable255, zero cache decisions;
rounds1–3 unrun. SAME-ID recovery ACKed255 and all four releases are true.
Own recovery authority stopped normally; shared TRJ restored13:54:40UTC.
Four clock-linked c72 normal release RABS roles build and pass version probes.
Retained old3f/c72 full-SDK TLS checks BOTH fail0/1 after authenticated admission;
no worker execution journal entry, original300s Cargo timeout. This is not fixed
by linking the clock repair. The source-bound normal-debug receiver observation
confirms SDK chunks are progressing. Exact committed HEAD's four release roles
and harness build and pass full workspace QA. All101 SDK component cases pass,
but b526's real full-SDK check still fails at its original deadline. The older private snapshot
omits already committed SDK ownership/upload fixes. No
success/speed claim; older private snapshots never qualified the whole HEAD.
First candidate is sourceac82f20c: preserve full SDK byte hashing and the original
complete before/after generation barriers, while removing two redundant entry
walks inside them. All103 SDK cases pass, including the actual installed compiler;
all four ordinary release roles build and their version/compiler probes pass.
The ordinary canonical harness builds; native DSRfe149fa4 is SUCCESS/3349s,
all1740 source/control/tools bind beforeafter. Full candidate workspace QA is
SUCCESS/2831s: check0/1722.5s, strictClippy0/1054.0s, fmt0/17.3s, all1740
source/control/tools unchanged. Live b526/new-tool full-SDK acceptance is RED:
DSR6f7cd7d3 FAILED/exit6/484s; incumbent0/1/92.4s, candidate0/1/352.8s.
Incumbent refuses unresolved Cargo-planning cleanup. Candidate Cargo exits0 via
local fallback:3 remote offers all fail (broken pipes/write-flush deadline),
one unit is ineligible after an ELF-loader probe deadline, zero completed remote
executions. Worker journal last=null. Candidate archive/program is UNRUN.
All1740 source/control/tools/harness bind beforeafter; observed residuals{} and
observer_errors[]. The duplicate-walk optimization was not reached and has no
demonstrated runtime benefit. Transfer/session/probe liveness is the next
blocking path to diagnose; no budget or safety gate is relaxed. TS2's fresh
memory-full PSI is about53%. TS1 passes DSR health but its original SBH gate
rejects7.3%free; TS1 runtime remains UNRUN, all staged files retained. TRJ now
has normal available slots2/8used, negligible memory PSI, and actual bulk
SBH0/42.4%free/6.6TB on physicalZFS54. Exact whole original SDK, source1740,
eight role copies and harness are independently verified on TRJ. Native DSR
489aa905 launched20:50:40UTC with original300/600/3600s clocks; all eight
version/actual-compiler probes pass0 and the live incumbent gate is executing.
The incumbent has reached its third independent Cargo workload after eight
SDK/runtime acquisitions. Its latest completed durable worker receipt is real
execution0/resolvedtrue/retained-result-releasedtrue/residual0; the next request
is active. This is positive compiler execution, not a terminal cache-test pass.
Read-only process samples show repeated SDK copying and filesystem waits:
the first two coordinators account about3.8GB write_bytes each; their lifetimes
were about435s and370s. That kernel counter is not proof of physical copying.
At21:36UTC the incumbent's COMPLETE named check passes1/1/raw0/2645.806s:
all three producer and both replay rounds, relocated edited workspace execution,
dependency invalidation, expected failing script and native cleanup assertions.
Actual worker log has20 SDK/runtime acquisitions and one shutdown receipt;
last durable execution0/resolved/released/residual0. External sampler has three
PermissionErrors and observed residuals{}; it is not a complete independent
process census. The paired DSR then hits its original3600s cap: FAILED6/3607s,
native timeout5/3602s. AC82 candidate is UNFINISHED after9 SDK/runtime
acquisitions; archive/program is UNRUN. Only private worker84427 survives;
UID/birth/executable/hash-verified pidfd SIGTERM stops it normally in0.254s
with a clean shutdown receipt. Independent post-timeout audit matches source
1740, complete SDK5256entries, eight role copies, harness and controller;
no matching private roles live. This is not a successful paired run.
A tiny native DSR diagnostic reproduces
1.1–1.65s for each fresh4KiB clone probe versus20–40microseconds for copy.
The complete SDK has427 files above64KiB, each previously reprobed. New source
04ffa22b retains every hash/isolation/generation gate and uses ordinary verified
private copies after one optional clone exceeds50ms. This threshold selects a
copy strategy; it changes no operation deadline or verification requirement.
One new regression covers slow-success and dirty-partial-failure branches.
All1740 new source inputs are frozen/verified. DSR104-case/normal-role/harness
build started21:31:42UTC on TS2; all104 cases pass, including all24 sandbox
cases/actual retained compiler and coordinator20. Producer DSR0131c884 is now
SUCCESS/3012s: all four ordinary release roles build0/847.9s; their probes
pass; ordinary canonical harness builds0/252.5s and lists the exact real case.
All1740 source inputs, controller, tools and harness match before/after.
Report SHAa6d26706f174fc22a30da7a6c543d845ee2eed90e5555a5b45e4f1a55db154f9.
Quality DSRce1ee4d9 started22:24:26UTC under the original3600s cap. Its
original ignored native reflink isolation case passes1/1/raw0 with an actual
COW clone required; copy fallback cannot satisfy it. This adds one actual
native case to104 component cases. Full workspace/all-target check now passes
raw0/1235.3s, strictClippy-Dwarnings0/765.0s and fmt0/19.9s. Terminal DSR
ce1ee4d9 is SUCCESS; report3797B/SHA4c18547f029b7476ea00fee5ca0507b7d79bb
409cecd2f1823cfa5a45dd8ce61 binds104-case producer and original native COW1,
all1740 source/control/tools/harness beforeafter. Prior06ded84c remains
superseded/UNRUN.
Stage a four-call ABBA comparison of real ordinary-release rabsd SDK
preparation using oldAC82 and new04ffa in the SAME invocation, COMPLETE
original1.921GB SDK and unchanged600s per-command/3600s DSR caps. Require
both producers/fullQA, the native COW case, all four successful preparations,
semantic equality and independent full byte/namespace/mode/inode verification.
Whole-SDK input is already retained on TRJ; transfer only the new normal CLI,
frozen1740-file source and evidence. This preparation comparison starts
23:00:34UTC via DSR27ba5785, controller6f30ce5a/9794B. Required old/new
producers/fullQA are verified; no completed timing result yet. It cannot stand
in for Cargo/cache/program/fleet or merged-main qualification. No performance
win yet.
Prior103-case/fullQA proof applies only to AC82. A concurrent commit e32a153e
records this three-file repair, then merge95787df5 adds newer SDK checkpoint/
adoption work and changes two implementation files. Frozen tests do NOT
qualify that merged main. Preserve its code/index and next validate the current
integration; no source/Git rollback or root staging/commit/merge occurred here.
Exact committed main95787df5/all1747 files is independently frozen and verified,
archive63672320B/SHA395d1e9aab0e1863b4d50736f31ad57ba34b972e438ba7bed641
da1dc84ff904. Preliminary full workspace/all-target check + fmt DSR725e89d0
started22:05:58UTC with a separate genuinely cold target, normal profiles,
jobs1/original3600s cap and unchanged host concurrency4. Formatting is RED1:
two line-wrap/import issues in live_dependency/remote.rs. These are manually
fixed in the shared checkout under lease1113; local whole-workspace fmt0.
Frozen main957 full compiler check passes0/3192.0s. Its DSR remains FAILED
because original fmt is1; all1747 source/control beforeafter match. New fixed
source needs its own native checks; no old test count is relabeled as main.
Concurrent HEAD advances to94aa1a3b (only an RCH test-fixture change, no RABS
code changes). Preserve current indexc2f54e5f; earlier329e6abb/858f9f03 are
historical. Frozen current94aa plus ONLY the two manual formatting corrections
has1747 files, source6426f99b, archive65781760B/SHAf047696d9ad901850d797fd
68240524fa49caae4fcb5086cad53cfbd8f12d82b. All1747 frozen files are now
independently verified on TS2. Full native check/strictClippy/fmt DSR2e2cad61
starts23:01:37UTC, controllerdbe6e0a3/5242B, original3600s cap/jobs1/concurrency4.
It explicitly reuses the now-idle private main957 target; no cold-build claim.
Earlier957 cannot qualify the additional RCH fixture edit or format correction.
The ordinary RCH setup helper only starts/probes the daemon; SDK capture is
later. Its original default7s setup/250ms cleanup failure is a SEPARATE gate
from full-SDK cloning. A fresh untraced default setup diagnostic with new04ffa
normal rabsd/wrapper starts22:53:07UTC via DSR, controller012a4fe2/7145B.
Its workload is only a Python wrapper-environment assertion, NEVER Cargo or a
cache request. Original startup5s/setup7s/cleanup250ms/diagnostic100ms bounds
remain; fresh private state/socket and own-idle-daemon pidfd settlement only.
Default setup DSR e612e57d is SUCCESS/native0/10s: actual setup raw0/3.267843s,
expected active flag/exact wrapper, stderr empty. Idle daemon1229951/UID1000/
birth157251011 is executable/hash/environment verified; pidfd SIGTERM yields
death0.054s, none remain. Report6727B/SHA7315d667d5eacb9dd3c71d57c4891c000
d0d62d74079d38db907cf7bc529a2f1. This is setup-only, not a public RCH/cache/
fleet pass or a causal performance comparison.
No installed SDK, daemon, worker configuration or capacity is changed. Public cache
rounds remain0/4; no practical-usefulness, fleet or release qualification.
The earlier dated sections are retained checkpoints, not additional active runs.

- [x] Collect source628 terminal results: normal client/daemon build, full
  workspace/all-target check, strict Clippy and fmt all exit0; all1694 source
  and incoming before/after bindings match. Broader test qualification remains
  RED:129/131 mixed native/fixture cases and106/107 compiled cases pass.
- [x] Qualify the witness fixture newline correction against all3 compiled
  scoped-launch and12 escalation tests; all15 pass. Full workspace check,
  strict Clippy and fmt also pass on frozen1694-file source23c8557e. Native DSR
  d8aca245-9325-41e1-a076-00ccde22a5d2 finished SUCCESS with diagnostic JSON,
  not a release. Production shell bytes are identical to compiled628.
- [x] Commit only the comment-size maintenance and newline correction as
  f6df6c9c, preserving the shared Git index byte-for-byte. The original110000-byte
  cap remains; the compiled nested command is109756 bytes. UBS remains raw1,
  matching the reviewed HEAD baseline:2 critical/16 warnings/108 informational.
- [x] Obtain the owner's settled idle window on TRJ. RainyBluff settled exact
  peer build30093284437131603 at09:09UTC; root did not cancel/recover it.
- [x] Observe shared active[]/used_slots0, then use supported drain and retain
  a fresh receipt. Verify both worker V2 policy files remain absent.
- [x] Launch the frozen PUBLIC V1 DIAGNOSTIC using exact628 client/daemon.
  Require original quarantine rejoin, consecutive probes and lifecycle canary;
  stop after a new failed recovery gate, without compiler replay. Bounded driver
  SHA290f2dd0 is prepared: no new Cargo after30min; original DSR3600s limit
  remains. Reservation ends only after actual ownership settlement and restore.
- [x] Run stock: build30094703907045377 exit0/70.434s/ACKtrue, metadata50420B
  SHAc94e3e58deea2b27f90a4fa2eadc564e3bc712c1a1a54122093f00b0bdf45505.
- [ ] Complete four independent source/target cache rounds. First attempt is
  RED:round0/build30094703907045378, `setsid: Argument list too long`, CLI137,
  durable execution120, zero RABS decisions. Rounds1–3 were not started.
  Require acknowledged source/build/lease bindings, exact stock metadata bytes,
  and actual execute/commit, two verification rounds, then hit/serve with0exec.
- [x] Settle the uncertain attempt through its SAME build ID; prove ACK plus
  source/tree/pool release and private-daemon quiescence before shared re-enable.
- [x] Record the terminal stock/E2BIG/settlement evidence in this TODO and
  M6/S7/A012. Keep those
  Beads open until their actual acceptance conditions hold. Fleet, release,
  live V2 and sustained speed targets remain unqualified.
- [x] Diagnose the real launch boundary: the outer durable supervisor already
  uses literal script transport, but its inner setsid/sh-c still sends the
  composed RABS bootstrap and disk guard as one oversized argument.
- [x] Implement a bounded transport repair in transfer.rs: quoted descriptor4,
  login-shell reader preserving trailing newlines, close/unset before children;
  keep session identity, watchdog, disk guards, caps and deadlines unchanged.
- [x] Retain source37455136's native result:9/11 durable cases passed; the new
  input was too small to reach the actual128KiB boundary, and the unchanged
  unread-stderr activity-lock test failed its original10s deadline. Isolated
  and delayed-reader observation runs pass that original test; a full observed
  rerun passes10/11 with only the known too-small new input failing. The
  intermittent lock-release failure has no proved cause or repair yet.
- [x] Collect frozen94751c21's larger-input result: native compilation completed
  in13m05s; the new focused case failed0/1 with actual inner `sh: Argument list
  too long`, disk refusal120 versus required fixture37. All1694 source/incoming
  before/after bindings match; native DSR ended FAILED/826s. Retain this proved
  one-layer loss. No normal-tools or fullQA stage ran after that failure.
- [x] Extend literal transport through both shell boundaries using one private
  helper. Close descriptor4 and unset the script before children; no new
  dependency, cap/deadline/guard change. Increase opaque input to1536 repeats
  so both layers are stressed while the actual workload remains below128KiB.
  Local full-workspace fmt check passes; native qualification is still pending.
- [x] Qualify sourceb60fc32a through native DSR: durable11 (including real kernel
  E2BIG negative then one exact opaque-argv/null-stdin execution), render7,
  bootstrap6, protocol3 and escalation12; normal RCH/rchd; workspace check,
  strictClippy and fmt; all1694 source/incoming before/after bindings. Initial
  source518d recipe failed before compilation because rch has no library target;
  retain it. Native39-case gates and normal tools must all pass. New test's
  kernel-boundary assertion is scoped to x86-64 Linux, not other page sizes.
- [x] Collect native DSR539f309a (started11:03:42UTC) without extending the
  original3600s cap. Preserve
  its source during the run; collect actual terminal results before claiming
  qualification. Exact transfer bytes1033491/SHA9a8d086d, manifestSHA8f9e3092.
  At11:27UTC: actual kernel negative + repaired composed RABS case1/1 passed;
  full durable11/11, command rendering7/7, bootstrap6/6 and scoped protocol3/3
  plus escalation12/12 pass (39 distinct cases; focused case overlaps durable11).
  At11:37UTC both normal RCH/rchd executables build0/659.5s; full workspace QA
  and final source/binary audit remain pending. At11:58UTC workspace/all-target
  check passes0/1212.8s. Strict Clippy is running near the original60min DSR
  bound; native fmt/final audit remain pending. A timeout will be retained as
  FAILED; any retry must repeat the same full gates, unchanged source and cap,
  with genuine Cargo reuse explicitly reported. No real cache round has run.
- [x] Retain cold bundled DSR539f309a's timeout: native status timeout/exit5,
  elapsed3623s (outer3627s).39 targeted cases, normal tools and full check passed;
  Clippy was interrupted and fmt unrun. It is FAILED, with no release artifact.
  Postmortem confirms no remaining compiler processes and both1694-file source
  roots match. No source change or timeout increase follows from this loss.
- [x] Complete the same full qualification retryef13f84a (driver hash) using
  genuine Cargo reuse, same b60fc32a source/flags/profiles/case counts and3600s
  cap. Every gate runs again; do not erase the cold failure or claim cold speed.
  DSRb6373e24 finished SUCCESS/957s:39/39 cases; normal build0, full check0,
  strictClippy0/657.4s, fmt0/19.0s. All1694 root+incoming before/after files match;
  normal binaries match the cold build bit-for-bit (rchSHAef0f03e7,
  rchdSHA413df419). Archive is private diagnostic evidence, not a release.
- [x] Run the8 existing disk/refusal/timeout cases against preserved947 binary
  and the new compiled binary in one native DSR invocation. Both tracked and
  standalone outcomes matter because the disk wrapper is shared. Prepared
  original driverd76f2e71 remains unrun. Rebound unchanged gates to the successful
  retry via driver2c6ad59e; native DSR20486e6b started12:25UTC. Preserve every
  failure and original timer;8 cases per binary, both actually live in one run.
  Terminal FAILED/246s:947 passes8/8, b60 passes6/8. Candidate-only failures are
  disk_budget_real_shell_preserves_small_build_status_and_deadlines (tracked
  normal case1; case0 standalone passed) and test_external_timeout_real_build_id_
  watchdog_and_pipe_lifetime (streams/137/selfkill pass; deadline case times out).
  Both fail the original6s finite-output bound; no threshold changed. Syscall
  observation driverbb1b0534 started12:37UTC against both exact binaries; this
  is diagnostic tracing, never acceptance proof. Inspect process/pipe ownership
  before altering the qualified transport; no public cache round or commit yet.
- [x] Retain the syscall observation: both binaries fail the original timing
  assertion under strace overhead; diagnostic data is not acceptance proof.
  DSR trace run also FAILED/exit7 because recipe expected fd-trace-observation
  while the actual output was fd-trace-observation.json. Preserve that operator
  collection loss and its two raw101 test results; no rerun to manufacture green.
- [x] Restore FD3 to the original executable-command redirection instead of
  redirecting the surrounding brace group. Two-layer literal transport remains;
  only2 production lines changed from b60. Full local fmt0; no timer/guard change.
- [x] Complete c72fafe2 build/runtime DSR stage (driver825fafa5, started12:48UTC):
  all47 distinct candidate cases,8 live947 reference guards and both normal
  tools. At13:01UTC both guard sets pass8/8; candidate kernel1/1, durable11/11,
  rendering7/7 pass. Terminal3f09eb66 is SUCCESS/1273s: all47 distinct candidate
  cases,8 live references and normal executables pass. All1694 source+incoming
  before/after files match; rchSHA0c71b211, rchdSHA87114f99.
- [x] Then run required full check/strictClippy/fmt as a separate bound DSR stage
  with the same3600s cap (driverfed2604a). Require all47 runtime
  tests and8 references before it starts. Sum both stages' real commands and
  report total elapsed; no cold60min whole-pipeline or performance claim. Its
  JSON artifact/control directory is separate from actual manifest-bound Cargo
  ROOT, with explicit before/after control-file and1694-source-file audits.
  Terminal295d50c9 SUCCESS/1089s: check0/483.758s, strictClippy0/521.503s,
  fmt0/15.170s; source/control/tools unchanged. Combined actual command time
  across both stages2091.672s excludes staging/archive/queue overhead. Neither
  stage is a release or performance win; the earlier cold timeout remains RED.
- [x] Prepare the next real cache controllerc1f87fd2, still UNRUN: new qualified
  client/daemon required; fresh stock +4 source/target roots; exact metadata;
  terminal ACK plus all4 source/tree/pool release flags per counted job. Keep
  private authority alive for SAME-ID recovery if shutdown is not quiescent.
  Original c1f87fd2 remains unrun; final controllerac7369e7 points to the full
  successful retry and retains the cold qualification timeout explicitly.
  Both are now SUPERSEDED/UNRUN after b60's6/8 guard loss; do not launch either.
  The final c72 controller3a3d8fe7 requires BOTH complete DSR stages, all47 cases,
  all8 reference controls and every original actual-cache acceptance condition.
- [ ] Collect actual c72 public stock+four cache rounds. Fresh idle drain receipt
  shared-worker-drain-v1-command-scope.json precedes DSR launch13:43:30UTC;
  no new Cargo after14:13:09UTC. New independent sources and targets exclude
  CargoFresh; require real execute/commit, two verify rounds, hit/serve0exec,
  exact stock metadata and all acknowledged ownership releases. Preserve any
  failure; settle only owned IDs, then restore shared scheduling and send END.
  First controllerDSR21211b5a FAILED/exit6: stock30094967510663169 passed and
  acknowledged, but the operator incorrectly read lease.release instead of
  lease.recovery for the four release flags. No RABS Cargo began; private pool
  had active[]/queued[]/client_lease_ids[], ownership_failedfalse, daemon exit0.
  Continuationc92fb0e7 reads the actual schema, retains that loss, inherits exact
  stock/source/tools and runs only the still-unrun cache rounds. No stock replay
  or worker-window extension; no new Cargo after the same14:13:09UTC cutoff.
  Continuation itself failed after actual public round0/69.211s, build
  30094971939848193/wrapperrchw-05a3d068-26e7-4c1a-b2f2-58e8d82e4e8c:
  preparation cleanup unconfirmed, CLI1/durable255. E2BIG no longer occurs;
  zero cache decisions, no Cargo and rounds1–3 unrun. DSR retired its private
  child despite controller retention, so supported recovery first refused the
  absent socket. Restarted only own absent authority204948 with same history;
  SAME-ID recovery ACKtrue/exit255, all source/tree/pair/retired releases true.
  Stock30094967510663169 also ACKtrue/exit0/all releases. Private active[]/queued[]/leases[],
  ownership_failedfalse; birth/session/argv/UID-pinned SIGTERM and death proved.
  Shared enable0/healthy/used0/active[] and owner END at13:54:40UTC. No replay.
- [x] Commit only actually qualified owned code, preserve the shared index.
  eaed44a7 contains only transfer.rs134add/14remove; shared index remains
  SHA858f9f03. Native qualification above binds exact fileSHAa71bcfd3. UBS raw1
  remains documented; no scanner exclusions, suppression or hook bypass.
- [ ] Resolve route-aware Mac capacity admission with actual source/pool write
  paths if a bounded repair is available; no global root override, sample
  fabrication, threshold reduction, shared-daemon restart or cleanup expansion.
- [x] Link the already tested transport-clock repair into all four private ordinary
  RABS tools before the next full-SDK TLS consumer. The current public diagnostic
  still pins older3f7 RABS tools; its RCH628 client/daemon contain the recovery
  fixes. Frozen clock-repaired worker_transport is47438B/SHA062752a1, versus
  shipping3f7's45123B/SHAc8bbf677. Do not call the old tools clock-repaired or
  claim the earlier162-test native proof qualifies their linked bytes.
  Native DSR93837437 SUCCESS/404s now built all four normal release roles from
  c72 source (actual Cargo392.908s; original profile unchanged), all1694 inputs
  and frozen control before/after, versions and wrapper/real-rustc-vV pass.
  Private new rabsd7896560B/SHA8b5ad6b2, worker3951416B/SHA643a4aaf,
  wrap495984B/SHA97016468, root402464B/SHAea4b0da6. These are built tools;
  their full-SDK TLS runtime, distinct-host and fleet qualification is pending.
- [ ] Diagnose original preparation7s/cleanup250ms refusal with the actual
  adapter/old3f installed launcher, no Cargo/compiler or timer changes.
  Parent-only syscall observationf23a83e2 launched through DSR13:58:44UTC,
  own physical data directory,600s operator bound. strace timing is diagnostic;
  even collection0 cannot count as untraced preparation or cache acceptance.
  Observation terminal: existing-daemon preparation0/3.736s, actual expected
  RCH_RABS_WORKER_ACTIVE1 and wrapper path. Parent trace shows WNOWAIT-owned
  helper exited0 and wait4 reaped it after group kill; source/tools unchanged.
  It does not reproduce/explain the original cold-start cleanup failure, so
  retain that failure and do not claim an untraced runtime fix. Shared peer613
  is active again; no new drain/public Cargo while it owns the worker.
- [x] Build four private ordinary release-profile tools from exact c72 source
  after that observation. Frozen controller67a4e91b launched14:01:46UTC, all1694
  inputs/control beforeafter, unchanged shipping profile and real Cargo reuse;
  require normal artifacts for rabsd/rabs-wkr/rabs-wrap/rabs-cargo-root and actual
  version/rustc passthrough smokes. Prior162-test ancestor evidence remains a
  separate ledger. No global install/service switch/publication or TLS claim.
- [x] Repair only the native-fixture temporary route: replace hardcoded/tmp
  with std::env::temp_dir so explicit TMPDIR selects the real admitted ZFS
  volume. No mount/source aliases, SDK reduction, deadline/profile/gate/assertion
  changes. Exact one-line file395119B/SHAf480fdae; all1693 other source inputs
  unchanged from c72. Preserve original fixture bytes in the owned job.
- [x] Qualify the fixture compiler/check/lint/format sourcebca7d9b8:
  DSR5169f0b5 controller started
  14:13:12UTC, original3600s cap. Actual current canonical test executable
  compiles0/141.571s in ordinary debug profile; named check case list1/1.
  Terminal native DSR SUCCESS/1420s: harness compile0/141.571s, full workspace
  check0/551.093s, strictClippy0/670.390s, fmt0/16.711s; all1694 source/control
  before/after bindings match. This qualifies the fixture build, not TLS runtime.
  The physical scratch is /build/rabs-lilacshore-public-20261103/t-c72,
  actualZFS/device49 with unchanged20GiB storage guard, no RAM-backed compiler
  or SDK stage. The previous c72 source was frozen until release stage ended.
- [ ] Run frozen full-SDK controlleree9cf51d only after full
  fixture QA passes. Old3f and clock-linkedc72 ordinary tools must both be LIVE
  in the SAME native invocation using the same newly compiled bca7 harness.
  Retain old check outcome; candidate must pass original TLS check (three4-unit
  executions, then two2-hit/two-fresh-workspace rounds), then original archive
  build test (exact archives, live metadata delivery, linked programs42/43).
  Require original300s Cargo/600s helper limits, full SDK, receipts/no residual
  members and all1694 source/control/tool/harness bindings before/after.
  No stock-Cargo speed, isolated-clock-only causality, distinct-host or fleet
  claim. Stop after any candidate failure or unsettled observed owned process.
  DSRa3141351 FAILED/exit6/159s: old check0/1/60.890s, new check0/1/56.612s;
  both canonical CLI exits2 before Cargo because operation_root is too long for
  the existing108-byte Unix socket bound. No execution journal entry or residual
  observed process; all1694 source/tool/control/harness beforeafter bindings
  match. This is an OPERATOR PATH REFUSAL, never a TLS/clock comparison.
  Corrected controller56cb2359 launched14:43:37UTC with the same full qualifier,
  source/harness/tools and original limits. Only runtime TMPDIR changes to an
  ordinary private /build/rlt1104 directory on the same actualZFS/device49;
  preflight requires predicted socket bytes<108. No aliases, mounts, SDK or
  socket-limit changes. Retain the first refusal; both binaries run again LIVE.
  That short-root attempta755e18b also FAILED/exit6/22s before any runtime
  subprocess: /build is root-owned0755, so creating /build/rlt1104 was refused.
  No permission change or escalation follows. Controller33f7a856 now uses the
  existing user-owned BASE/q directory; independent preflight proves writable
  private parent, no existing target, actualZFS and predicted106bytes<108.
  It started14:47:29UTC with identical source/harness/tools, all original limits
  and both previous setup losses retained. No compiler has been replayed from
  either pre-execution refusal. Initial launch annotation104 was corrected to
  actual printed106 while retaining that annotation correction explicitly.
  Actual owned-root DSR84732208 FAILED/exit6/757s: old check0/1/357.780s,
  candidate check0/1/357.790s. Both reach real TLS standby, dispatch and one
  authenticated/fenced rabsd-remote-dependency-admitted event for the same
  first ActionKeyf8d25213; worker journals remain last=null. Original300s Cargo
  command expires, actual normal released tools unchanged, all1694 source/
  control/harness/tool beforeafter bindings match, observed residual processes
  empty. Candidate build/program case stays UNRUN after the check loss. No
  timer/profile/SDK/gate change, no claim that the clock repair fixes this path.
- [x] Commit the one-line temporary-route repair only after complete QA and
  actual named runtime outcome; preserve shared index and all peer changes.
  Exact-file UBS remains raw1/3 critical,2044 warnings,475 informational;
  its3 unchanged Command::new findings execute trusted test fixture outputs or
  the explicitly selected worker. External baseline-path scan is not comparable
  (11critical,2036warnings,476info, different test-file classification), never
  an8-critical reduction claim. No policy/exclusion/suppression changes.
  b526cd8c contains exactly1add/1remove in canonical_check_local.rs; shared
  index remainsSHA858f9f03. Required fullQA0 and actual physical-route outcome
  above are retained; this fixture commit is not TLS/cache qualification.
- [ ] Locate and repair the actual post-admission handoff stall before another
  acceptance attempt. No speculative production patch from the repeated timeout.
  First diagnostic uses the actual normal debug coordinator produced by the
  qualified harness build (789231920B/SHAf4fb34c2), release worker/wrapper,
  same bca7 harness and original300/600s limits. Its two GDB snapshots catch
  pre-admission SDK capture and CAS setup, not the blocked release handoff.
  DSR collection0/649s, runtime0/1; independent debugger-postcheck marks two
  trailing-end Python command errors despite GDB raw0. Original controller's
  observation_complete=true is not clean debugger qualification; retain the
  postcheck and do not inflate it. No residual observed processes remain.
- [x] Build ordinary normal debug worker for receiver-side source-linked stacks:
  controllerb14f7731 launched15:29:24UTC via DSR, original3600s cap; sourcebca7
  unchanged, no flags/profile overrides. Includes genuine compilation of the
  worker's Asupersync feature set. DSRcbce26ca completed SUCCESS/1156s; actual
  Cargo build0/1134.210s, normalopt0/debug2/testfalse, worker713627528B/
  SHA4cd79c76; version0 and all1694 listed source/control beforeafter match.
  This is a diagnostic build, not a runtime or release pass.
- [x] Collect receiver diagnostic339c8e51, launched via DSR15:49:08UTC with
  original3600s cap. Current release coordinator remains the
  actual failed8b5ad6b2 binary; correct source-bound debug worker plus exact
  normal root helper will be placed together privately before the next trace.
  Scratch BASE/r is an ordinary private physical ZFS directory; predicted
  socket106bytes remains below the unchanged108byte limit. Corrected GDB
  commands must reject Python errors, load symbols BEFORE stopping
  the own birth/UID/executable-pinned worker, print no arguments/locals, detach
  normally, and preserve original limits. Diagnostic timing is not acceptance.
- [x] Retain DSRbf1e1433 diagnostic collection0/457s separately from actual
  runtime0/1/raw101/358.604s. Both GDB commands are clean, source/control/tools
  bind beforeafter, observer_errors[] and remaining_observed_processes{}.
  Worker samples at150/240s show toolchain hex decoding then SHA256 checking;
  write_bytes grows224747602 to511927770. This observed session is progressing
  past admission, not a completely stuck handshake. Normal debug timing and
  debugger stops cannot establish the release timeout's exact cause or speed.
- [x] Audit the tested private snapshot against committed b526cd8c. There are
  30 changed listed inputs plus46 additional committed files, no removed listed
  inputs. The private snapshot omits SDK owned-image, upload-copy and durable
  admission changes already committed in bff56dff/b93460b8/76f74dda, among other
  recorded changes. It also omits9cbf86ba's single-buffer bulk hex encoder and
  39736a0e's encode-once validated upload records: the older source_delivery::hex
  still formats/allocates per input byte. This is a source finding, not an
  isolated measured speedup. Do not patch the decoder speculatively or call the older
  four private tools current whole-HEAD qualification.
- [x] Stage exact git archive b526cd8c on physical TS2 ZFS:1740 regular files,
  archive61952000B/SHA1aa2f082; no working overlay or shared-index change.
- [x] Build all four mutually matching normal release roles plus the current
  ordinary canonical harness from that committed source. DSR driver06afbdab
  (6486B) launched16:01:12UTC, default3600s cap, jobs1, unchanged shipping/dev
  profiles, no RUSTFLAGS or SDK trimming. Require actual Cargo artifacts,
  versions, rustc passthrough and all1740 beforeafter source bindings.
  DSRbb7b4917 finishes SUCCESS/728s; actual release build0/496.470s, three versions
  and real-rustc wrapper probe0, harness compile0/177.690s and named-case list1.
  All1740 files and frozen control bind beforeafter. Current rabsdSHAfe9c4e3f,
  workerSHA88fd056d, wrapper97016468, root2e413f9e. Private artifacts only.
- [x] Complete full committed-source workspace/all-target check, strictClippy
  -Dwarnings and fmt before runtime/qualification/installation claims. DSR
  controllerb2eb3215 launched16:14:21UTC with the same original3600s cap.
  DSR4e835c1c SUCCESS/1374s: check0/754.720s, strictClippy0/565.830s,
  fmt0/15.980s, all1740 files/control/tools bind beforeafter.
  Old c72/bca7 compiler and runtime receipts remain scoped to named snapshots.
- [ ] Run the same live incumbent/candidate full-SDK check in one invocation
  with the newly built committed harness, original300/600s limits and original
  complete unit/assertion denominator. Follow with archive/build/delivered
  executable case only if the candidate check passes; retain all losses.
  Superseded prepared a043142d is UNRUN. Its successorc37bea52 (15957B,
  separate immutable job) adds actual locked-crate SDK upload/pool/dataset/
  coordinator tests before the comparison. List and verify every scoped
  compiled denominator, run installed-rustc retained-SDK test explicitly, and
  stop on any component loss. Complete fullQA is still required first; no
  skipped test, reduced SDK, assertion, ACK credit or deadline relaxation.
  Native DSR launched16:38UTC with original3600s cap; collect real terminal
  results and raw denominators before claiming any component or runtime pass.
  At16:48UTC real locked-crate worker upload25/25 and SDK pool34/34 pass,
  zero ignored. Sandbox compiled/listed22 cases; its installed-rustc retained
  SDK case is explicitly running via --include-ignored on physical BASE/s.
  The complete22-case result, coordinator upload tests, live old/new check and
  candidate archive/program case remain pending. These59 passes are component
  evidence, not a cache/serving, speed, fleet or release pass.
  At16:53UTC sandbox22/22 passes including the actual installed SDK/compiler
  case (491.920s); coordinator20/20 passes. All101 selected actual locked-crate
  cases pass, zero failed/ignored. Actual oldc72 normal-release full-SDK check
  is live; currentb526 check and archive/program remain pending. Read-only own
  worker metadata sample16:53:58 pins UID1000/PID3125293/start16003238 and
  observes141189202 write_bytes; no debugger or protocol/priority mutation.
- [x] Collect terminal4ea6fa32: FAILED/exit6/1546s. All101 SDK tests pass,
  incumbentc72 check0/1/357.216s, candidateb526 check0/1/357.847s. Candidate
  archive/program stays UNRUN. Its final worker receipt is executedtrue,
  exit130/cancelled/resolvedtrue/retained_result_releasedtrue/residual0;
  original Cargo300s expires before a successful result. All1740 source/
  control/tools/harness bind beforeafter; observer_errors[] and observed
  residuals{}. This is partial functional progress, never operational success.
- [x] Collect source-bound read-only execution observer29d616cb:229 samples,
  actual runtime0/1/raw101/355.034s, observer_errors[]/observed residuals{},
  all1740 bindings. No debugger, signals, priority or protocol mutation.
  Durable execution input appears at238.73s; ldd at328.24s; bwrap/rustc around
  330.27s. The compiler disappears after a few samples; the worker continues
  walking SDK entries through354.03s. Successful rustc exit is not independently
  established by these process samples. Keep the final cancelled receipt.
- [x] Locate redundant metadata passes in Dataset::verify: its unchanged
  verify_with already performs complete retained generation/alias/membership
  checks before and after the shared hash, while the nested PreparedToolchain::
  verify performs two more basic entry-stamp walks around the same byte scan.
- [x] Implement a three-file candidate: expose rehash_retained_bytes as an
  explicitly partial identity computation; keep the full byte read and exact
  identity comparison inside the existing complete verification-flight barriers.
  PreparedToolchain::verify retains its original checks. Add saved-digest
  corruption and namespace-authority/cancellation regressions. No SDK, resource,
  window, profile, timer, assertion, namespace or cryptographic gate changes.
- [x] Retain first candidate d8605790's native failure: new regression compiles
  but its fixture omits the explicit private-parent mode, so original privacy
  validation refuses setup. Raw test0/1/101; remaining tests/builds UNRUN.
  Fix only the fixture's parent to0700, matching existing realfs fixtures.
- [x] Qualify corrected ac82f20c (same production bytes as d860), exactb526
  plus only3 manually edited inputs/all1740 files. Frozen controllere0045f2f
  launched18:02:45UTC, original3600s/jobs1: all103 SDK cases including the full
  installed compiler, four ordinary release roles, ordinary canonical harness.
  At18:38UTC all103 cases pass, zero failed/ignored: rehash1, upload25, pool34,
  sandbox23 (including the actual installed compiler), coordinator20. The four
  normal release roles are compiling; harness and final audits remain pending.
  At18:54UTC all four ordinary release roles build0/991.6s; daemon, worker and
  Cargo-root version probes and wrapper-to-real-rustc probe all exit0. The
  canonical harness is compiling; final source/control/tool audit is pending.
  Terminal DSRfe149fa4-d828-4cec-b8fd-8979e6b88ec9 is SUCCESS/3349s: harness
  build0/251.4s, named case-list1; all1740 source/control/roles/harness bind
  beforeafter. This is native component/build proof, not runtime acceptance.
  Full local fmt/diff checks pass. Exact final-byte UBSraw0/0critical/542warning/
  153info is retained alongside the pre-fixture-fix scan; no suppressions or
  exclusions. No commit or runtime claim yet.
- [x] Complete full ac82 workspace/all-target check, strictClippy-Dwarnings and
  fmt. Workspace QA launched18:59:35UTC/PID34051 through DSR with
  frozen controller171d05ef, original3600s/jobs1 and the successful103-case
  producer required. No global installation or public worker-state changes.
  At19:29UTC full workspace/all-target check exits0/1722.5s; strictClippy with
  -Dwarnings is running. Formatting, final integrity audit and actual runtime
  comparison remain pending. Host-pressure observations are diagnostic only;
  elapsed compiler-stage time is not a code or runtime performance verdict.
  Terminal DSR85cd8185-285d-40bd-8e39-a9c3482c8610 is SUCCESS/2831s:
  workspace check0/1722.462s, strictClippy0/1054.029s, fmt0/17.273s; all1740
  source/control/tool bindings match beforeafter. Neither static nor component
  proof grants runtime acceptance.
- [x] Run actual LIVE b526 incumbent/ac82 candidate full-SDK check in the SAME
  invocation. Frozen controller8220b42c launched19:47:55UTC/PID54283 through
  DSR rabs_full_sdk_barriers_private/2.1.34-sdkbarriersruntime.ac82f20c,
  original3600s/jobs1; exact build and full-QA producers are required.
  All103 source-matched component results are required/inherited
  from its build producer, not old-source or isolated-harness evidence. Original
 300s Cargo/600s helper limits and full unit/metadata/ACK/program assertions
  remain. Candidate archive/program follows only if check passes; retain losses.
  Terminal6f7cd7d3-8c09-4ebd-b167-65c68469822e is FAILED/exit6/484s,
  overall native101/candidate0cases. Incumbent0/1/92.4s refuses unresolved
  Cargo-planning process-group cleanup. Candidate0/1/352.8s: Cargo itself0,
  but only3 of4 required remote offers; all3 transfer attempts fail (two broken
  pipes, one worker ATP write/flush deadline). The fourth unit is refused by
  the ELF loader probe's original bound. No worker execution is journaled;
  archive/program stays UNRUN. All1740 source/control/tools/harness unchanged,
  observer_errors[] and observed residuals{}. A partial first-log inspection
  incorrectly suggested0offers; complete structured events establish3failed
  offers,0executions. No practical-usefulness or optimization win is claimed.
- [ ] Diagnose the actual source-bound transfer/session failure and planning/
  loader-probe closure failures. Keep whole-SDK bytes, original frame/input/
  Cargo/helper clocks, cryptographic/namespace checks and source safety gates.
  The current duplicate-walk candidate was not exercised; no inferred repair
  or performance benefit may substitute for completed real worker/cache gates.
- [x] Check other configured native DSR hosts without changing capacity. Fresh
  read-only namespace probes pass on hz2/hz3/ts1. hz2/hz3 have busy RCH slots
  and low disk headroom; TS1 reports idle0/4 and negligible memory pressure.
  Actual unchanged DSR health ts1 exits0 at20:09:34UTC: healthytrue/warning,
  all writable roles share filesystem64512,140.02GiB available,20GiB minimum,
  usage93%. Preserve that warning; no threshold or admission bypass.
- [x] Inventory the complete unmodified pinned SDKs with every regular byte
  SHA256, entry/link/execute-bit records and beforeafter inode/mutation stamps.
  TS2:5256entries/4270files/1921340623bytes, aggregatea735b87d9f4af0041e3ccbad
  22c8f471e17acfca15abf7c6e5e970eb9ce14d8e. TS1's installed SDK is larger:
  72762entries/70278files/2827979328bytes. It is not edited or substituted for
  the original test input.
- [x] Copy the WHOLE original TS2 SDK, exact103-case/full-QA candidate tools/
  harness, committed incumbent roles and all1740 source files into the new
  private TS1 physical root `/var/tmp/rabs-lilacshore-20261104` (0700/uid1000/
  device64512). Byte-stream transfer started20:16:51UTC; no overwrites of
  existing files, deletion, compiler/profile/SDK edit or new build. Verify all
  inventories, source and binary fingerprints independently after transfer.
  All nine transfer stages exit0; at20:25UTC source1740/all8roles/harness
  fingerprints match. Independent private SDK inventory exactly matchesa735:
  5256entries/4270files/1921340623bytes, source stamps unchanged. No native
  runtime pass follows from copying artifacts.
- [x] Retain the next TS1 refusal: direct original SBH20G check returns1/
  critical/free7.329%, even though DSR's20GiB check passes/warns93%used.
  Do NOT launch its frozenefb5dae5 controller or relax either gate. Runtime
  is UNRUN; private SDK/source/tools and all warnings remain retained.
- [x] Probe the rest of the configured fleet and select available TRJ bulk.
  vmi1153651 has negligible memory pressure but SBH1/critical2%free and is
  not used. TRJ has healthy2/8used/no drain, namespace0, memory PSI0; physical
  bulkZFS54 passesSBH0/42.4%free/6.6TB. Fresh DSR health0 retains root/home91%
  warnings and unchanged20GiB minimum; its actual build route is bulk54.
- [x] Copy only the previously verified WHOLE SDK/source/tool/evidence inputs
  into NEW private `/bulk/rabs-lilacshore-sdk-20261104` (0700/uid1000/dev54).
  Source/destination tar exits0/0,2766448640streambytes/SHA367b5510eeeb34c4
  111afe01810506fca6ff036223512b54d068783c6577275e. Independent TRJ SDK
  inventory matchesa735/all5256entries/4270files/1921340623bytes; all1740
  source files,8rolecopies and752372392B harnessSHA303710f4 match producers.
- [ ] Complete the actual full-SDK incumbent/candidate gates via DSR on TRJ,
  SAME original300s Cargo/600s helper/3600s DSR clocks and complete assertions.
  Frozen controller9182a8b4 (21738B/dev54/inode42230864/uid1000/0400/nlink1)
  launched20:50:40UTC/PID31968; native DSR489aa905-c8e3-49ba-bf88-99afbce9be3e.
  All103 SDK component/fullQA producers are required; native compilation ran
  on TS2, this is an actual TRJ artifact consumer. At20:52UTC both sets' three
  versions and two actual-wrapper/rustc probes pass (8commands), source1740
  and wholeSDK audits pass; incumbent's named real check gate is executing.
  Own-process/I/O sampler is read-only, no debugger/trace/signals. Preserve
  TS2 losses/TS1 refusal; a new host is not a code, speed or fleet win.
  At21:08UTC the same test has advanced through profiles1/2 into profile3;
  eight toolchain/runtime acquisitions are recorded. The latest completed
  worker receipt has executedtrue/exit0/resolvedtrue/retained-result-released
  true/residual0/no stop reason; a subsequent request now has receipt=null.
  A current null receipt must not erase the preceding completed execution.
  Full producer/cache/relocation/invalidation/negative-case assertions and
  terminal denominator remain pending. First/second coordinator lifetimes
  about435s/370s and write_bytes3.83GB/3.83GB show expensive per-command SDK
  preparation with substantial observed filesystem waits. No code-speed or
  causal storage claim; keep the original caps and stop policy.
  Terminal incumbent check now PASSES1/1/raw0/2645.806s. All seven original
  Cargo workloads run, including six successful producer/replay/relocation/
  invalidation workloads and the intentionally failing build script. Worker
  log records20 acquisitions and one shutdown receipt; last durable receipt
  execution0/resolvedtrue/releasedtrue/residual0. Observed remaining processes{}
  but three external sampler PermissionErrors limit independent census proof.
  Exact case terminal row/stream hashes are retained in local
  `trj-native/incumbent-check-terminal.json`; whole-run source/SDK/tool audits,
  candidate and archive/program case remain pending. Never extend the original
 3600s cap or relabel this small-workload44-minute pass a practical speed win.
- [ ] If the full-SDK gates pass, exercise the existing persistent canonical
  service against the same complete SDK and real worker. Its service-owned
  toolchain pool already shares a retained generation across roots; establish
  actual repeated-client behavior and costs before proposing another SDK cache.
  Do not alter the standalone acceptance test to substitute service behavior,
  trim the SDK, or call CargoFresh a shared dependency-cache result.
- [x] Diagnose the optional clone cost with actual kernel operations before
  claiming a repair. DSRd090fa21-96b2-4648-8140-ecb14740da7e SUCCESS/15s:
  three4KiB clone probes take1.1115s/1.4870s/1.6518s; three private-copy
  controls take39.2/19.4/19.8microseconds. All six content/metadata isolation
  checks pass. Physical bulk54 SBH20G passes; actual ZFS parameters are
  bclone_enabled1/wait_dirty1/txg5. Controller764848b6/3668B is frozen0400.
  This reproduces shipping probe operations in Python, not compiled Rust
  performance or complete RABS acceptance. It overlaps the functional run;
  no causal whole-host or independent benchmark claim. A prior read-only
  syscall query was refused EPERM; no privilege escalation or tracing.
- [x] Implement adaptive optional-clone selection in the existing SDK stream:
  after the first callback takes over50ms, remaining files use the original
  private-copy path. Successful slow output is still verified; failed partial
  output/cursors are still reset; full source/destination hashes, independence,
  namespace/mutation checks, cancellation and operation limits are unchanged.
  One real-filesystem test exercises slow successful copying and slow failure
  with moved cursor/oversized dirty suffix, then exact bytes/modes/inodes and
  full retained/source verification across all three files. No COW support or
  performance claim comes from the deterministic strategy hook. Local fmt0.
- [x] Freeze exact b526 plus the same three declared manual inputs as source
  04ffa22b5daae238a95495e273eba77ff93c7b9fc9d9af34370b71153174bc5f.
  All1740 source files bind; archive64051200B/SHA c0ea056d43db592d4708d43c
  3a676ff587f948918dc7404c884a70bca5dae52a. Only dataset implementation and
  realfs tests differ from AC82; worker-pool bytes are unchanged. First transfer
  command had a quotation SyntaxError before creating its output; corrected
  quoted transfer/independent verification both pass0. No source overwrite,
  deletion, extra dependency or peer-index edit. Prior frozen AC82 run intact.
- [x] Complete source04ffa22b native DSR build: all104 SDK cases including the
  actual installed compiler, all four ordinary release roles and ordinary
  canonical harness. Started21:31:42UTC/PID63263, toolrabs_sdk_adaptive_clone_build
  v2.1.34-adaptiveclone.04ffa22b; controller9ffa728f/8809B/dev49/inode9933554/
  uid1000/0400/nlink1. Original3600s cap/jobs1/profiles retained, genuine existing
  Cargo reuse. Fresh DSR health0/healthytrue retains root/home94% warning and
  unchanged20GiB minimum; actual build route has1.284TB/89.9%free on ZFS49.
  Global host concurrency4/SSH20s unchanged; no global configuration edits.
  At22:03UTC all104 cases pass0/zero failed/ignored:1 identity,25 upload,
  34 SDK pool,24 sandbox/installed compiler (550.1s),20 coordinator. Full
  coordinator libtest compilation/list took929.0s; actual20-case run5.5s.
  Terminal DSR0131c884 SUCCESS/3012s at22:22UTC: ordinary four-role release
  build0/847.9s, all version/compiler probes0, harness0/252.5s/exact case1.
  All1740 source inputs/control/tools/harness match beforeafter; report17300B/
  SHAa6d26706f174fc22a30da7a6c543d845ee2eed90e5555a5b45e4f1a55db154f9.
- [x] Run full workspace/all-target check, strictClippy-Dwarnings and fmt on
  the exact104-case source. Prior AC82 QA does not qualify the new code.
  Additional original native reflink gate plus full QA controller89e1f81c/
  6562B runs as DSRce1ee4d9-39c2-4230-b5c4-cffdce096198, launched22:24:26UTC,
  at `job-sdk-slow-clone-quality-cow-20261104`. Original native COW case now
  passes1/1/raw0; fallback cannot pass it. Full check passes0/1235.3s;
  Clippy passes0/765.0s and fmt0/19.9s. Terminal DSRce1ee4d9 SUCCESS; report
  3797B/SHA4c18547f binds all1740 source/control/tools/harness beforeafter and
  the104-case producer plus real native COW1. Earlier06ded84c remains
  superseded/UNRUN.
  This isolated QA is required for exact old/new preparation comparison;
  concurrently merged main has its own separate cold-target native check.
- [ ] Compare actual complete-SDK preparation through LIVE ordinary old and
  new tools in the SAME invocation, with identical SDK and unchanged bounds,
  full identity/output/source-generation checks and explicit copy/I/O costs.
  Require the incumbent to run; self-speedup alone earns maintenance credit.
  Draft SDK-preparation driver uses ABBA old,new,new,old with four independent
  bundles, identical complete1.921GB SDK and manual source. It checks every
  output byte/entry/link/execute bit/independent inode and identical semantic
  requests. CLI time is separate from post-audits; audits warm caches, so this
  is not a cold-storage or isolated-host claim. Child CPU/block counters are
  countermetrics. All new CLI/source/proofs verified; full QA0 required and
  now satisfied. DSR27ba5785-25a7-441f-9526-82234d105bfb launches23:00:34UTC/
  PID60858, version2.1.34-sdkprepare.04ffa.6f30ce5a. Complete pre-audits finish;
  first old CLI is active, no completed timings yet. Original3600/600s caps.
  Tailscale SSH timed out during staging before creating
  rabsd; existing trusted alias trj succeeds. No global route/config change.
  Then repeat full canonical TLS/check/cache/invalidation/archive/program and
  persistent-service gates before committing or claiming practical usefulness.
- [ ] Retire the tiny clone diagnostic from execution after this lever decision;
  retain its files/evidence unless the user explicitly authorizes deletion.
- [x] Retain original TRJ paired timeout489aa905 without extending its cap:
  target timeout5/3602s, DSR FAILED6/3607s. Candidate unfinished after9 SDK/
  runtime acquisitions; archive/program UNRUN. Incumbent1/1/2645.806s remains
  valid separately. No synthetic paired terminal result is created afterward.
- [x] Settle only expired run's private orphan84427/UID1000/birth156782987/
  candidate-rabs-wkr/SHAd49b9010. pidfd SIGTERM after identity/hash checks
  yields death in0.254s and clean worker-shutdown receipt, last request terminal-
  observed/released/residual0. No peer/shared service/source-claim/config edits.
- [x] Independently audit all inputs after timeout at21:53:50UTC: source1740,
  SDK5256entries/4270files/a735b87d, eight role copies, harness and frozen
  controller match; no matching private roles alive. Original sampler's three
  PermissionErrors still limit its complete independent process census.
- [ ] Validate concurrent main95787df5 including new toolchain-file checkpoints
  and durable seal-time adoption; source04ffa22b/AC82 are separate. Keep all new
  tests/gates; require normal full worker/coordinator/reactor and actual TLS
  integrations. Upstream component proofs do not establish full native/fleet
  correctness. Concurrent process committed the repair as e32a153e; root did
  not stage/commit/merge during qualification. After another concurrent RCH-only
  fixture commit94aa, current index is c2f54e5f; old329e6abb/858f9f03 are
  historical and must never be restored over concurrent work.
  Exact committed1747-file archive/source/control are verified on physical49.
  Main DSR725e89d0-06bf-41df-9152-7e90b2b0ea55/toolrabs_main957_check
  v2.1.34-main957.aabe7277 launched22:05:58UTC/PID7275. Frozen controller
  aabe7277/4121B/dev49/inode11553768/uid1000/0400/nlink1 runs original full
  check/all-targets + fmt only. Separate cold target avoids lock/output races
  with old04f; registry reuse explicit. Strict Clippy/all old+new tests/ordinary
  tools/real TLS/cache/recovery/performance/fleet/release remain REQUIRED.
  First validation attempt ran while source transfer was still in progress;
  size guard refused before extraction. After transport0/63672320B, extraction
  and independent all1747-file/execute-bit verification pass0. No partial proof.
- [x] Fix two actual merged-main native fmt failures manually in existing
  live_dependency/remote.rs (import grouping and one test line-wrap), lease1113
  through00:10UTC. No semantic/assertion/gate change; local cargo fmt--check0
  and diffcheck0. Original frozen957 fmt remains raw1; full compiler check now
  passes0/3192.0s. Terminal DSR725e89d0 is FAILED solely due fmt1; all1747
  source/control beforeafter match. No original result is relabeled green.
- [ ] Bind native validation to the formatting-corrected merged source after
  current957 compiler result; fix any actual compiler/Clippy failures without
  weakening flags, shrinking tests or substituting component facades. Preserve
  the original957 failure and every frozen source/control receipt.
- [x] Freeze current94aa plus only the manual remote.rs formatting correction,
  complete1747-file manifest/source6426f99b/archive65781760B/SHAf047696d.
  Earlier freeze guard refused changed HEAD before creating its archive. The
  corrected freeze requires actual94aa and preserves current indexc2f54e5f.
  All1747 source/execute-bit inputs verified on TS2. New native full static
  quality DSR2e2cad61-c071-4a4e-8586-02283ee7a158 launches23:01:37UTC/PID3377,
  version2.1.34-main94aa.6426f99b.dbe6e0a3/controllerdbe6e0a3/5242B. Genuine
  now-idle main957 target reuse; original3600s cap/jobs1/concurrency4. New fmt
  passes0/18.1s; full check/strictClippy are active/pending. Scopes stay separate.
- [x] Stage and independently verify matching04ffa normal worker/wrapper/root
  and ordinary752384672B canonical harness on TRJ, compressed archive176972261B/
  SHA8fb39cc4. Original4role hashes and harness match the104-case producer;
  no installed or peer binaries changed. Source archive contains1740 regular
  files and308 directories: first overly narrow member-count assertion refuses
  before writing any source file; corrected extraction still requires all1740
  exact file names/hashes/modes and refuses non-file/non-directory members.
- [ ] Execute BOTH complete04ffa canonical check/cache and archive/program gates
  after full new QA and preparation comparison. Functional controllerd3ef4d23/
  19619B is frozen0400 on physical54; its expected denominator is2 actual named
  native cases. It retains original300s Cargo/600s helper/3600s DSR clocks,
  whole1.921GB SDK, native cleanup, receipts and any sampler limitations.
  It is not a whole-pipeline speed comparison; previous incumbent pass and
  paired timeout remain separate. Actual preparation speed needs live ABBA.
- [x] Diagnose ordinary worker-cache cold startup with the new normal tools
  under unchanged defaults. DSR rabs_worker_cache_default version
  2.1.34-workerdefault.04ffa.012a4fe2 launched22:53:07UTC/PID85787 on TRJ.
  Python-only environment assertion is a setup diagnostic, not compiler/cache
  or public RCH proof. Terminal DSRe612e57d SUCCESS/native0/10s; actual startup
  raw0/3.267843s under all original defaults, exact wrapper/activeflag/no stderr.
  Own idle daemon1229951/UID1000/birth157251011 executable/hash/environment
  verified; pidfd SIGTERM death0.054s and none remain. Report6727B/SHA7315d667.
  No whole-Cargo/public cache or causal performance claim from this success.
- [x] Verify existing trusted TS2-to-TRJ SSH succeeds as UID1000, without trust
  or configuration changes. This enables staging a later distinct-host TLS
  compiler test; no cross-host compiler test has run yet.
- [x] Reconcile tracker import after the concurrent merge using JSONL truth
  and the existing single graph writer. M6 comment21:47 triggered many newer/
  equal-row import warnings but exported successfully; no DB/graph repair or
  closure attempted. Read-only JSONL audit finds2225 unique issues/2550blocking
  edges/no cycles. Normal br sync--import-only22:14 exits0/current/hashunchanged;
  full203B output retained in br-import-after-main957.log. JSONL SHAf47b5d72
  unchanged. No DB reset, graph edits or deletions needed; resume nonstructural
  evidence comments. Runtime work continues independently.
- [ ] After the blocking path is proved and repaired, rerun complete full-SDK
  check+archive/program acceptance; then try a bounded ordinary shared-RCH
  canary through normal available-slot admission before relying on exclusive
  worker windows. Require exact source/ACK/release receipts and no shared daemon
  or peer ownership changes; shared old-daemon compatibility remains unproved.

**Live public diagnostic, November4 at09:21UTC:** supported shared drain at
09:11:38UTC proved drained/used0/active[]. First observerece76bc7 passed actual
recovery1/2 but omitted the unchanged480s inter-pass backoff from its own wait
budget. It finished FAILED before Cargo, private daemon stopped0/absent and
active[]/queued[]. The continuation's immutable driverb9788977 includes that
actual backoff and validates the first no-Cargo/clean-shutdown report. It does
not change worker policy, probes, canary or any compiler/readiness budget.
Original drain fixes no-newCargo cutoff09:41:38UTC; the continuation's outer
DSR cap is reduced to2970s to retain the original10:12UTC window end. Retain the
first loss; no compiler has been replayed. Root must send the owner END only
after actual settlement and supported shared re-enable.

**Terminal public diagnostic, November4 at09:31UTC:** second probe and original
canary passed; quarantine cleared, worker healthy/circuit closed, executed probe
SHA36ce67b0 matched. Stock succeeded as above. RABS round0 exceeded the kernel's
argument limit before a cache decision; no other round was replayed. Supported
SAME-ID recovery finished378 with exit120/ACKtrue. Stock377 and failed378 both
have sources_released/tree_retired/pair_released/retired true. Private status
active[]/queued[]; recovery daemon868378 stopped normally with identity-pinned
SIGTERM and death confirmation. Supported shared enable succeeded; fresh shared
status healthy/used0/active[] at09:31:44UTC. END was sent to the owner. Receipts:
`/Volumes/trj-data/rabs-worker-cache-wiring-20261102/public-route/v1-diagnostic/backoff/`.

**Additional native result, November4 at08:52UTC:** DSR4889b673 compared the
committed1d07947f monitor with its exact parent in one invocation. The original
slow-first-census/background-writer regression fails on the parent and passes on
the candidate. The candidate's full51-case suite remains RED:46pass/2fail/3exact
Darwin skips. Failures are the unchanged5s backpressure receipt wait and the
unchanged3MiB allocated-output lower bound (reported1448960B) on physical ZFS.
All three frozen input hashes match after the run. Do not call this51/51 or a
compiled1d/public-route proof. No production or fixture change was made; a small
native allocation observation found a closed3MiB random file reporting1024B
for~4s before3150848B; fsync did not immediately change the4MiB control's block
count. The diagnostic data completed, but its DSR wrapper FAILED because its own
collector tried to create the same output twice. Retain that loss separately
from the actual samples. Do not weaken the allocated-byte tests or claim the
production growth guard is fully qualified on delayed-allocation ZFS.

**Retained failed experiment, November4 at07:23UTC:** the V2 occupied-scope prototype LOST
its paired TRJ gate: incumbent selected case errors1/1; candidate scope fixtures
29passed/2errors under each shell (31 each), no skips. All input hashes match.
It earns no fix/performance credit and its production/test changes were manually
retired. Prepared sourceb550 is superseded and will not be launched. Retain the
failed receipts; no timeout was enlarged and no original assertion was removed.

- [x] Finish collecting source628 normal-tools and workspace check/strictClippy/
  fmt results. Both normal tools have compiled0; full qualification remains RED
  regardless of later checks, due to the three named test failures above.
- [ ] Run the explicitly labelled PUBLIC V1 DIAGNOSTIC after ALL compiler gates0,
  final source audits, fresh worker-idle/drain and absence of both worker V2 policy
  files. It retains and validates the exact failed producer receipts; it does not
  change the strict all-green public/release controller. Its output is diagnostic
  JSON, not a compiled/release artifact or M6/S7/A012 closure. It must still pass
  original quarantine/consecutive probes/canary, resource gates, stock+four cache
  rounds and exact acknowledged-build metadata checks, without Cargo replay.
- [x] Qualify/commit the remaining protocol-comment size fix and one-line
  witness-budget fixture newline correction separately; their working bytes are
  not called compiled merely because628 compiled. Existing31-case V2 fixture
  timing losses remain visible, independently of this default-V1 experiment.
- [x] Mac capacity question: actual installed worker7209f6c0 reports31.527GiB on
  native UUID24B30F94-BB75-438A-AE89-FC4590621E65 and12.244GiB on boot UUID
  433876A4-515B-4164-8479-CF080290E46E, both topology checks valid. Only a private
  probe alias was created; per-invocation root selectors did not update daemon
  state/config or admit a build. Bare daemon capability command has no requested
  path binding; a global root override would misdescribe other routes. No safe
  config-only admission fix was found. No deletion/repack/unmount was performed.

**Expanded safety checks, November4 at07:06UTC:** source628dc9b7 is still
collecting its remaining compiled/build/workspace results. It is already RED:
supervisor27/27, identity/census21/21 under each shell, compiled protocol3/3 and
capability33/33 pass; each31-case V2 scope contract hits its original12s limit
in the persistent-occupied-scope refusal case. Compiled escalation11/12 passes;
its remaining fixture writes literal backslash-n while expecting two lines.
No public Cargo is eligible from this producer, irrespective of later QA.

- [x] Diagnose the earlier large-group timing fixture in one native invocation:
  original adaptive case passes in this diagnostic (earlier10.020s failure
  retained), fixed3s fault workload passes, and explicitly removing the shared
  collection timeout still FAILS the original10s assertion at16.456s. Existing
  assertions and production budgets are unchanged; this is fixture maintenance.
- [x] Correct only the compiled witness-budget fixture newline: original output
  is literal `7s\\n7s\\n`; corrected output is the expected two7s lines. Both
  expected budgets remain7s and production budget logic is unchanged.
- [ ] Prove the occupied-scope fix against incumbent in the SAME native DSR
  invocation `rch_scope_occupied_paired` (07:06:20UTC): after the first live
  post-KILL census, a fresh authenticated occupied scope can keep waiting without
  another global census. Initial/first-post-KILL censuses remain; empty/unknown
  always resumes the full census. Refusal45,12s fixture cap and all authority,
  emptiness, generation and deadline assertions remain. Stronger existing test
  requires both native censuses and no success receipt for occupied scope.
- [ ] Qualify prepared sourceb5507274 with SIX explicit overlays, all1694 input
  bindings, all131 mixed real-process/fixture cases, compiled3+12+33+59, both
  normal tools and full workspace QA. It is NOT launched; do not mutate the
  active628 source root. The paired scope run is a doubled-systemd/cgroupfs
  contract, not a live systemd or public RABS proof.
- [ ] Rebind the strict public controller only to a fully passing producer;
  retain its full source, resource, quarantine/rejoin/canary and ACK gates.

**Resumed qualification, November4 at06:38UTC:** sourcee3c8 failed the ORIGINAL
nested-quoting size gate: compiled protocol2passed/1failed, nested110748 bytes
against unchanged110000 cap. Native supervisor27/27 and capability33/33 passed;
the run was subsequently interrupted (DSR target130, missing final worker
receipt), before recovery, normal tools or workspace QA finished. No e3 native
process remains; this source is not eligible for public Cargo. Commit37f29b70
contains that supervisor logic and stronger existing real-census test.

- [x] Preserve the losing e3 source/report and size assertion. Shorten only
  existing protocol comments, retaining the same signal/identity/census logic;
  local calculation matching shell-escape now gives nested109760 bytes. The
  unchanged COMPILED gate must still pass; this calculation is not qualification.
- [ ] Finish native DSR `rch_recovery_fit`, sourceaf0ba154, launched06:37:46UTC:
  native supervisor27; original identity/census21 and scope contracts31 under
  BOTH sh and bash; compiled protocol3 and original escalation12; capability33,
  recovery59; normal RCH client/daemon and full workspace check/strictClippy/fmt.
  Scope fixtures are contract evidence, not a live systemd run. All1694 inputs
  are frozen, with exactly four explicit overlays on qualified7bfb. Later peer
  disk-monitor/bulk-upload/Rustup changes remain outside this source binding.
- [ ] Rebind the guarded public controller to that finished producer, require
  actual original quarantine rejoin, then stock and all four independent cache
  rounds. Public Cargo remains unrun. Reobserve shared scheduling/ownership and
  reserve only an idle worker through the supported drain before admission.

**Active recovery qualification, November3 at20:01UTC:** native DSR
`rch_recovery_combined` ran sourcee3c8c584, exactly the qualified7bfb
1694-file snapshot plus four explicit recovery/supervisor files. The direct
native same-invocation lifecycle comparison now records incumbent raw1/13.268s
with `RCH_PROCESS_HEALTH_DEADLINE`, candidate raw0/16.657s with the exact healthy
sentinel and empty stderr. This is a functional repair, NOT a latency win or
compiled/public-route proof. Requested LinuxV1 KILL now reaches the existing
birth/namespace-fenced signal helper before a slow global census; full
post-signal emptiness proof and bounded rechecking remain required. TERM/V2,
unknown/damaged-record refusals and original5s/30s/120s budgets are unchanged.

- [x] Inventory-only corrected source0c11 completed capability33/33, recovery59/59,
  normal RCH client/daemon and full workspace check/strictClippy/fmt, all raw0;
  all1694 source/incoming before/after audits match. DSR target completed0 and
  collected artifacts, but its outer wrapper was interrupted while superseding
  it, so aggregate state `targets-complete` is not called a complete DSR pass.
- [x] Capture the independent lifecycle failure on the actual worker PATH/TMPDIR;
  retain the real exit0 payload receipt plus deadline failure. Run incumbent and
  repaired production shell sources in the SAME native DSR invocation, unchanged
  deadlines; retain both outcomes. No quarantine record was cleared.
- [ ] Finish combined native27 real-process cases (including stronger real-census
  ordering), compiled protocol3, prelisted capability33/recovery59, both normal
  tools, full workspace QA and DSR collection. Driver and source are frozen.
- [ ] Require the compiled daemon to recover the original quarantine through its
  real consecutive probes and canary, then complete stock plus all four public
  cache rounds with acknowledged exact-build metadata evidence. No Cargo has run
  in this combined attempt. Shared TRJ is enabled; private pool is stopped and
  active[]/queued[]. Reserve it only after fresh supported idle/drain evidence.

**Public-route blocker and next repair, November3 at18:58UTC:** DSRa788d108
finished FAILED6 before Cargo. Storage/config/SSH probe pass and truthful Rust
capabilities publish, but the private daemon retains the original RCH-I004
process-observation quarantine. Recovery failed its capability-stage25s SSH
command BEFORE reaching the required lifecycle probe. Native DSR diagnosis of
the exact logged5268B script reproduced raw124/25.177s while still enumerating
components, before disk/load facts. No quarantine, threshold or budget was
cleared/changed. Private daemon326607 stopped0/PIDabsent, active[]/queued[] and
unchanged fixtures; shared TRJ restored and independently healthy/used0.

- [x] Isolate the actual capability-stage failure from the later lifecycle gate.
- [x] Qualify corrected source0c11a7ab: generic component-aware admission remains complete
  by default; recovery skips only component inventory its predicates do not
  consume. All SSH/protocol/target/toolchain/disk/load/telemetry/lifecycle/canary
  gates,25s/120s budgets and durable quarantine remain unchanged. New regression
  compares the healthy decision plus ten separate failures with/without unused
  component facts. Full capability/recovery modules, normal client+daemon and
  full workspace QA run through DSRrch_recovery_components on exactly7bfb plus
  those two files. Original74c64f run passed formatting and capability33/33,
  then failed recovery test compilation (E0609: my extra `.rust` in a new
  test field access). Failed source/audits/receipt retained. Only that access
  is corrected; all assertions and production changes remain. Corrected native
  DSRrch_recovery_components_field completed the same whole native qualification.
  Recovery59/59, normal binaries and full workspace QA passed; aggregate wrapper
  settlement is qualified separately above.
  UBS candidate/baseline both
  retain the same5 critical shell-in-test findings/raw1; no suppression.
- [x] Observe incumbent and component-free command experiment in the SAME native
  DSR invocation with unchanged25s caps. This runtime-command experiment is NOT
  compiled-production generation, full recovery or a RABS/performance pass.
  Incumbent raw124/25.124s with118 partial facts; component-free raw0/12.007s
  with35 facts including all three disk roots and actual load/core count.
  Experimental command SHA36ce67b067bae6e31ab8fb42010cf178aff173a10fccfb0ce42389bdbd9b0471.
- [ ] Require the subsequently compiled daemon's actual command to match that
  experiment and prove all consecutive healthy probes plus canary before any
  public Cargo admission. Then retry the original four independent cache rounds.

**Current qualification checkpoint, November3 at18:32UTC:** source7bfb1352 has
completed its native driver through DSR with the final consumed-timer repair and committed
bb9d9817 disk-ledger change. The first driver stopped before compilation on its
incorrect zero-platform-skip assumption: disk tests discovered50, passed47 and
skipped exactly the three Darwin-only cases on Linux; fmt0. That failed receipt
72dbc06d is retained. The corrected driver records those exact skip identities;
it changes no source, test, compiler profile, deadline or product gate. It then
runs all four full transport suites: PASS162/162, no failures or ignores
(adapter128, delivery26, interrupt5, resume3). Normal-dev RCH client/daemon
build0/464.54s and their actual CLI smokes0; full workspace/all-target
check0/672.92s, strictClippy0/660.27s and fmt0/17.86s. All1694 source/incoming
before/after audits match; native overall0. Report18522B
SHA98873a86344dde45b0732daf2571390b33185ecbea1499d22088f34a1f50af83.
DSR0b17d24a finished SUCCESS and collected both binaries. Peer cfd81d0a contains the exact tested timer bytes.
The corrected driver exports BOTH binaries to DSR.
Shared TRJ entered supported drain at18:02, independently observed draining
with peer build30093284437131371 still holding six of eight slots. No peer
job was cancelled and no new private pool has started. Require drained/used0/
active[] before private admission and restore shared scheduling at the end.
Its peer still held6/8 slots beyond one hour. Supported `workers enable trj`
restored shared scheduling at18:10, ending this bounded window without private
admission. Idle hz4 and vmi1149989 alternatives failed unchanged SBH14%
physical-root threshold (2.92% and4.21% free); no staging, build or pool was
started there. hz4 /tmp is RAM-backed and also refused by SBH; no RAM staging.
Fresh18:11:14 shared status became healthy/used0/active[] without a peer
cancellation. Immediately requested supported drain again; immutable receipt
at18:11:47 and independent18:16 observation both show drained/used0/active[].
Guarded DSR public probe a788d108 is queued behind final producer0b17d24a on
concurrency1. It requires producer full QA0 and reobserves shared idle/drained
before private daemon admission. The public cache probe remains UNRUN and
M6/S7/A012 remain in_progress. Restore shared TRJ after private ownership settles.

**Public execution checkpoint, November3 at16:10UTC:** the ordinary RCH stock
baseline actually compiled on TRJ (Cargo0/38.91s), but its supervising client
returned255/213.7s with `RCH_SCOPED_COMPLETION_UNCONFIRMED`. No public RABS
round ran. Build30093651321290753, wrapper
rchw-782df74f-a591-44cc-8cf6-f642d906673e, was recovered without replaying Cargo;
the supported recovery records terminal cancellation130, not successful delivery.
Its wrapper is acknowledged, source/target ownership released and durable active
list empty. The worker's exact supervisor result0 remains retained. Private
recovery daemon1136604 stopped through the supported command and its PID is
absent. Shared TRJ scheduling was restored through `workers enable trj` at16:10;
shared service1521977 was not restarted. Diagnose the actual completion failure
before another public build; do not replace these losing receipts with a retry.

**Earlier functional checkpoint, November3 at14:36UTC:** actual generated-input
consumer PASS1/1 with the current normal-dev harness and four normal0fb tools:
six delivered programs print the expected42/43, dependency archives replay
across relocated worktrees, changed generator input invalidates the consumer,
and the selected failing build-script negative remains intact. Thirteen real
worker executions complete; the last receipt has exit0, residual0 and released/
resolved true. DSR270f3101 is terminalSUCCESS; report
8ecacb649136cd0819a1195b2d8cc958ab7911c6c43cf7e5d9a308189eef0b27.
This is functional explicit-Linux/physical-compiler proof, not default RCH,
distinct-host authority, a paired speed win or release qualification.

Current highest-value TODO, in execution order:

- [x] Commit the qualified captured-image ownership repair3d0b7840, retained
  ELF interpreter repair7e2246db, and compiler-selection/whole-process repair
  4d4e1db9. Preserve the shared Git index byte-identically; no push or release.
- [x] Compile current normal-dev canonical harness, sourceb3e963b0, DSRf4e29dbb
  terminal0/613s. Compile, scoped strict Clippy and fmt all0; source binding holds.
- [x] Reproduce original plain archive assertion unchanged and take independent
  read-only CAS snapshot. It remains RED0/1/raw101: the rejected action has the
  already-supported committed-DAG class, not an established execution-only leak.
- [ ] Resolve that assertion against the original class contract and legitimate
  gate-fix evidence standard; do not weaken acceptance merely to get green.
- [x] Run the stronger existing committed mixed-archive case unchanged:
  PASS1/1, nine worker executions and six later cache serves with exact bytes.
- [x] Run existing generated-input case unchanged: six actual returned programs,
  mutation, cache reuse, relocation and negative control all pass as above.
- [x] Compile candidate3f7 TCP_NODELAY normal four shipping tools and run full
  workspace/all-target check, strict Clippy and fmt. DSR8e5c6ee5 terminalSUCCESS;
  raw exits all0, report54070de88c7b837aef70d3ea0b967b3329b3db22997f79f2ce51e34da2c513a0.
- [x] Retain TRJ native TLS component DSR32f84979 terminalTIMEOUT5/3677s.
  Zero test bodies ran; compiler processes are absent. No blind compile retry.
- [x] Run full adapter unit and original TLS/delivery/interrupt/resume suites
  on admitted faster capacity after the current RCH job; preserve normal profile.
  Original3f7 now actually ran through DSR70fd7ee1 on TS2:158passed/3failed/
  0ignored across161 tests (adapter126/1, delivery24/2, interrupt5/0, resume3/0).
  Scoped check, strictClippy and fmt all0; DSR terminalFAILED6. Retain the three
  failures: J011 injected-clock/native-wake mismatch; prepared source fixture
  parent not private; scripted failed-compiler peer omits empty stdout range.
- [x] Qualify the clock/fixture repair against all four full suites and FULL
  workspace QA, preserving every original assertion, timeout and privacy gate.
  DSR7b05b9f9 sourceb678f970 finished FAILED6. It adds
  an early-wake regression, private fixture setup plus explicit0770 refusal,
  exact empty stdout framing and unchanged diagnostic/ACK/offline checks.
  Full suites: adapter127/1/0 (completed timer was incorrectly polled again),
  delivery26/0/0, interrupt5/0/0, resume3/0/0. Full check0/493.26s,
  strictClippy0/532.12s, fmt1 solely test-call wrapping. Final7bfb adds Option
  ownership of completed timer futures, repeated predeadline polling and a
  same-poll clock-crossing assertion, plus manual fixture formatting.
  Its native continuation passed all162 test bodies, normal RCH rebuild and
  full workspace QA as above. DSR0b17d24a finished SUCCESS with both artifacts.
- [x] Run original full-SDK TRJ compiler consumer with3f7 shipping tools.
  DSRrabs_tls_nodelay_trj_runtime started14:33:09UTC, original300s Cargo/600s
  helper, full installed SDK and original byte-bound older harness. Prior0fb
  timeout remains independently RED. New result RED0/1/raw101/535.694s,
  DSRfa40bc83 terminalFAILED6/711s. Full source/incoming/binary/harness-after
  audits verify; report has no worker execution receipt, journal lastnull,
  worker stderr8873B SHAea7a45bcdb11132a1aea8fc0d4443843f42db56698b024e59a8dfdb84eeef94d.
  TCP_NODELAY does not close this gap and earns no speed/fix credit. Repeated
  connection-refused hashes occur before the listener becomes ready; later
  standby dispatch and remote admission DO succeed. The canonical trace spends
  repeated requests warming toolchain facts, then times out after admission.
  Do not mistake those initial refusals for a proven coordinator failure.
- [ ] Measure the remaining cold toolchain-fact/upload work on the complete
  installed SDK before selecting another implementation change. No SDK trimming,
  timeout increase, source-key relaxation or synthetic pass.
- [x] Run original current-tree Linux RCH focused tests, sourcee792e4ba:
  worker-cache wiring1/1, source-lock lifecycle1/1, config guards8/8, all raw0.
- [x] Compile current-tree RCH client and daemon: normal dev build0/1458.6s.
  Client1068926072B SHAf2263f549e1885d16d3ab4cfbd90638cb9fef7c043a8ca0e4ce9b0dcb1a5fe79;
  daemon385037392B SHA712f0e29c7fd72b97b66d20fdc1ea76b9c21abf90c8fd14f53a596b6bc50861d.
  Component source/incoming-after audits verify. Actual retained native client
  --version and exec --help both0, empty stderr; no installation or release.
- [x] Complete current-tree full workspace check/strictClippy/fmt.
  DSRrch_current_tree_wiring/a2b75cf1 started13:59:31UTC;
  source is whole main4d4e1db9 plus frozen working bytes,1694 selected files.
  Older459/116e preparations remain UNRUN/superseded; no topology downgrade.
  First attempt TIMEOUT5/3615s during workspace checking; both binaries and
  component audits retained, Clippy/fmt UNRUN. Continuation started15:01:40UTC
  through DSRrch_current_tree_continuation on the same frozen source/home/target,
  original complete driver/limits repeated. Focused1/1+1/1+8/8 pass again,
  both binaries are Cargo-fresh and byte-identical. FULL workspace check0/419.2s,
  strict Clippy101/208.8s on integration router manual_strip, fmt0/17.2s.
  DSR9e32b33f is terminalFAILED; source/incoming-after audits verify. No lint
  suppression or gate waiver. The unchanged baseline UBS also retains the same
  seven critical fixture panic/shell findings; raw1 remains explicit.
- [x] Manually replace that test router's starts_with plus identical prefix
  slicing with strip_prefix; all five topology safety assertions remain.
- [x] Qualify the router fix: repeat original focused10 and all FIVE actual
  CLI topology fixture cases, then FULL check/strictClippy/fmt. DSR97783 launcher
  started15:19UTC, sourcea426260b with exactly one test-file delta frome792;
  manifestc20fdc4c6e87965a4d6a7ed55feccf9402824ffde757ed80f7f41bf61c9e59f2.
  Original e792 archive and router bytes retained. Production source is identical;
  reuse its exact compiled client/daemon with original per-binary provenance.
  Fixture CLI proof is not the actual RABS worker/cache consumer.
  Terminal DSR4b32a491 native raw0: fifteen tests pass, full check0/4.1s,
  strictClippy0/381.4s and fmt0/16.2s. Report747f08540313e951563193e481c4d5ce90afce1fbd0b6cb8c7099848e688ba51.
  Commit ed2865cc changes only that router prefix expression; all original
  assertions remain. Shared Git index SHA remains bafc2682cfc6ef108c0988b89c5ee7257d4a5301f5e589470975b678e912ea09.
- [x] Verify real existing TS2-to-TRJ strict-host-key SSH and authoritative
  worker row (eight real slots). No new credentials or private-key copying.
- [ ] With task-private client/daemon/config/state and real worker tools, run
  ordinary public cargo-rabs --rabs-remote through RCH. Require source receipt,
  actual worker-local RABS activity, correct returned outputs and terminal ACK.
- [x] Restore shared TRJ scheduling after the isolated pool has cleanly settled;
  do not leave it drained when this work stops. Shared TS2 service PID1521977 was
  already running since09:52; at15:44 TRJhealthy/used0/slots8/noactive was drained
  through the supported scoped command, then independently observed drained/0.
  No jobs cancelled or other workers changed. First public run failed before
  compiler startup because its private socket was also configured as shared;
  retain that preparation-only failure. New isolated attempt uses the existing
  separate CLI socket plus worker-config contract and actual shared endpoint
  in daemon-only config. No singleton/slot guard bypass; recover any uncertain
  private ownership before returning TRJ to shared scheduling.
- [x] Reconcile the exact failed stock build without compilation replay; retain
  its cancelled130 completion and original worker result0 separately, as above.
- [ ] Diagnose actual supervisor255 using exact production shell bytes on TRJ;
  first isolate a real small payload with a native DSR probe and syscall trace.
  Change no cleanup authority, process census, clock, timeout or gate to get green.
  Exact-e792 native shell probes2/2 pass,14.47s and35.75s traced; both groups
  independently empty and result receipts0. DSR1e26cae5 remains FAILED7 at
  artifact collection because the diagnostic did not produce its configured
  binary. This is native supervisor proof, not RCH/RABS success. Earlier
  DSRb1ff26ec failed its source guard before any payload; retain both outcomes.
- [x] Qualify bounded failure-only RCH completion details with unchanged exact
  uncertainty marker/status255, ownership retention and cleanup conditions.
  Sourcec5299732, DSRd2f7fa98: all27 native process cases and all3 compiled
  shell parse/quoting cases pass. Normal client/daemon rebuild0/366.61s,
  full check0/606.30s, strictClippy0/603.75s and fmt0/15.59s; source audits match.
  Peer commit be4c0e41 contains the exact qualified script/test bytes, so no
  duplicate commit was created. DSR aggregate remains FAILED/partial despite
  native raw0: the driver exported only rch while its recipe required rchd too.
  Both native tools are retained; final7bfb producer corrects that export.
  UBS candidate and baseline both retain
  the same16 critical fixture/eval findings,24warnings,141info; raw1 is not green.
  This diagnostic change does not fix or reproduce the original stock failure.
- [ ] Correct the public canary's metadata collector before its next run:
  actual Cargo `build.build-dir` can put libitoa metadata below debug/build,
  so enumerate actual returned artifacts and require exactly one matching rmeta.
  Preserve the exact stock/cache byte comparison and declared one-dependency ladder.
  Source review also confirms cargo check intentionally returns diagnostics,
  not compiler intermediates. The local prepared collector now joins the exact
  source-receipt decimal build ID to its acknowledged durable job, then observes
  exactly one rmeta in that worker's private granted pool, including debug/build.
  It compares exact bytes there and claims no local intermediate delivery.
  Syntax-only validation passes; the original remote driver remains unchanged
  and these stronger observations are still UNRUN.
- [ ] Test cold independent targets, independent qualification, warm cache serve,
  changed-input invalidation and ordinary Rustup separately; fallback is not a hit.
- [x] Retain Mac RCH459 DSR0190c286 terminalTIMEOUT5/4620s, no binaries/tests.
  Both known Mac alternatives fail original storage guards; no floor exceptions.
- [ ] Close the S7 DSR archive producer/installer member mismatch, then prove
  private install/doctor/uninstall on actual matching bytes and admitted hosts.
- [x] Run actual production private install and independent verify of the four
  normal3f7 ELF tools plus API1 launcher on TRJ, then five actual-tool smoke
  commands: seven raw exits0. Generationgen-omdwywst; report
  cbe9cb53f5726e2f95539c6952dee1c98f1166ac99c1776b4137f43be929d201.
  No global install, daemon start, named S7 host or release qualification implied.
- [ ] Distinct-host shared authority/cancellation/restart, fifteen-agent storm,
  paired current-RCH/stock performance and sustained rollout remain UNRUN.
- [ ] Keep M6/S7/A012 in_progress until their own acceptance probes complete;
  update this TODO and cited Beads receipts after each terminal result.

**Earlier checkpoint, November3 at12:44UTC:** corrected source0fb4cf2d
has a terminal native DSR pass:455 sandbox tests pass,0 fail,10 original ignored;
each of the four explicitly selected REAL compiler/negative-boundary cases
passes1/1. Scoped check/strict Clippy/fmt all0, source/harness-after audits verify;
reportc9993742bfe8368b28142782b25c0abdcdf672543276e0991d857963d0b57c01,
DSRa3afdca4 terminal0/196s. Its four NORMAL shipping tools compile0/395s,
DSR9868e083 terminal0/412s, reportdea7f9cf84b5ac86db6b7a616afa3d652c42a17f9126ca0fc18775a65fffbfd2.
The original metadata/TLS consumer now passes1/1/raw0/769.238s with those four
tools:20 real worker executions,4 dependency serves, relocation/mutation checks,
exact42/43 answers and the selected failing-build-script negative. No speed win
is claimed from comparing separate runs. The original returned-binary consumer
remains RED0/1/raw101/267.637s: all THREE archive worker executions now complete0
and its first delivered executable prints42, then the unchanged fresh-workspace
assertion rejects an action publication. Only its first of six positive builds
ran. The loader blocker is fixed for those actual remote units; the publication
failure is unresolved. The older retained harness links older dependencies and
uses its original profile. A current-source normal-dev canonical harness is
prepared, UNRUN, adding only the exact failing key/manifest/output to that same
assertion; it does not alter acceptance. Read-only CAS evidence and the existing
stronger committed-archive consumer must adjudicate the publication failure.
Full0fb workspace/all-target check is0/592.689s, strict Clippy0/629.889s and
fmt0/15.207s. DSR1f9d37eb is terminalFAILED6/2300s with runtime raw101; final
source/incoming/binary/harness audits verify. The two-file explicit-ELF fix is
committed on main as7e2246db with the entire shared Git index byte-identical.
UBS retains one reviewed preexisting native-fixture dynamic-executable finding;
no suppression. M6/S7/A012 remain in_progress.

**Mac capacity checkpoint:** native RCH459 normal-release build is admitted and
staging through DSR0190c286 on a private0700 export of the existing physical ZFS
bulk pool, mounted at /Volumes/rabs-mac-native-20261103 with uid501/gid20 retained.
The default storage policy passes with the APFS-home warning visible and about
9.5TB free on the actual build backing store. A real independent-process POSIX
lock probe rejects acquisition while held and succeeds after release. No floor,
percentage guard, SDK contents, build profile, job count or timeout was changed.
Compilation is not yet complete. The original three Linux-only wiring tests
remain UNRUN; a Mac binary cannot qualify them. No global client installation,
fleet deployment, release or GitHub Actions operation occurred.

Current next actions, preserving all original losing receipts and assertions:

- [x] Run all four source0fb real compiler cases and full sandbox library;
  retain source9ff's443/12failed/10ignored adverse result independently.
- [x] Rebuild all four source0fb normal shipping tools with actual Cargo artifact
  and complete source/binary-after binding.
- [x] Run original metadata consumer with source0fb tools;20 worker units and4
  serves pass with the original relocation/mutation/negative checks.
- [x] Run original delivered-binary consumer with source0fb tools; retain its
  new publication failure despite three actual worker successes and output42.
- [x] Finish full0fb workspace strict Clippy/fmt and retrieve terminal DSR state,
  result, source/binary-after audits and worker receipts; keep overall101.
- [ ] Compile current-source canonical harness through DSR after the current
  TS2 job is terminal; normal dev profile/linked dependencies, original cases.
  Started12:46UTC, sourceb3e963b0, version2.1.34-rabscurrentharness.b3e963b0.
  Actual harness compile0/127.449s, integration strict Clippy0/434.322s,
  fmt0/3.313s; source/incoming-after verified, artifact collection/packaging pending.
- [ ] Rerun the unchanged failing archive assertion with exact key/manifest/output
  and an independent read-only CAS snapshot. Establish whether publication violates
  the intended class before changing product code or any acceptance assertion.
  Current normal-dev harness reproduces RED0/1/raw101/261.576s. Three worker
  archives complete0, delivered42 passes, then the identical assertion rejects key
  9b4a10a63147e615fb49370c4e5dbf4a1e276502935607cde2aa5b5b5ac99264.
  Independent native SQLite snapshot808cd0be36ce9703afc4c03320f1d555e4d4930872c854a804922af9c0a0a895
  records rustc-workspace-committed-dag-rlib-v1, both committed producer keys and
  adopted0 for all transitive ancestry. Initial comparison samples0 is expected
  before independent executions. The fresh-only expectation appears stale under
  the existing automatic DAG classes, not an established execution-only leak.
  No acceptance change is made; existing mixed archive replay case is running.
- [x] Existing committed mixed archive consumer PASS1/1/raw0/468.927s with the
  current normal-dev harness and0fb four normal tools:9 actual worker executions,
  3 qualified actions, two later all3-action cache serves (including relocation),
  byte-identical stock/cold/hit archives+diagnostics, exact transitive ancestry,
  independent samples and unchanged worker journal on both warm rounds.
  DSRarchive aggregate remainsFAILED101/DSR6 because the original plain-Rust
  fresh-only assertion is stillRED; no gate change or milestone closure.
- [x] Run the existing generated-input returned-binary consumer unchanged. Its
  generated workspace ancestry intentionally stays execution-only, preserving the
  original no-publication controls while exercising real archive cache hits,
  six delivered programs, changed generator input and the selected failure.
  Started13:12:41UTC viaDSRrabs_current_generated_binary after archive terminal.
  PASS1/1/raw0/588.515s; DSR270f3101 terminalSUCCESS. All six actual delivered
  programs42/43, generated-input invalidation, warm/relocated dependency archive
  replay and selected build-script failure pass.13actual worker executions,
  lastreceipt0/residual0/releasedtrue/resolvedtrue; full source/binary-after
  verified, observererrors0. Report8ecacb649136cd0819a1195b2d8cc958ab7911c6c43cf7e5d9a308189eef0b27.
- [ ] Rerun the ORIGINAL metadata/TLS consumer on TRJ's complete installed SDK
  with documentation and extra targets intact. Current0fb four tools are copied
  byte-identically from their normal shipping producer; actual original older
  harness identity remains explicit. DSRrabs_elf_private_trj_tls started12:56:26UTC,
  unchanged limits/jobs1 and /tmp; source22's original TRJ0/1 timeout is retained.
  Current0fb rerun remainsRED0/1/raw101/528.578s, DSR4e75b9dd terminalFAILED6/657s.
  Original300s Cargo budget expires after first admission, no worker execution
  receipt (journal lastnull); source/incoming/binary/harness-after audits verify.
  Captured-image reuse does not by itself close the complete-SDK transfer gap.
- [ ] Qualify the new8-line actual mTLS TCP_NODELAY candidate3f7c2470. Source
  review finds plaintext TcpPeer already disables Nagle, while actual accepted
  and connected mTLS sockets inherit the default from Asup rev78b64636. Enable
  the existing socket option at both actual endpoints without wire/limit/key
  changes. Cause/performance benefit is UNPROVEN. Native DSRrabs_tls_nodelay_native
  started13:17:31UTC onTRJ: full adapter library plus the three original actual
  TLS/admission/delivery/interrupt/resume suites and scoped check/Clippy/fmt.
  Scripted peers are transport proof only; original compiler consumer is separate.
- [ ] Rebuild all four normal tools and run full workspace check/strictClippy/fmt
  for3f7; then rerun the ORIGINAL full-SDK TRJ consumer without weakening limits.
  DSRrabs_tls_nodelay_shipping started13:25:19UTC onTS2 after generated terminal.
- [ ] Complete normal Mac RCH459 build, inspect actual native binaries and run
  version/help if it succeeds. Do not treat Linux-only tests as Mac passes.
- [ ] Run original Linux wiring/source-lock/config guards on qualified capacity;
  then prove the actual public RCH opt-in route with its matching client.
  Exact source459 staged on TS2,1694 selected members/61 allowed omissions,
  archive10d7cb606835b3cd7e6d5a78f0969aa638f207151763183369af33e578722929.
  Tests are not launched; do not displace the active canonical diagnostic.

**Initial source assessed:** `7ae3f5fe0cf4a4ca533c235e9e1d89dbfd413ff3`.
**CI/release policy, explicitly confirmed by the user November 1:** DSR only.
Never enable or dispatch GitHub Actions. Historical workflow receipts below
remain unqualified history; the earlier optional enablement question is closed.
**Latest actual-worker proof, November 3 at 10:53 UTC:** the ORIGINAL real
Cargo/TLS/cache consumer passes1/1/raw0/925.296s on TS2, DSRc4deb3ac terminal
0/955s. All four normal source22 shipping tools execute20 actual worker units,
serve4 dependency results, and pass workspace relocation, dependency mutation,
exact typed42/43 answers, released receipts/no residuals and the selected
failing-build-script negative. Source/binary-after audits verify. The worker
captures its SDK once and reuses it19times. Report746af3eccf424b00d63b825f29630203a1e22b6ee84d75457933091daea37648.
Scope: the tested TS2 installed SDK/physical compiler, local TLS worker process,
source-identical older be324 harness with explicitly older linked dependencies/
profile. Distinct-host authority, default Rustup, storm/performance, full QA and
release remain unqualified. Source69's four normal shipping tools separately
compile0/683.971s, DSRb75e965a terminal0/713s. Its native controls and required
FULL workspace check/strict Clippy/fmt now PASS:3/3 focused,30/30 canonical,
1466passed/0failed/1ignored library; check0/549.004s,Clippy0/623.992s,fmt0/14.117s.
DSR05b79ef8 terminal0/2776s, final source/harness audits verify;
report23b8bf15ac87afaa9a0c85e42b21fe547144943a51d16853b085552e906175b3.
The bounded four-file ownership fix is committed on main as3d0b7840; all other
1692 shared-index entries are preserved byte-for-byte. UBS candidate and retained
source22 both raw1 with the same3 unchanged FileSig false positives; no suppression.
The returned-binary consumer remains RED on original source22:
0/1/raw101/272.984s, DSRbfeef0d5 terminal6/295s. Three remote codegen
attempts acquire the retained SDK/runtime and fail; the retained last receipt
records exit127. Ordinary Cargo fallback
completes and the first delivered executable runs, then the test correctly
rejects zero completed remote offers. It does not reach its later cache rounds
or qualify the six-build acceptance. Source/binary-after audits verify;
report8d71ec6448d28ea40a6213795e0dc2e86cd94d8fedaf310273dcefa6e0ec18a5.

**Codegen blocker isolated, November3 at11:12UTC:** a native stock-rustc `-vV`
probe reproduces that exact stderr hash84e0fceb88836fb1fc6fa24c7cb2f6ed9b9804eacfef52e5f494404469c69f05:
no procfs means the ELF loader cannot resolve rustc's `$ORIGIN` library search.
Metadata's proc mount succeeds; directly invoking the actual ELF interpreter
also succeeds WITHOUT procfs. A two-file sandbox fix now acquires the compiler's
bounded ELF64 PT_INTERP, requires that exact interpreter in the measured retained
runtime, binds its path and a new launch-contract marker into the runtime key,
and uses it only for Rlib/ClosedMetadata launches. No environment/search path,
proc/entropy restriction or acceptance assertion is relaxed. New native archive
coverage omits LD_LIBRARY_PATH and still rejects assembler reads of host-only
bytes, /proc/self/exe, /proc/version, random UUID and urandom. The original two
archive controls and closed-metadata control remain required. Source9ff2d718,
manifestfee06397ec22685f48f3b644d1cd9526b5b3098f143aab813e8ff74366094e01,
1697present/58allowed omissions fully audited on an independent retained source,
was submitted through DSRrabs_elf_interpreter_tests at11:11:55UTC. Its actual
sandbox harness compiles0/25m46, but the full library is RED443passed/12failed/
10ignored: all12 existing RuntimeFixture owners inherit group-writable temporary
directory permissions and the unchanged production runtime-owner gate refuses.
The four real compiler cases are UNRUN in that failed cut. Corrected source0fb4cf2d
uses explicit0700 only for test-owned runtime roots; the original0770-refusal
assertions and production guard remain. Its manifest is
4afc22f08ab72b8e408797084b5914ecb5d35f7e5dd859499c5c0a846dd65dd4.
DSRrabs_elf_private_fixture_tests onTS2 starts11:53:16UTC after69terminal,
normal dev compile0/1m18 and full sandbox455passed/0failed/10ignored at11:56UTC.
The four selected actual compiler cases have completed and their receipts/scoped
QA are being verified. Normal production rebuild, original worker consumers and
new-source full-workspace QA remain pending; source9ff's adverse receipt stays.
Source458's earlier daemon-test job is terminal5/3712s before any native tests;
its original Cargo PID is absent. No test pass is inferred from compilation.

**Local-cache proof, November 3 at 07:47 UTC:** the original real Cargo
local-cache experiment PASSES on TS2: all five commands0, all11metadata files
byte-equal,8cold commits, two rounds of8verified actions, then8hits+8served and
zero daemon-admitted dependency executions. Source/binary-after checks verify.
DSR49a88c6f attempt3 is terminal0/379s, exact source22 wrapper plus separately
bound older272 daemon; reportc91f8990a6dc69d53c2d8428829caf3def380cb2b5606b6a8ebb0fbb2e6a33e7.
This proves local reuse in the tested explicit-physical-compiler Linux setup,
not default Rustup, a matching current four-tool release, TLS worker execution,
RCH opt-in routing, fleet authority or a sustained performance win. The busy
trj experiment's7/8failure and all preceding losses remain. The current source22
four-tool shipping build timed out5/3628s after one normal Cargo-root binary;
TLS and workspace QA did not run. Supported same-run attempt2 failed before
compilation because its operational driver expected a source audit that had
been checked but not saved before that timeout. Attempt3 started09:15:20UTC
after correcting the checkpoint handling: exact retained source/home/target,
fresh full source audits, ordinary Cargo locking/freshness, unchanged shipping
profile/jobs/deadlines. Attempt3's ordinary Cargo build now completes0/596.71s:
all FOUR source22 shipping tools are bound to actual Cargo artifacts and hashes.
The unchanged TLS case immediately fails0/1 before worker work because TS2
lacks bubblewrap. Ubuntu's bubblewrap prerequisite is now installed, preserving
the existing enforcing AppArmor policy and kernel restriction1; the full
namespace smoke and the original check/TLS worker consumer pass afterward.
Attempt3 subsequently times out5/3616s during workspace checking; its Clippy and
formatting are unrun. The unchanged
TLS case on supported TRJ with byte-identical shipping tools is now also RED:
0/1/raw101/645.60s, terminal DSR6/864s. TLS standby/heartbeats work, but no
execution receipt completes before the original600s operation bound. Live
file/thread observations expose duplicate full toolchain capture: standalone
preparation captures the SDK, then the remote lane recaptures that same retained
SDK (including documentation). A four-file fix now passes the original captured
image through the canonical operation's typed ownership capability; no deadline,
key, isolation, dependency or numeric resource limit changes. Source458a5fa4
native library-test compilation remains slow on TRJ, not yet qualified. Review
found its negative fixture tries to modify read-only captured data; corrected
source69a967f1 explicitly changes only that owned test file's permissions before
mutation and preserves every refusal assertion. Source69 has all four normal
shipping tools compiled0/683.971s (DSRb75e965a terminal0/713s), full immutable
source/binary audits, and an actual new daemon hash
e0358bc3f16f69915b1c850a263bb524c1c9011ad585a3c034af89bbbbf5b455.
Its focused controls PASS3/3, full canonical module PASS30/30, and full daemon
library PASS1466/0failed/1ignored (1467 enumerated,131.90s) at11:27UTC. Native
compilation took22m07s with the normal Asup proc-macros+tls features. Required
full workspace check/strict Clippy/fmt continue in DSRrabs_standalone69_native,
version2.1.34-rabsstandalonenative.69a967f1; they remain unqualified.
M6/S7/A012 remain in progress.

Current execution checklist (extend these items as new concrete gaps appear):

- [x] Prove source22 whole-process supervision against the retained failing
  wrapper in the same native invocation;114 unit/11 integration tests pass.
- [x] Run the original five-command public cache experiment on TS2; all11
  metadata outputs match stock and the final round serves all8 dependencies.
- [x] Preserve the busy-host7/8 failure, different-key diagnostic, host refusals,
  source6538 shipping timeout and current22 shipping/resume failures.
- [x] Correct the unsaved operational checkpoint, pin the original driver and
  retained Cargo artifact source path, and save before every new subprocess.
- [x] Complete the normal four-role source22 shipping build on TS2; bind each
  actual Cargo artifact and executable hash, retaining any new terminal failure.
- [x] Run the unchanged source22 real canonical Cargo/TLS worker/cache case. Preserve
  all qualifying/warm/invalidation outputs, released receipts, no residuals,
  relocated workspace edits and the required failing-build-script negative.
- [x] Diagnose actual source22 shipping TLS timeout and wire the already
  captured standalone compiler image into remote keying/upload ownership.
- [x] Compile corrected source69a967f1 and run its three real filesystem ownership/
  mutation controls, complete canonical-path unit module and daemon library.
  Native compile0/22m07s, focused3/3 and canonical module30/30 pass;
  full library1466passed/0failed/1ignored at11:27UTC. Full workspace QA later0.
- [x] Build all four normal corrected source69 shipping tools with unchanged
  shipping profile and full source/binary-after audits; actual Cargo0/683.971s.
- [x] Finish source69's required workspace check/strict Clippy/formatting (all0).
  Its isolated runtime rerun is superseded, UNRUN, by the normal source0fb tools
  that include the same source69 production fix plus the qualified loader repair.
- [ ] Run the existing Cargo-build consumer that links and EXECUTES returned
  binaries, with the same actual normal tools and original acceptance. First
  actual run is RED0/1, three remote codegen failures with last receipt127 despite successful local
  fallback and one correct delivered executable. Preserve this adverse receipt.
- [x] Retain the returned-binary failure's exact source/binary-after audits,
  worker streams, exit127 receipt and original acceptance assertions.
- [x] Recover the actual stderr and fix codegen; rerun the ORIGINAL returned-binary
  consumer unchanged. Source0fb completes all3 first-round worker executions0;
  delivered program42 passes. Later fresh-workspace publication assertion is RED.
- [x] Match the exit127 receipt's exact stderr digest to the missing rustc-driver
  loader diagnostic and reproduce it with stock rustc in a closed native view.
- [x] Prove explicit interpreter invocation fixes that stock loader diagnostic
  while keeping procfs absent; preserve the three-command diagnostic receipt.
- [x] Compile source9ff sandbox harness and record RED443/12failed/10ignored;
  four real cases UNRUN there. Correct only test-owned root permissions in0fb,
  then full455/0/10 and all4 selected real compiler/negative controls pass.
- [x] Rebuild all four normal tools with the interpreter fix; rerun original
  metadata TLS (PASS) and returned-binary (publication RED), full workspace QA0.
- [ ] Prove the explicit canonical environment through the public CLI across
  separate real SSH/Cargo sessions; do not change key policy to create hits.
- [ ] Probe ordinary Rustup-proxy selection and report its actual behavior.
- [x] Complete full source0fb workspace/all-target check, strict Clippy and
  formatting; all0, independently of the retained runtime raw101.
- [ ] Compile/run RCH wiring459 on admitted capacity: original routing,
  source-lock lifecycle and config-guard tests, then normal client/full QA.
- [ ] Reassess default deployment, distinct-host authority,15-agent storm and
  sustained rollout only after their own real named probes. No local cache or
  TLS result closes these broader acceptance items.

**Continuation, November 2 at 00:44 UTC:** the explicit-daemon dev harness
compiled successfully (497.84s), and its selector and real-process shutdown
controls each pass 1/1. The original three-hour job then times out during
workspace/all-target checking. Frontend exit one and recovered terminal 255
are distinct; supported recovery confirms ACK true, sources released and
process tree retired. Check is incomplete; Clippy/fmt are UNRUN. This is not
a nine-command QA pass. All 1,683 transferred members of the 1,729-file
capsule, the exact prior 46 exclusions, the retained harness and eight
production executable hashes are verified again after termination. Genuine
partial logs are retained in `/Volumes/trj-data/rabs-daemon-selector-timeout-results-20261102`.

- [x] Preserve the 10,800s timeout and all completed rows; retire/recover only
  the exact owned wrapper before another use of its target.
- [x] Compile the explicit selector fixture and execute its two controls.
- [x] Re-audit source/harness/production bytes after that timeout.
- [x] Execute retained production-404 bootstrap, status, doctor and same-state
  restart: five CLI commands zero, doctor 5/5 twice, two clean timed boots,
  term 1 to 2 and fresh incarnation. Local bootstrap proof only.
- [ ] Finish the actual DSR retained-production runtime diagnostic now
  submitted: original overlap prerequisite, full 33-case canonical suite
  only if it passes, then five original overhead/support cases. It explicitly
  records the private workspace timeout; no quality gate is waived or called
  green. Production tools are DSR-compiled 404; the separately compiled dev
  fixture is not an optimized harness. The overhead pair remains scoped 6a.
  First attempt `dabfb43b-88b3-47a1-9aa4-3d8e7ee6fc6c` is terminal raw
  runner one / DSR six before any case: the runner was supplied the RCH
  journal's published digest as SHA-256. The actual file SHA-256 is
  `f809df9d494547eab89418f820eb2a6c9a036c6ba6cac9bd4c6277a4998c245c`,
  independently equal in the retrieved bytes and post-timeout audit. Correct
  only that input and use a fresh output directory; retain the failed attempt.
  Fresh read-only preflight verifies all 21 executable hashes and enumerates
  the expected 33 canonical tests. The corrected DSR retry is submitted;
  enumeration is not test execution, and no runtime pass is claimed yet.
  Corrected retry `695a9441-6a74-449d-848b-6b590b36e674` is now terminal:
  runtime 101 / DSR six. Original overlap is **0/1**, 131.2866s; the daemon
  reports `toolchain capture interrupted` before owned builds complete.
  This does not test the later SDK-cleanup assertion. Full 33-case execution
  is **UNRUN**, as required by the failed prerequisite. Original overhead is
  **4/5**, with C010 p95 **116,266 us** against its unchanged 10,000-us gate.
  Contention is plausible but not established as the cause of either loss;
  no rerun, scheduling change or widened bound is used to replace the reds.
  All 1,729 source members and 21 actual executable hashes match afterward.
  Genuine results are `/Volumes/trj-data/rabs-dsr-retained404-runtime-results-20261102`;
  run SHA-256 `9bfcfe43a4e2d3f228188f5dc6e6ff9fc3172e4a77bdae1a91b911d16ba3ddbd`.
- [ ] After runtime termination, execute the prepared combined-source 5ab
  native run: full daemon/CAS/doctor targets, strict dependency guards,
  metadata, workspace/all-target check, strict Clippy and fmt. Preserve the
  four known budget overages rather than changing limits or hiding edges.
  Submitted through strict one-slot RCH after DSR terminal six and a read-only
  inventory found no process in that exact DSR source root. This is the
  captured 5ab working cut; newer peer changes in the shared checkout are
  preserved and are outside this invocation's qualification.
- [ ] Diagnose actual new failures, re-run their original consumers, then
  re-audit what can be claimed. M6/S7/A012 remain in progress; multi-host
  authority, portable packaging, storm/performance and soak stay unqualified.
- [x] Replace the sole `Cx::for_testing()` actor smoke input with a context
  obtained inside a real `RuntimeBuilder::current_thread()` task. Retain the
  same named test, both immediate `Poll::Ready` checks, both final actor-state
  assertions and every byte outside that one test in the actor source file.
  Remove only the now-unused daemon dev-dependency enabling Asupersync's
  `test-internals`; the normal exact pin, runtime features, numeric budgets
  and production code are unchanged. Scoped fmt/diff checks pass.
  An actual locked metadata probe correctly refuses the stale lockfile.
  Isolated Cargo regeneration removes four optional Asupersync edges and the
  unused `visibility` package, with no version change. Apply exactly that
  321-byte cleanup, retaining every other shared-lock byte. Final lock SHA-256
  is `f38b930e9d5ceb13bddfcf098f13feabafccefee862dcb0cf4dff94723de3a20`.
  Locked/offline metadata then exits zero; its pinned runtime feature set is
  exactly `proc-macros,tls`. This is macOS graph resolution, not Linux build
  or runtime proof. The unrun two-file capsule is superseded by the three-file
  overlay including Cargo's lock update. An early metadata call during source
  extraction refused a missing workspace manifest; it is retained separately
  and does not count as a complete-input Cargo or product result.
  This is test/build enablement, not a measured build speedup or product win.
  - [ ] Compile this three-file overlay under the ordinary runtime feature set;
    confirm actual Cargo artifact features omit `test-internals`.
  - [ ] Run the unchanged named actor test and complete daemon library suite;
    retain exact enumerated denominators and any real failures.
  - [ ] Run workspace/all-target check, strict Clippy and fmt on that source.
    The currently running predecessor 5ab results cannot qualify these edits.
  - [ ] Revisit optimized DSR canonical compilation only on actual normal-
    feature proof. The two original runtime/performance reds stay recorded.

**Prior status, November 1 at 21:48 UTC:** controlled native RABS is working
for real Cargo archive execution/delivery and five shared-service consumers.
Production source 6a79d453 passes six of seven original canonical cases and
all five overhead/support tests; the overlap case fails final SDK cleanup
under its helper's 250ms escalation policy. A paired real-Cargo diagnostic
confirms that policy interrupts SDK removal, while the unchanged service
exits zero and removes the full SDK in 1.27s under the existing 15s budget.
Test-only correction 404f98a5 wires existing graceful teardown, keeps fast
client cancellation and image checks, and adds passing real-process controls.
Its mandatory workspace check/strict Clippy/fmt pass; dev full-SDK overlap
fails earlier during capture at 121s, so optimized consumer verification
remains pending. DSR/native QA passes 304 checks, cache 94/94 including both
real Rust consumers, relocated roots 16/16, actual diagnostic build and syntax.
Its default full suite stays UNRUN behind the unchanged root-volume guard.
The optimized overlap + 32-case canonical + five-test overhead DSR invocation
is terminal: native timeout five / frontend six after 21,628s, at its original
six-hour limit. Production tool and wrapper graphs finish zero; the canonical
harness graph does not finish, and every runtime case stays UNRUN. All 1,729
source files and all four completed production executable hashes are verified;
the executables are retained separately. This is not a runtime test verdict.
Four verified runtime-file repairs and the reconciled shutdown helper/controls
are applied to the shared checkout. Its complete 1,755-file working cut is
captured and audited on the dispatcher. That shared attempt is stopped with
terminal 137/ACK true after a runner error forced unnecessary full-debug
dependency rebuilding; it produced no new harness or runtime result. The
runner is corrected, and the explicit-daemon fixture now compiles through
strict one-slot RCH against ordinary debug settings. Its controls/checks, then
the retained-production DSR consumer, are pending. Shared source has since
advanced; CAS's test-only dependency demotion and the already tested TOML
dependency guards are integrated there too. A fresh combined-source native
pass remains required. No peer is cancelled or slot limit increased.
An actual complete native diagnostic bundle also installs and upgrades. Its
current installer exposed a real umask-0002 defect: newly written manifest
0664 was rejected by its unchanged verifier. The writer now sets 0600;
before/after real-tool probes and all 100 installer tests pass at the fixed
source. The installed 6a daemon boots, answers actual socket status, shuts down
cleanly, then advances term 1 to 2 with a fresh incarnation on the same state.
These are native component checks, not portable release or distinct-host proof.
Shared Beads now contains the complete execution history and M6 is in_progress.
M6 remains open;
fleet/QUIC, full package, dependency budgets and broader failures below remain
unqualified. Earlier source-specific observations below are historical
receipts, not statements of the current cut's outcome.
**Completed merged baseline (terminal 101, owner ACK true):**
`e7a94e7c622c11bfa6bcd85c39b6a18c6e8cf40c`.
**Compiled runtime source (17-command verification terminal 101; DSR terminal 6):**
b5b43b3e735b43dfbed3559c46e89cc3f6e16a41
fixes the newly exposed owned-cancellation
settlement, submodule-test constant-borrow warning and worker bootstrap's
inherited-ignored-SIGINT cancellation; the e7 run stays frozen. The last repair
passes its standalone real-process Python suites and rebuilt Rust embedding.
The complete daemon and TLS targets pass; broader native consumers finish with
the explicit retained failures below. The optimized original archive case fails
0/1 in 330.02s: the first canonical Cargo command exceeds its unchanged 300s
bound before a worker execution completes. This path is not working yet.
The portable no-Python verifier fixture also binds the same concrete /bin/sh
as its existing launcher, avoiding an ambient Bash-dependent PATH shim. Its
original thirteen mutation checks and production verifier remain unchanged;
rebuilt native acceptance passes 1/1 with every original mutation assertion.
Three additional positive RCH daemon journal fixtures explicitly create
private canonical files; their production refusal guard is unchanged and their
rebuilt native acceptance passes within all seven API scan cases.
**Private manifest-only follow-up, native validation complete (budget remains red):**
`8e7815b060d2f669ff4154fc127628ef8aa9574a` moves CAS's fixture-only filetime
dependency to dev-dependencies. Existing production timestamps already use
held-file standard-library setters, and all filetime references are cfg(test).
The original budget and every test stay unchanged. Actual Cargo metadata
reports seven normal runtime edges and filetime only as a dev dependency.
Normal production checking, all 408 CAS tests (zero ignored), workspace/all-target
checking, strict Clippy and formatting pass. Original budget probe remains
three passed / one failed for four other crates; overall 101 is preserved.
Final source audit matches all transferred files with the exact prior exclusions,
and supported recovery confirms terminal ACK true. Four genuine result files
are hash-verified under rabs-filetime-8e7815b0-20261101/custody.json. Targeted
UBS also passes (zero critical / zero warnings / twelve info); its skipped Cargo
phases are distinct from the completed native commands above. The b5
source clone, tag, compilation inputs and claimed evidence are unchanged.
**Frozen source with completed full verification (retained red gates):**
`1d081ac45e14048347aea812e97ae59d07e76d00`.
**Previous native cohort (owned cancellation; completed results retained):**
`478a886660d3f92146909e30f159c46e8ba6fe2a`.
**Prior broad native invocation (terminated, results retained):**
`177acee016ee49cb208328e98a05dd020a1f8652`.
**Current runner correction:** `2bad030630d7967c4bc931201222d393fa5bfd40`;
at that correction only the two Python orchestration files differ from source 177.
725bbfd2 corrects the Rustix conversion error found by the actual workspace
check: `Pid::as_raw` is associated, while the pinned 1.1.5 method is
`as_raw_pid`. Its scoped wrapper/all-target check passes in 41.76s;
the full workspace/all-target check exits 0 in 5,773.280s (Cargo reports
96m02s), strict Clippy exits 0 in 2,899.601s and formatting exits 0 in
47.663s. The outer job exits 0 and supported recovery confirms terminal
acknowledgment before source reuse.
177acee0 reserves the existing 8,193-byte proc-stat read buffer up front. It
preserves every liveness check and the original 8,192-byte acceptance limit;
a new boundary case accepts exactly that limit and refuses one extra byte or
the wrong PID. Formatting passes. UBS retains one original shell-fixture
finding, 63 warnings and 52 info, without suppression. There is no measured
latency improvement yet. Source-8d wrapper-release overhead fails below;
its confirmed dev-graph wrapper does not establish shipping qualification.
The full native invocation is admitted at 177acee0: its wrapper/all-target
preflight exits 0 in 98.834s and protocol library passes 499/499, 5.01s libtest
(68.249s command). Adapter units subsequently finish 125/128 in 43.26s
(2,172.514s including compilation), and wrapper units finish 110/112 in 2.90s
(57.283s command). Actual NODELAY/TTL and exact proc-stat byte/PID bounds pass.
The adapter retains two process-group cleanup deadline failures and the J011
injected-clock failure. Both wrapper failures panic inside Rustix's getpgid
conversion because a valid Linux group-zero result cannot become its nonzero
Pid type. A read-only host inventory observes 1,794 group-zero processes among
2,221, not an invented input. This invalidates the typed-query optimization;
there is no speedup claim. The broad job continues to the remaining consumers.
ffd60644 uses bounded PID-checked procfs membership instead and makes timer
wakeups subordinate to the injected transport clock's actual deadline. Its new
early-wake negative preserves exact deadline authority; the original J011 test
and all original timing bounds remain. Local formatting passes. Scoped UBS
retains the original constant `sh -c 'exit 0'` fixture finding, 184 warnings and
68 info, without suppression; that exit 1 is not a scanner pass.
6149261d additionally keeps an immediately elapsed replacement timer wakeable;
its formatting and scoped scanner pass (zero critical, 120 warnings, 21 info).
Its manifest edit only corrects a stale comment, with no dependency change.
The native daemon library finishes 1,326/1,328 in 244.16s. Its two original
planning-process cleanup tests fail at the unchanged 500ms closure proof.
The actual continuation target passes 10/10, 2.80s, and TLS execution target
passes 26/26, 34.30s. Remaining native targets are still running.
TLS interruption then passes 5/5, 8.58s; TLS resume passes 3/3, 8.90s. The
sandbox library passes 458/458 executed, zero ignored, in 100.48s, with only
the declared separate privileged mount case filtered. Worker units finish
337/340 in 898.79s: the same three original real-Cargo persistence/selection
reuse cases fail. Their assertions and metadata-seed refusal policy remain.
The metadata protocol target starts thirteen cases, records six passes and six
failures, then stalls in the remaining case's unbounded fixture accept. Native
thread inspection finds two server threads waiting for a connection, while
the test's existing ten-second stream timeouts do not bound listener.accept.
Only this exact owned invocation is cancelled after its PID/start/cwd/source
match; E504 cancellation is followed by supported recovery, terminal 255 and
ACK true. No final 13-case summary exists. Later declared targets are UNRUN.
An independent post-component audit verifies all 1,199 Rust/TOML/lock files
against the frozen 177 clone, digest
21aba8fe0593a4ee7ed433d3cd82aea5ce283ef9f2c128adcaafd03d814008c8.
This is a post-run audit, not a prelaunch attestation. After terminal ACK the
same Cargo-selected sandbox harness also passes the separate privileged case:
1/1 in 0.13s, command 0.487s, in a new private mount namespace. Its before/after
SHA-256 is 78a5e4434646274537851e9ecd84214960554ff0e71b4113173286f629616a75;
the real bind mount is refused and the parent namespace remains unchanged.
This is 177 component proof, not qualification of the current candidate.
77de3a25 changes their shared process observer to reuse one initially
8,193-byte String across the complete scan and parse its first three fields
without collecting every unrelated field. The reader still consumes every
byte and grows if needed; no PID, field, state, deadline or cleanup assertion
is excluded. Formatting passes; UBS retains two original configured-executable
and process-tree-fixture findings, 177 warnings and 46 info, exit 1 without
suppression. This shared-observer maintenance has no native acceptance yet.
The wrapper's separate procfs membership filter loses in the actual 77 native
invocation: the complete observer takes 0.291299s versus 1.220341s for the
filtered observer, then completion exceeds the unchanged two-second deadline.
Wrapper result is 111/112; the live-member negative passes. Withdraw that
filter at 478a8866, retaining the original full bounded observer, both terminal
sweeps, complete identities, group-zero coverage and all existing bounds.
No replacement dependency is added. Formatting and locked offline metadata
pass; scoped UBS exits 1 with one original constant-shell fixture finding,
62 warnings and 53 info, without suppression. This is not a scanner pass.
3e491a34, included in 478, separately bounds metadata fixture acceptance by its
original ten-second IO budget and restores blocking accepted streams. Every
original protocol assertion remains. Formatting and scoped UBS exit 0 (zero
critical, 164 warnings, 24 info); native protocol verification remains pending.
The old optimized invocation admits at 21:22:59 UTC as build
30088853255618982. After the actual wrapper group-zero panic above, cancel
only this obsolete owner. Cancellation RPC reports E504; supported recovery
then acknowledges terminal 255. The CLI exits 1. Read-only process inventory
finds no remaining writer for its target before any reuse is considered.
Its tool build is interrupted; archive, full-suite and overhead bodies remain
UNRUN. This is not a runtime product failure or a shipping qualification.
These runs use clean frozen clones with strict RCH
and 20-GiB preflight. The optimized run declares the original focused archive
case first, all 30 canonical cases only if that probe passes, then the unchanged
shipping overhead gate; an unrun conditional suite is never counted green.
After the 725 job's acknowledged exit 0, its clean static clone fast-forwards
to 177acee0. Full workspace/all-target check, strict Clippy and formatting at
177 are submitted separately with fresh 20-GiB scratch/tmp preflights. After
the actual native failures above, that obsolete static job is cancelled before
admission: exit 130, zero released slots, null admission and supported recovery
terminal acknowledgment. No 725 pass is inherited by either source change.
Only after acknowledgment does the clean quality clone fast-forward to
ffd60644. Its replacement job declares both unchanged disk preflights, the
complete wrapper unit target, full workspace/all-target check, strict Clippy
and formatting. Two invalid CLI combinations fail before submission (2 and 1);
the plain strict RCH job queues. No compiler or test runs in those CLI errors.
After final wakeup review, cancel this still-unadmitted predecessor too:
130, zero slots released, null admission, recovery ACK true. The next 614
quality job admits as 30088853255618988 but source namespace initialization
refuses an unfinished overlapping owner before compilation. CLI 103 and
terminal daemon exit 1 are retained; supported recovery acknowledges 1.
Its result directory and test bodies never exist. The 614 optimized selection
under rchw-29df727f-4c70-4140-a4a9-51685aa27eea disconnects before a reply;
recovery and exact-identity cancellation retain uncertainty. Do not replay,
manually clear its journal/claims or count a product failure. Preserve that
clone and declared target rather than assigning it to another job.
A fresh independent 77 checkout on the data volume uses command-scoped private
canonical/alias roots through RCH's supported configuration. Its source
is distinct from every active claim; no ownership fence or global config is
modified. A preceding default-root invocation refuses before admission (103)
because that checkout is outside /Users/jemanuel/projects. Its actual storage
guard passes with 824,131,923,968 bytes free, 13.733%. The controller APFS probe
instead fails with 197,134,176,256 bytes free but only 4.933% against 8.061%;
no APFS checkout or build is created. The first data-volume clone attempt
refuses ownership before checkout; retry grants only command-scoped trust to
the known integration repository and its Git directory, with no global edits.
The new job declares 16 commands: unchanged scratch/tmp disk guards, complete
wrapper and adapter units, full workspace/all-target check, strict Clippy,
formatting, complete daemon library, four TLS/continuation targets, real-Cargo
worktrees, feature/direction/budget gates, sandbox library, worker library and
Linux process-tree integration. The original privileged mount case remains
separate. Before Cargo, verify all 1,199 Rust/TOML/lock files against the clean
Git inventory digest f95c905479b6997b681ce978c2d7549661d1593c4fbb17230dbb305657ce02fe,
plus the runner hash. The compact independent inventory avoids placing a full
path list in the selection request. New job submission is not a test pass.
That first isolated job admits as 30088853255618994 but stops in the installed
RCH scoped launcher before the Python body creates a result directory. Initial
SSH outcome is 255; supported recovery acknowledges 102 for missing required
results. A short invocation of a separately retained, hash-checked 5,018-byte
script repeats the same pre-body failure as 30088853255618995 and recovers
102 ACK true. This falsifies command size as the established cause; neither
invocation compiles Rust or adds a test denominator. Its script remains at
`job-current-77de3a25/run.py`, SHA-256
95817f76d3f9deb3f9349476f288b1d9138df2d7517de5f5edd3d934ff99c0a0,
mode 0400 under a new private XFS root, with custody metadata. The later job's
overall build bucket is the original broad-run 10,800s, not a changed RABS
deadline; all product thresholds remain unchanged.
The installed client reports source ff152a046086 (October 15). Its exact source
requires a complete unrelated-thread census before opening the payload gate;
current source already repairs this in 7918a20e/d4fec37a. A same-invocation
read-only control on the busy worker observes the original full `ps -e -L`
timeout at its unchanged 1s bound, 81,920 partial bytes. The leader census
finishes in 0.508845s, 69,316 bytes, 2,236 rows. Load is 66.80 with 5,113 tasks.
This provides a concrete explanation consistent with the pre-body failures;
confirmation through the repaired client remains pending. It is not a RABS
test failure or full performance qualification. Three original native shell
protocol regressions at source 77 pass in 36.266s (36.958s command): live-child
admission without an unrelated census, a required complete observation after
an interrupted post-kill census, and retained uncertainty after admitted census
loss. They use explicit census fault injection with real process identities and
kernel cleanup, without compiling Rust. They do not qualify the installed client
or the pending RABS repairs. Retain all old/new cleanup requirements.
No existing Mac RCH build artifact is present, GitHub lists zero workflow
artifacts, and the repository's Actions permission reports enabled=false.
The queued RABS workflow has no jobs. The existing CSS dispatcher provides a
current client without changing this repository-wide setting; the earlier
optional CI question is closed by the user's explicit DSR-only instruction.
Actions remains disabled; CI and release builds must use DSR.
CSS runs client ca7f1744, containing the unrelated-census admission repair,
and has one configured trj slot. Both new native runs use that slot and one
Cargo job without changing global settings. CSS only holds the immutable
58.6MB source archive: compilation runs on guarded trj XFS, not CSS's low-space
root. The first 77 run correctly refuses before Cargo: only 1,191/1,199 source
files arrive. CSS's global target_*/ pattern drops six target_cache Rust files,
and its .claude exclusion drops two tracked public template TOMLs. A private
capsule config root-anchors /target_*/ and retains reviewed public Git .claude
files; all other exclusions remain. No user/global config changes. The source
digest/count gates remain unchanged. The complete-input 77 run verifies all
1,199 files before Cargo, compiles, and produces the 111/112 wrapper loss above.
Only that obsolete known-red owner is cancelled; supported recovery returns
255 ACK true. Adapter compilation is interrupted; later targets are UNRUN.
The 478 replacement starts at 22:59:52 UTC with all 1,199 files verified before
Cargo, digest 4e6e4f44cfe5190ed443c146550c68ed74402040c82930ddc0f3bee4377902b7.
Its retained script has SHA-256
88fc32d17a0d051a8cd41e7307e0165a45f2b14c8ff7f5e916a4aebf081d0cba.
All three original 20-GiB guards pass. Nineteen declared serial commands cover
protocol, wrapper, metadata protocol, adapter, daemon, TLS/continuation,
real-Cargo worktrees, feature/direction/budget gates, sandbox, worker,
process-tree integration, full workspace/all-target check, strict Clippy and
formatting. Runtime uses the acknowledged native warm target; static checks
use the acknowledged quality target. Neither cache is qualification evidence.
The corrected production-overhead runner's exact bytes are verified too.
Protocol library completes 499/499, zero ignored, in 10.05s (155.296s command).
Wrapper units then pass 112/112, zero ignored, in 8.89s (194.025s command),
including complete native group completion, group-zero, exact byte/PID bounds
and the successful-signal/live-member negative. Metadata protocol completes
10/13, zero ignored, in 32.47s (79.741s command): blocked stderr receives a
deadline diagnostic rather than the required prefix; reported-exposure and
uncertain-tail fixture loops each include a wrapper that never connects. The
new ten-second accept fence makes these failures terminal instead of hanging.
Every original protocol assertion and deadline remains. A bounded syscall
diagnostic against the same wrapper bytes confirms expiry before prefix
delivery; it is not a timing qualification or a suppressed failure. Adapter
units finish 125/129 in 59.46s (199.177s command). Original J011, native
deadline wakeups and NODELAY/TTL pass; both original process-group timing
failures remain, shutdown misses its unchanged 100ms bound at 141ms, and the
new early-wake regression catches a completed Sleep being polled twice.
d6273c0e retires each completed timer before scheduling a fresh clock check;
the exact injected deadline still alone decides expiry. Its negative test
keeps every original assertion, checks a wake was scheduled and repeats early
polls to catch completed-future reuse. Native verification remains pending.
The blocked-prefix trace retains the same wrapper SHA-256
5eb81a6ff4fa242b10a9a07fbbea7eff415d0cbc19db905e3ba07c1d9cd5e707:
consent is sent at 1793488216.055010; the fixture only begins its 2,097,295-byte
send at 1793488216.412302. It spends about 357ms of the original 500ms budget
formatting before sending. No prefix reaches stderr before expiry. The new
fixture prepares those exact wire bytes before wrapper startup, preserving
the 500ms deadline, partial-prefix/closed-pipe assertions, no ACK and no second
compiler. It now excludes fixture-generation time and still gates the real
wire/parser/stderr exchange; it does not qualify producer end-to-end latency.
Before/after lane outcomes must be retained, including all remaining failures.
The same actual native wrapper, given precomputed wire bytes by explicit Unix
socket/compiler-marker fixtures, passes both cached and published-remote
diagnostics: exits 1 in 0.541275s/0.540294s, leaves exactly 65,536 partial x
bytes, sends zero ACK bytes and never runs the compiler. These are two scoped
diagnostic lanes, not the complete Rust target or real Cargo proof. They retain
both outputs/events under `metadata-diagnostic-478a8866/prepared-*` on worker XFS.
Two failed fixture joins additionally retain actual subprocess status, marker
and stderr diagnostics. Formatting and scoped UBS exit 0 (zero critical,
286 warnings, 40 info), with no suppression. No native pass is inherited.
The broad 478 daemon library passes all 1,328 cases, zero ignored, in 163.38s
(542.528s command), including both original planning-process cleanup negatives.
This current component pass does not establish a same-invocation performance
win or repair causality for the separate adapter timing failures. All four
TLS/continuation targets then pass: 10/10 in 2.40s, execution 26/26 in 36.50s,
interruption 5/5 in 5.05s and resume 3/3 in 4.92s; combined command exits 0
in 318.853s including compilation. Real-Cargo worktree preparation and remaining
consumers continue against frozen bytes. The complete source/input
snapshot for d627 is verified independently; its nine-command follow-up is
prepared but never launched. Before submission, the two still-failing native
cleanup cases expose another concrete policy defect: reap_residuals escalates
after ten complete scans, treating scan time as zero, rather than after its
original 100ms half-grace. 1d081ac4 measures elapsed time for escalation while
retaining the original 21 complete polls plus final census and ten-millisecond
poll sleeps. A signal still cannot authorize settlement; only an empty complete
census returns zero. The new real-process regression delays each actual full
census by 120ms, requires native KILL, a later independent empty observation,
reaping and the original two-second bound. Its native acceptance is pending.
Formatting passes. UBS retains the two original configured-executable and
deliberate shell-tree-fixture findings, 184 warnings and 46 info, exit 1 without
suppression; it is not a scanner pass. The new complete 19-command cohort is
prepared at 1d081ac4, not submitted yet. Finish the current real-Cargo consumer,
then retire only its obsolete owned invocation through supported cancellation
and terminal acknowledgment before cache reuse. Preserve its remaining phases
as UNRUN; the successor declares their full original breadth, including the
worker reuse and dependency-budget gates. No test threshold or sample is lowered.
The 478 real-Cargo consumer completes before cancellation: worktrees 11/11
(seven real Cargo, four support), 352.88s; live protocol 8/8, 0.91s; wrapper
units repeat 112/112, 6.24s. Its runner exits 0 in 658.353s and confirms all
prepared hashes unchanged. Feature and direction targets pass 5/5 each;
budget remains 3/4 with the original five excesses. Three tiny timing pairs
include two losses and one win, informational only. Exact selected dev wrapper,
daemon and worktree harness are retained by verified XFS CoW in
`preserved-worktrees-478a8866/custody.json` before target reuse. The wrapper hash
is 5eb81a6ff4fa242b10a9a07fbbea7eff415d0cbc19db905e3ba07c1d9cd5e707;
daemon c1f3b93b8d28d5e3497b92933fce5bbc32eddf0483b3dff531b92b13376b09c0.
Cancellation of that exact owner succeeds. The CLI exits 255; supported
recovery reports 143 ACK true and retains the daemon's earlier 130 separately.
Sandbox compilation races cancellation and begins partial native execution,
then is interrupted without a final denominator. Worker, process-tree and
three static commands are UNRUN. No Cargo/rustc writer remains before reuse.
The complete 1d invocation admits at 23:38:24 UTC as build 30080135327647930 /
`rchw-256bca46-5774-44c4-8a42-889d4cb45cd9`. All 1,199 Rust/TOML/lock files
match c0b89885bce8bf97d5e6bbf9d3943da4b7036490d0b2f36123e7a932dbbc6728
before Cargo; all three unchanged 20-GiB guards pass. Script SHA-256 is
3a771fee1c817a741b537df876e2d2f1dda5e25ac99f08259a74eefddbfbea59.
Actual compiled results: protocol 499/499, 2.58s (9.462s command); wrapper
112/112, 4.90s (10.675s); metadata protocol 13/13, 6.51s (8.830s); adapter
130/130, 8.88s (14.594s), all zero ignored. Both old cleanup timing cases,
the slow-complete-census regression, completed-Sleep regression, original
J011/native wakeups and shutdown bounds pass. The original blocked-prefix
case now reaches the intended pipe behavior in both lanes; the two earlier
no-connect failures do not reproduce, but their cause is not established by
these source changes. This is native component qualification, not a formal
same-invocation performance win. Daemon then passes 1,328/1,328, zero ignored,
in 336.38s (478.253s command). All four TLS/continuation targets pass again:
10/10 in 2.03s, execution 26/26 in 8.21s, interruption 5/5 in 1.55s and resume
3/3 in 1.57s, combined command 404.603s. The corrected real-Cargo runner passes
worktrees 11/11 (seven actual Cargo, four support), 345.32s, live protocol 8/8,
3.84s, and repeats wrapper 112/112; full runner exits 0 in 402.043s. Prepared
dev wrapper, daemon and harness hashes remain unchanged and verified copies are
retained under preserved-worktrees-1d081ac4. Tiny same-invocation timing pairs
include losses; no performance acceptance follows. Feature and direction pass
5/5 each. Budget remains 3/4 with all five original excesses unchanged. Sandbox
passes 458/458 executed, zero ignored, one separate privileged case filtered,
47.50s (135.058s command). Worker units retain exactly the three original real
Cargo reuse failures: 337/340, 207.67s (442.882s command). The fourteen-case
Linux process-tree target finishes 6/14, zero ignored, with no observed SKIP
markers, in 322.09s (360.386s command). All eight failures report private-parent
fixture failures in host-budget creation and runtime retention, before their
original compiler/output assertions. Production refusals remain correct. A follow-up
requests explicit 0700 modes for its real temporary directories; no assertion,
toolchain input or refusal is changed. Formatting passes; compilation and runtime
acceptance of that follow-up are pending. Its scoped UBS exits 1 with the two
retained configured-executable/deliberate shell-tree findings, 566 warnings and
204 info, without suppression. The slow-census fixture is also strengthened to
250ms per complete observation; its original two-second limit remains unchanged
and native execution is pending. Full static, shipping profiles, original archive
and fleet acceptance remain pending. All nineteen declared commands then finish:
full workspace/all-target check exits 0 in 1,064.900s; strict workspace/all-target
Clippy with warnings denied exits 0 in 264.688s; formatting exits 0 in 7.295s.
The first failing gate keeps the full invocation red, exit 101. The CLI also
exits 101; supported recovery confirms completed 101 and terminal acknowledgment
before any successor source/target use. No cancellation is used. Transcript:
`/Volumes/trj-data/rabs-execute-20261031-final-1d081ac4.log`.
The separately preserved current sandbox harness also executes the privileged
mount case 1/1, zero ignored, 0.02s (0.071s command), after a fresh physical-XFS
20-GiB guard passes. It rejects a real bind-mounted source member inside its
own private mount namespace. SHA-256 stays
78a5e4434646274537851e9ecd84214960554ff0e71b4113173286f629616a75 before
and after; the parent mount namespace is unchanged. This independent retained
executable does not touch the active compilation target, so no cache reuse or
cancellation is needed to run it during the static check. Receipt:
`/scratch/rabs-native-a11a6788-20261030/privileged-1d081ac4-20261101/run.json`.
The fixture follow-up is committed as be88af69. Upstream dceec4f3 merges cleanly
at fde87dfb, preserving the frozen active source and original shared checkout;
Beads import reports unchanged JSONL and the active dependency graph has zero
cycles. Reviewed RABS changes cover fresh workspace queue ownership, cancellation
of private target I/O, durable-delivery reconnect and bounded offline pinned
submodule capture. RCH recovery/admin ownership changes and their published
validation limits remain part of the merge; those upstream reports are not
current merged-source execution evidence. Formatting passes after integration.
Review catches a missing parent-helper import in the nested fixture module;
e7a94e7c fixes it before submission. The fde archive and script remain retained
and unsubmitted, superseded. Formatting and fixture-scoped UBS pass after the
import correction (zero critical, 382 warnings, 162 info; no suppression).
The next e7 immutable archive contains 1,729 regular files, SHA-256
5726597f534c03d36ed0c7e58fecd2dcfc8672e8dc67f07bd2d95cd3f8462f1a.
Its 1,199 Rust/TOML/lock-file aggregate is
cf685185e131c51bd412cd00fdb8612af305eacaf7c1765b88d142fe1461d941.
The prepared 23-command successor places all fourteen Linux cases and the full
adapter target first, retains every original broad RABS target and red gate,
adds the other five RABS libraries and complete RCH common/daemon/CLI unit
targets, then runs mandatory full workspace check, strict Clippy and formatting.
It also checks all 1,683 nonexcluded archive files before Cargo, using an
immutable complete manifest; only the same 46 metadata/example paths may be
absent. It admits at 00:42:32 UTC as build 30080135327647937 /
`rchw-da8a4ad3-339c-4af2-87ff-15c516944cc0`, after terminal acknowledgment of
both preceding invocations. Before Cargo, all 1,683 nonexcluded archive files
match content and length; zero differ and exactly the 46 declared exclusions
are absent. All 1,199 Rust/TOML/lock files match their aggregate, and all three
unchanged 20-GiB guards pass. The fourteen-case Linux target compiles first.
No new test pass follows from admission or source verification. Transcript:
`/Volumes/trj-data/rabs-execute-20261101-merged-e7a94e7c.log`.
The repaired Linux target then passes 14/14, zero ignored, filtered or observed
SKIP markers, 833.63s (860.953s including compilation). Every one of its eight
earlier privacy-setup failures now reaches and passes its original namespace,
jobserver, real-compiler, generated/shared input, stock-byte parity or toolchain
ownership assertions. Production privacy refusals remain unchanged. The full
adapter target then passes 130/130, zero ignored or filtered, 46.20s (97.358s
command). The strengthened 250ms census falsifier, original cleanup timing
cases, injected-clock exact boundaries and native timer/socket consumers all
pass. Host contention and profile differences prevent a performance claim.
The same merged source also passes protocol 499/499, 3.08s (15.910s command),
wrapper 112/112, 5.03s (8.535s), and metadata protocol 13/13, 6.30s (8.182s),
all zero ignored or filtered. The daemon target and remaining declared commands
continue; no full-cohort or merged-source static pass is claimed yet.
The merged daemon target finishes 1,342/1,343, zero ignored/filtered, 80.50s
(149.620s command). The one failure is the original newly merged
`cancelling_one_same_key_workspace_waiter_cannot_cancel_or_join_another`:
`try_launch` returns StaleDeferred after its own reaper has removed the cancelled
dormant flight. Its no-worker-probe and independent-second-request assertions
remain unchanged. A follow-up binds launch/finish authority to the originating
supervisor's retained budget slot, then recognizes only its own reaped,
never-started cancelled flight as CancelledBeforeStart. Present replacement
generations, foreign supervisors and consumed capabilities still refuse. A new
regression covers open/closed foreign supervisors, live and cancelled demand,
continued owner completion, no readiness probe and exactly-once cancellation.
Native acceptance of this draft is pending; no failure is reclassified as a pass.
The same compilation reports `const_item_mutation` at Git-submodule test line
1583. The follow-up gives the original MAX_ARCHIVE_MEMBERS value a local mutable
counter, preserving its full-limit refusal assertion and every production bound.
Formatting is checked separately; full check, strict Clippy and targeted/full
daemon/TLS re-execution must qualify the eventual combined follow-up after the
current owner acknowledges termination. The healthy remainder of e7 continues.
The unchanged cancellation case also reproduces alone against the retained e7
daemon harness: 0/1, zero ignored, libtest 0.00s (0.404s command), exit 101 with
the identical StaleDeferred error. Harness SHA-256
eced9933325abfbe2aa6c3eefc029c28fd8ecf29fb2fbdc67ce2c8f6ffef90ff
matches before/after. This is a deterministic library-integration baseline,
not a remote compiler/fleet probe. Receipt and preserved executable:
`/scratch/rabs-native-a11a6788-20261030/cancellation-baseline-e7a94e7c-20261101`.
The combined follow-up formats cleanly. Its scoped UBS completes with exit 1,
retaining two reviewed existing constructs (controlled prlimit execution and a
test-only sleep process), 339 warnings and 104 info, without suppression. It
remains uncompiled pending the current owner's terminal acknowledgment.
All four e7 TLS/continuation targets pass: 10/10 in 2.05s, execution 26/26 in
9.09s, interruption 5/5 in 1.94s and resume 3/3 in 1.61s, zero ignored or
filtered, combined command 49.163s. Real-Cargo worktrees pass 11/11 (seven actual
Cargo, four support), 394.85s, live protocol 8/8, 0.63s, and repeat wrapper units
112/112; the complete corrected runner exits 0 in 445.977s with every selected
binary hash unchanged. Tiny same-invocation timing pairs include two losses;
these remain informational. Feature and direction pass 5/5 each; budget remains
3/4 with the five original overages. Sandbox passes 458/458 executed, zero
ignored and one separately privileged case filtered, 22.57s (43.420s command).
Worker retains the same three target-reuse failures, 337/340, zero ignored,
63.32s (85.974s command). The other five RABS libraries complete successfully:
action 49/49 (0.01s), CAS 407/407 executed (727.08s) with its one positive
physical reflink case separately ignored, key 439/439 (1.47s), replay 45/45
(0.70s), scheduler 87/87 (0.02s). Their combined command exits 0 in 1,538.451s.
All except the explicitly separate CAS case have zero ignored or filtered.
The original CAS crash-state differential completes before its library summary;
the separate physical-XFS positive case below also passes. The RCH component
targets and full all-target workspace checks continue; no current whole-cohort
or strict-Clippy pass is claimed.
The RCH common library then finishes 2,496 passed, one failed, eight ignored,
zero filtered, 271.83s (415.077s command). The sole failure is
`toolchain::worker_cache::tests::worker_bootstrap_isolates_python_without_changing_cargo_inputs`:
the embedded lifetime suite times out after its original five seconds when it
sends SIGINT. The adapter explicitly owns TERM/HUP during setup but inherits
Python's INT disposition. The exact compiled Rust case reproduces 0/1, zero
ignored, 2,504 filtered, 30.54s (31.407s command) when INT is inherited ignored.
Its 65,681,280-byte native harness is retained independently, SHA-256
50ff2053c0e06971bcbcc2dd00a0150f95ba1224c35ad02bb0e1f390bdea985a,
with the original physical-XFS guard 0 and unchanged before/after hashes:
`/scratch/rabs-native-a11a6788-20261030/bootstrap-baseline-e7a94e7c-20261101/run.json`.
The draft owns every existing SETUP_SIGNALS member during setup and restores
the exact original dispositions before Cargo exec. No timeout, cleanup refusal,
process ownership, fallback or one-exec gate changes. Two new native regressions
require cancellation of an ignored-INT parent's owned preparer/descendant with
no Cargo, then restoration of ignored INT for the successful Cargo exec. Against
the exact old embedded adapter, these are one pass/one timeout error, exit 1.
Against the exact draft, all three Python suites pass: bootstrap 9/9 (12.609s),
lifetime 16/16 (13.634s), cleanup 9/9 (11.111s), zero skipped, while INT is
explicitly inherited ignored. This is real process/pipe/lock/signal evidence
with fixture preparation/Cargo; it is not real compiler/cache/fleet proof or a
rebuilt Rust pass. All source hashes match before/after, physical-XFS guard 0;
receipt: `/scratch/rabs-native-a11a6788-20261030/bootstrap-draft-20261101/run.json`.
Scoped Python UBS completes exit 1: seven reviewed loader/test-process findings,
three warnings, 83 info, no suppression. Rebuilt original Rust bootstrap case,
full RCH common, daemon and CLI must qualify the final combined follow-up.
The RCH daemon completes 1,913/1,923, zero ignored or filtered, 304.21s
(845.360s command), retaining ten failures. Three original API history cases
write group-writable positive fixtures under umask 002, then correctly hit the
production exact-inode/owner/link/mode/bytes refusal. The independently retained
105,570,592-byte Cargo-selected daemon harness, SHA-256
d45e870e1fe9773547338519f873a3fd4546a5ad511f8c6d408da758a763def3,
reproduces all three unchanged cases: 0/3 at umask 002, 3/3 at umask 077,
zero ignored. The original physical-XFS guard passes and both executable hashes
remain unchanged. Receipt:
`/scratch/rabs-native-a11a6788-20261030/journal-baseline-e7a94e7c-20261101/run.json`.
The draft uses create_new and mode 0600 only for the canonical positive lease
fixtures, retaining every original assertion and all deliberately malformed or
aliased witnesses. The production guard is not edited. Its separate real
`journal_reap_requires_the_exact_unchanged_regular_snapshot` case passes in the
e7 common library, including writable-file, replacement, hardlink, symlink and
FIFO refusals. Rebuilt API cases under the original umask remain pending.
The other seven daemon failures demand a complete process-CWD census. Exact
production CWD helpers return typed unknown (2) for PID 1 as the worker user,
and known idle (0) for the same PID under a read-only sudo control. No process
is skipped, signalled or cleaned; no fixture assertion is weakened and root
inspection is not reported as an unprivileged cleanup pass. The native daemon
failures remain visible. Read-only witnesses are cwd-observation.json and
cwd-privilege-control.json beside the journal baseline. CLI compilation and
the full workspace/all-target check, strict Clippy and formatting continue.
After all five draft source edits, cargo fmt --check and diff whitespace pass.
The four-file combined UBS completes 1 with nine reviewed existing loader,
original-Cargo/test-execution findings, 342 warnings, 187 info; the separate API
fixture scan completes 0, zero critical, 1,628 warnings and 537 info. No rule,
acceptance flag or exclusion is changed; these are not a clean broad scan.
The CLI finishes 3,917 passed, 28 failed, two ignored, zero filtered, 284.01s
(970.896s command). The complete failure inventory remains an open consumer
qualification gap. An independently retained CLI harness, 149,984,504 bytes,
SHA-256 f64a7691191f30e6088b2831370e1572d9ed1dead2a8b20bb60059905cc444ac,
reproduces two exact original cases 0/1 each, zero ignored, 3,946 filtered:
the portable verifier (0.53s) and empty-legacy-cancellation assertion (0.44s).
Physical-XFS guard 0 and both before/after hashes match. Receipt:
`/scratch/rabs-native-a11a6788-20261030/cli-baseline-e7a94e7c-20261101/run.json`.
The portable fixture's resolve(sh) selects /home/ubuntu/.local/bin/sh, whose
env-Bash interpreter is absent from the intentionally minimal tool PATH. Its
checksum tools are genuine executable implementations; the shim, not a digest
failure, causes exit 127. The draft selects /bin/sh, the exact concrete shell
already used by run_source_verifier. No interpreter is added to the private
PATH, Python remains absent, and every positive/mutated source assertion stays.
Its formatting check passes; scoped UBS completes 0, zero critical, 515 warnings
and 564 info. The six-file draft still needs native compilation and full checks.
The separate legacy test expects its cancellation marker to disappear, while
the existing production contract explicitly requires a permanent matching fence
(source_claim_registry.sh:109-124, 612-616, 749-755, 806-815). No production guard
or acceptance assertion is changed for that discrepancy; retain its red receipt
and require a reviewed contract/negative-control split before any gate correction.
The other CLI failures include journal permission/identity refusals, source-pair
ownership, retry/recovery controls, setup deadlines and target-location evidence.
These are recorded individually below, not guessed away as host-only failures.
The full workspace/all-target check is running after all native baseline targets.
Both ignored CLI storage probes are also executed separately using the preserved
e7 harness on physical XFS: real whole-clone isolation 1/1, zero ignored, 0.21s
(0.395s command), and 2,048 fsync-backed rustdoc publications 1/1, zero ignored,
109.95s (110.087s command). Both have 3,946 filtered cases, the original 20-GiB
guard passes, and the executable SHA-256 matches before/after. The clone gate
rejects copy fallback and checks private writes/truncation/mode changes. The
publication case uses production staging/publication with a fixture observed
remote exit; neither test establishes compiler acceleration, real-worker or
fleet qualification. Receipt:
`/scratch/rabs-native-a11a6788-20261030/rch-storage-e7a94e7c-20261101/run.json`.
The common library's eight ignored cases use global mock transport state;
they remain unrun and are not real-worker evidence. No ignored case is silently
included in the broad-suite denominators.
The entire e7 23-command baseline is now terminal, CLI 101. Workspace/all-target
check passes 0 in 1,349.138s (Cargo 22m28s); strict workspace/all-target Clippy
finishes 101 in 544.633s, solely the recorded const_item_mutation, without an
allowance or suppression. Formatting passes 0 in 7.656s. Supported recovery
reports completed 101 and terminal ACK true for the exact original wrapper
rchw-da8a4ad3-339c-4af2-87ff-15c516944cc0 / build 30080135327647937, before any
native/quality target reuse. Every earlier runtime failure remains retained.
The six reviewed source edits are committed privately as b5b43b3e. They were
uncompiled at freeze; the actual repaired-source results follow. The commit
remains unpublished. Its 59,248,640-byte archive SHA-256 is
e3708206ba7ed54077b447ed2342a8be579243f7fd8f040b6bc012b89a19d015;
the 320,517-byte all-source manifest SHA-256 is
2b8492891b65385d3adf3728e87851537083055db2e9275bb8fb31d45d8b91d4.
All 1,729 regular tracked files, 46 original declared transfer exclusions and
1,199 Rust/TOML/lock files are retained; Rust aggregate is
5a9fb7cae124dc8151acf62ebc1b6ca463336362b20bf2bbbfc8af1e122eac0c.
The separate 17-command follow-up preserves every original test bound, runs
the unchanged failing controls before mandatory compiler checks and full
consumers, and strengthens source custody with before/after regular-file,
executable-bit and content audits. Its immutable script is 7,138 bytes, SHA-256
3168394e04b484f3c8ce0662fe8f4546b0abc7533101c7f89d08e145b16bc1ad.
The CSS source capsule is separately audited against that aggregate; the TRJ
script/manifest are UID-bound and mode 0400. Dispatch is requested only after
the exact e7 terminal acknowledgment. It is admitted under build
30080135327647953 / rchw-27f40934-e087-4c5c-b4a0-a4520773b43f. Before Cargo,
1,683 tracked files match, with only the same 46 declared exclusions absent;
zero content, type or executable-bit differences. All three original 20-GiB
guards pass. The unchanged original cancellation case passes 1/1, all shared
work cases 19/19, the compiled Rust bootstrap embedding 1/1 (three Python suites,
34 cases), API scan cases 7/7 and portable no-Python source verifier 1/1.
Full workspace/all-target check passes 0 in 274.234s, strict Clippy passes 0 in
262.093s and formatting passes 0 in 7.349s. Complete daemon units pass 1,344/1,344,
zero ignored, 63.65s; actual continuation/TLS targets pass 10/10, 26/26, 5/5 and
3/3. Real Cargo worktrees pass 11/11 (223.59s), live protocol 8/8 (0.56s) and
wrapper 112/112 (4.79s), zero ignored, within the corrected 268.881s runner.
Its tiny-fixture stock/served pairs are 168.287/188.690ms and 144.372/264.194ms:
both are losses, informational only, with no performance claim. Full RCH common
passes 2,497/2,497 executed, eight explicitly ignored mock-transport cases,
249.64s libtest / 249.969s command. Full RCH daemon finishes 1,916 passed / seven
failed, zero ignored, 307.33s libtest / 308.227s command. The three canonical
journal fixture repairs pass in the complete suite; all seven unprivileged
CWD-inspection failures remain red, with no census omission or root-suite pass.
Full CLI finishes 3,917 passed / 28 failed / two ignored, 659.56s libtest /
660.456s command. The portable verifier repair passes in the complete suite;
the additional failure is source_lock_lifecycle_supervised_claim_release_and_caller_loss,
whose supervisor exits before acquisition with retained ownership and status 9.
An independent same-invocation comparison of the preserved old/current harnesses
finds the identical failure at e7 (0/1, 0.619s command) and b5 passing (1/1,
0.917s). Both hashes stay unchanged. This establishes inconsistent outcomes,
not a cause or a new repair; retain the failing complete-suite receipt.
All 17 commands complete, CLI 101. Final source audit again matches 1,683/1,729
regular tracked files with exactly the same 46 exclusions absent and zero
content/type/executable-bit differences. Supported recovery confirms completed
101 and terminal ACK true for build 30080135327647953 before source reuse.
The whole invocation is red. Static success does not qualify the
original optimized archive consumer, shipping, performance or fleet operation.
Follow-up log: /Volumes/trj-data/rabs-execute-20261101-followup-b5b43b3e.log.
DSR has a separate private, nonpublishable diagnostic-native recipe at
`/Volumes/trj-data/rabs-dsr-diagnostic-20261101/config`. Its clean user-owned
source clone `/Users/jemanuel/projects/rabs_dsr_execution_b5_20261101` and private
annotated tag `v2.1.34-rabsdiag.b5b43b3e` bind the exact b5 commit. Strict dry-run
passes 0 on native TRJ with concurrency one and publishable=false. Fresh DSR
health passes with all original 20-GiB root/home/build/temp/target floors; the
physical XFS build root also passes SBH. The earlier NFS source-ownership refusal
and missing-directory health receipt remain preserved. Only dispatcher source,
state and cache use user-owned APFS; compilation remains physical TRJ. The
existing registered RCH recipe and global configuration are unchanged. The
private recipe records `rustup which cargo` and preserves the full pinned August
31 SDK. It declares every compiler invocation directly to DSR, captures the
actual Cargo JSON with the existing strict collector, retains matching tools by
verified physical-XFS CoW, then runs the unchanged original archive case through
direct Cargo test. The earlier opaque-runner recipe was preparation only and
was replaced before any build; the actual direct-Cargo recipe passes DSR dry-run,
DSR's read-only native-target selection, shell syntax and Python syntax checks.
None of those planning checks is a compiler/runtime pass. At that preparation
checkpoint no DSR build had started; the actual invocation follows. No new
public tag, release or artifact publication occurs.
The private native-TRJ recipe also sets the installed shim's documented
RCH_SHIM_LOCAL_IDE=1 so DSR executes its selected native compiler without
submitting a nested RCH build. This is confined to the DSR worker environment;
one compiler job, all DSR/SBH floors, strict source/toolchain attestation and
the original test limits remain. No Mac compiler or global setting changes.
Update: the actual DSR build is submitted at 03:38:42 UTC after the current
canary's supported terminal acknowledgment. Exact source synchronization to one
TRJ host succeeds. Optimized compilation and the original archive test remain
pending. Private recipe SHA-256 is
41aeb275846b18fb23160138d226ef2866438b012b3f5425858da0951a50dea0;
logs are native-build.json/native-build.stderr in the private DSR directory.
The first explicit Cargo build (optimized wrapper, worker and Cargo supervisor)
finishes successfully in 80m40s; the conditional pipeline advances to daemon /
canonical-harness preparation. This is compiler proof only. The original
archive runtime gate and final DSR source/toolchain/artifact checks are pending.
The e7 dev pair and worktree harness are retained by verified XFS CoW under
`preserved-worktrees-e7a94e7c/custody.json`. Wrapper SHA-256 is
5eb81a6ff4fa242b10a9a07fbbea7eff415d0cbc19db905e3ba07c1d9cd5e707;
daemon 9ead04cb79ec23d4938df5a4888163087eafc3cb8fc21d79fe9c3b80882a8657;
harness b3288d6bef452f486cad48b87a67112294df215b92f532a09b0a58ed3d335087.
These preserve component evidence, including the known cancellation failure;
they are not shipping qualification. The current Cargo-selected sandbox harness
is retained independently and runs the privileged bind-mount rejection case
1/1, zero ignored, 0.03s (0.105s command) in its private mount namespace. Its
78a5e4434646274537851e9ecd84214960554ff0e71b4113173286f629616a75 hash stays
unchanged before/after, as does the parent mount namespace; the original
physical-XFS 20-GiB guard passes. Receipt:
`/scratch/rabs-native-a11a6788-20261030/privileged-e7a94e7c-20261101/run.json`.
The Cargo-selected CAS harness is independently retained by physical-XFS CoW
while the main crash-matrix tests continue. Its separately ignored positive
reflink case passes 1/1, zero ignored, 407 filtered, 0.04s (1.595s command),
after the original 20-GiB disk guard passes. The original assertions require a
real reflink, reject copy fallback, and verify independent inode, bytes, mode
and mtime. Original and retained harness hashes match before/after:
dcb8325fbb4709dcfd78ff4a22f3a383ffebea2bd5ac388dbdc8724eb67ba0ea,
107,281,120 bytes. Receipt and preserved fixture:
`/scratch/rabs-native-a11a6788-20261030/reflink-e7a94e7c-20261101/run.json`.
This separate physical-filesystem pass does not finish the main CAS library run.
The original real-rabs-key canary at 1d completes with five actual Cargo exits 0,
fresh stock plus four fresh wrapped targets. All eleven metadata files match
stock in every wrapped round. Cold execution commits eight dependency results;
the next two rounds each execute and verify eight; the final round reports eight
hits, eight served and zero dependency executions. Every round also has four
shadow decisions. Both original 20-GiB guards pass, the default serving budget
and earned verification policy remain unchanged, and both binary hashes match
before/after. Raw times are stock 6.009s, cold 31.469s, verification 8.334s/8.151s,
served 4.679s. This dev-profile, local unsandboxed lane establishes real current
repository reuse and byte parity, not shipping, general workspace or performance
qualification. CLI 0; supported recovery completed 0, terminal ACK true for
build 30080135327647935 / `rchw-d75dd0a1-b9d5-4750-affc-ba7370df40c7`.
Local receipt: `/Volumes/trj-data/rabs-key-canary-1d081ac4-20261101/run.json`.
The same original five-command repository canary is now executed with the final
b5 dev pair, four fresh wrapped targets and a fresh stock target. All five Cargo
commands exit 0; all eleven metadata files match stock in every wrapped round.
Cold: eight executed/eight committed. Each verification round: eight executed /
eight verified. Final round: eight hits/eight served/zero dependency executions,
four shadows. Original serving budget, earned verification policy and both
20-GiB guards remain; 1,199 source hashes and before/after binary hashes verify.
Times: stock 10.178s, cold 122.384s, verification 110.082s/15.650s, served 5.785s.
This is real repository functional reuse in the dev/local unsandboxed lane;
the cold/verification costs remain visible and no performance qualification follows.
Its immutable 6,898-byte script SHA-256 is
12617871ac5852e87247a0d9aee5bcf8ec334dfa5173d8bfff705916507459d8;
only source/path/hash constants differ from the original 1d probe.
The outer RCH invocation correctly fails collection with exit 102 because the
dispatcher declared rabs-key-canary-b5b43b3e-outer while the script wrote
rabs-key-real-canary-b5b43b3e. Supported recovery acknowledges the exact owner
rchw-c7b4ee4e-1f8f-48ba-9985-516798c923f7 / build 30080135327647956, retaining
terminal 102. It does not replay or turn that invocation green. The genuine
sixteen result files are separately copied and verified before/after, 49,343
bytes; no empty substitute or altered receipt is used. Local archive:
`/Volumes/trj-data/rabs-key-canary-b5b43b3e-20261101/run.json`, SHA-256
050a84ffa8d25a34079a23bfbc5470ebec3d83b421f7bd277e52b5f11b66653d.
The original collection failure and custody record remain alongside this pass.
Cold and first-verification latency are material unresolved costs: this exact
invocation takes 122.384s/110.082s versus 10.178s stock. Do not cherry-pick the
5.785s served round into a speedup qualification or attribute the difference
from earlier cohorts to a code regression without a controlled comparison.
The broad changed-source UBS scan returns partial 2 because its AST output
exceeds 16 MiB. Repeating the same fifty files individually, without changing
rules, exclusions or acceptance flags, completes every scanner: 34 file scans
exit 0 and sixteen exit 1, with 98 critical findings, 23,504 warnings and 12,172
info in aggregate. Critical contexts include deliberate native shell fixtures,
resolved tool/fixture executable paths, public filesystem identity and exit-code
comparisons, and the local SSH fixture proxy's explicit operator-selected root.
The scanner findings remain unsuppressed; this is not a scanner pass or a claim
that its complete warning inventory is cleared. Raw per-file logs and exits are
retained under `/Volumes/trj-data/rabs-merged-e7a94e7c-ubs-bounded-20261101`.
An independent read-only audit during the frozen run also checks all 1,725 Git
archive files: 1,679 match content and length, zero differ, and 46 are absent
under the unchanged exclusions (40 Beads files, five .ntm files and the dashboard
environment example). No other source, helper or fixture omission is observed.
This is read-time full-archive evidence, not a prelaunch attestation; the
1,199-file Rust/TOML/lock digest remains the actual pre-Cargo gate. Receipt:
`/scratch/rabs-native-a11a6788-20261030/source-audit-1d081ac4/audit.json`.
Do not inherit any old pass or close a milestone.
Invocation is build 30080135327647922 /
`rchw-d8e3a2e5-436b-4040-bf51-701e563d5461`; transcript is
`/Volumes/trj-data/rabs-execute-20261031-current-478a8866.log`. The source gate's
earlier refused 77 transcript, complete-input 77 loss and all cancelled 177
streams are retained separately.
The registered mminiold is native arm64 with the exact 908501772 compiler, but
its existing guards refuse all checked build volumes: internal APFS 33.63GB,
6.803%; external APFS 46.75GB, 8.712%; USB NVMe 1.983TB, 12.389%, all below
the unchanged 14% floor. Its configured data-volume automount does not expose
the requested path. No build, cleanup, policy change or provisioning follows.
An alternate static host, vmi1153651, has three free scheduler slots and the
exact 90850177249efe0321573c569aec5d12b257f8d6 compiler. Its SBH preflight
nevertheless exits 1: 40,653,905,920 bytes free, 4.892% against the unchanged
14% threshold. No build is launched there, no queued trj job is cancelled,
and no storage/capacity policy is changed to manufacture admission.
A separate clean 177 wrapper clone submits the complete wrapper unit target
with one Cargo job, one test thread and one requested RCH slot, requesting a
worker-verified source-content receipt. It never reaches admission. Its
first launch is rejected by CLI argument validation because clean-overlay and
source-content-receipt are mutually exclusive; that exit 2 runs no compiler or
test. The corrected invocation queues behind older multi-slot jobs. Source
review confirms the deliberate queue hold that drains workers for starving
multi-slot jobs; spare capacity does not authorize bypassing that hold. Cancel
only this redundant probe after matching its live lease, PID, cwd and exact
source/test command. Supported cancellation releases zero slots; recovery
acknowledges terminal 130 with null admission. No source receipt or test result
is established, and the original combined native run retains the full target.
Read-only source review also rules out the old one-byte-driver hypothesis:
both the worker FrameReader and coordinator read_record already read bounded
4,096-byte chunks and yield after 32 reads. The adapter's older comment alone
does not justify another buffering change. The actual source and build paths
are local Btrfs and XFS, respectively; they are not NFS paths.
The cancelled 177 optimized job declares the earlier overhead runner, but its
overhead body never executes; there is no gate result for that source.
The next runner candidate rebuilds the normal wrapper after preparing the
harness, requires its exact original production hash, verifies the daemon and
harness stayed unchanged, then invokes the Cargo-selected harness directly.
Cargo cannot silently restore the dev graph during execution. The original
Rust test, five warmups, 60 samples and 10ms gate are unchanged. All 36 Linux
runner regressions pass in 80.265s, explicitly with Cargo doubles, not Rust
runtime proof. Python 3.9 grammar and whitespace checks pass. Scoped UBS retains
seven findings, 11 warnings and 121 info: intentional argv-based subprocesses
and public filesystem signatures, without shell execution or suppression.
The corrected runner is retained separately on worker XFS at
`runner-2bad0306/test_rabs_live.py`, SHA-256
`c8c57b81656c14267df10c825b94c0d98ec200eae09824d238e628d27c573dfe`.
Its Git blob and retained copy agree; `custody.json` records both runner source
2bad and binary source 177. The later group-zero failure invalidates 177 as a
shipping candidate. Preserve this retained runner as evidence, but qualify the
repaired implementation with the same corrected runner bytes. The uncertain
614 selection is not permission to reuse its clone or target. Bind each new
independent invocation's actual source, binaries, complete workload and outcome.
The current evidence checkpoint parses all 2,218 unique Beads records, with
2,186 closed, seven in progress and 25 open. Its four changed owners contain
comments and the M6/S7 moves to in-progress; none is closed. Cycles including
closed items are zero. UBS on Markdown/JSONL exits 3 because it supports neither
format and checks nothing; that is not a scanner pass or a reason to enable
its no-scan override. Python source findings are reviewed separately above.

**Latest completed native component and local Cargo qualification:**
`ab0f22e1e0fa5b61f333148dbd08c7b619484166`. Wrapper units pass 109/109,
metadata socket/protocol cases 13/13, live protocol 8/8, daemon library including
native toolchain CoW 1,309/1,309, and real-Cargo worktrees 11/11 (seven Cargo,
four support). Workspace/all-target check, strict Clippy and formatting all
pass on ts1: 500.160s, 547.704s and 10.655s. These jobs both end 0.
At 16a95337, all 441 sandbox cases, worker CoW 2/2 and CAS H017 real reflink
1/1 also execute successfully. The dependency-direction probe passes 5/5;
the unchanged budget probe remains red (3/4, five excesses). The three worker
source-edit acceptance failures remain open. No full-system pass follows.
**Earlier maintenance candidate (actual compiler failure retained):**
`58f32a6ab02525fad6a32b52a08f065bf3c3e3c9`.
717566a1 explicitly sets TCP_NODELAY before both sides' authenticated TLS
handshake, using the pinned Asupersync socket API. A real-socket test checks
the default and configured kernel option and unchanged TTL on accepted and
connected sockets. The test is not yet executed; no transfer speedup is claimed.
58f32a6a addresses observed wrapper cleanup timeouts by querying kernel process
groups before opening unrelated procfs files. Every positive member and thread
still has its complete original identity/state checked in two independent
sweeps, with the same unreaped PID fence, two-second deadline and 262,144-entry
bound. Unknown kernel membership still refuses cleanup. The complete old
observer remains a same-invocation native identity/timing oracle; the original
live-member negative remains. This uses the existing Rustix dependency's
process feature, with no additional dependency or lock change. Its
[getpgid API](https://docs.rs/rustix/latest/rustix/process/fn.getpgid.html)
is a membership query, not completion authority. Formatting and locked offline
metadata pass; UBS retains one original constant-shell fixture finding, 56
warnings and 48 info, without suppression. These are maintenance candidates,
not native or fleet qualification yet. The workspace/all-target check at 58f
ends 101 after 2,369.779s on the incorrect PID conversion. The following Clippy
is stopped on this known broken source; its cancellation RPC times out E504,
then supported recovery acknowledges terminal 143. Formatting was unrun.
No daemon restart, manual journal clearing or peer cancellation follows. The native
job is admitted at 17:35 UTC but loses SSH completion before its result
directory exists; supported recovery of build 30088853255618836 /
`rchw-306dda39-5bb2-4608-9689-384de4a30568` acknowledges terminal 102. No test
body is established by that launch. Only after acknowledgment, its clean
native execution clone advances to 4ea997bb for a fresh combined run.
The same-invocation TCP control in
`/Volumes/trj-data/rabs-execute-20261031-tcp-nodelay-control.jsonl` preserves
64 records, 256 bytes per record, window four and identical payload hashes
per arm, alternating order across four pairs. NODELAY-off/on milliseconds
are 41.668/6.812, 11.073/5.949, 8.912/6.147 and 18.639/13.861. This is a small,
variable plain-TCP loopback control, without TLS or a compiler; it establishes
neither the cold-transfer cause nor a RABS performance win.

**Newer integrated source, not yet compiler/native qualified:**
`4ea997bb1089a3f4d8c8ef8b149cb102c9cd6959` merges upstream through
`d036f2a8b34caa5e4bde717b1b90a63f1ffec12d`. It adds leased ELF runtime images,
private bounded metadata prefetch and completed-workspace metadata delivery,
plus upstream SSH ownership/disable repairs. The original canonical archive
assertions are strengthened to cover workspace metadata too. Reviewed the
runtime ownership, independent verification, negotiated private-byte receiver,
terminal-manifest selection and sticky exposure-failure paths; no native pass
is inherited from the frozen 58f jobs. Upstream reports 26 runtime-cohort cases
and eight isolated protocol/preview cases, but explicitly leaves full worker,
coordinator and actual Cargo validation unrun after OOM/ENOSPC. Those are
peer-reported component results only. Merge has no conflicts or manifest/lock
change. Scoped UBS scans 25 Rust files: 12 critical, 5,495 warnings, 1,724 info.
Critical findings cover three public filesystem-stamp comparisons, one
integer-PID shell fixture and eight executable-path selections; they are
retained without suppression, not a scanner-green claim. Beads import is
current and cycles including closed items remain zero. The 4ea native launch
also loses SSH before creating its result directory; recovery acknowledges
terminal 102, not a test result. Its 725 successor never starts: cancellation
reports 130 and zero released slots, then recovery acknowledges 130 before
source reuse. The fresh 177 native invocation includes all protocol, adapter,
wrapper, daemon, sandbox and worker libraries; TLS/continuation, metadata
protocol and real worker process/Cargo cases; feature/direction/budget probes;
and complete Cargo worktrees. It retains every command's result, including
expected old worker/budget reds, rather than stopping at a failing test.
A scoped compile preflight now precedes the expensive full runs; a compiler
failure retains the command manifest and leaves the remaining commands unrun.
Fresh exit-0 SBH checks confirm
719,765,680,128 scratch bytes and 104,401,612,800 tmp bytes free, above 20 GiB.

**Last completed static/TLS repair:** `2432bae3e2c9b9b0801eae110b1a612e055b82eb`.
Merged upstream projection reuse and sealed-result continuation at 9e5c7020.
That native run passes daemon 1,312/1,312, continuation receiver 10/10,
sandbox 448/448 plus the separate private-mount case, TLS interrupt 5/5 and
TLS resume 3/3. TLS execution is 24/26; worker library has six failures,
including the original three target-reuse failures. Check passes; strict
Clippy rejects the oversized continuation enum; formatting passes. The
999187c3 repair boxes its owned continuation, gives two source-cache fixtures
their required 0700 parents, retires the old writer before corruption/reopen,
and serves the failure fixture's zero-byte stdout range before stderr. It
changes no original byte-integrity, no-execution, output or exit assertion.
The 999187c3 run passes daemon 1,312, continuation ten, sandbox 448 plus
private mount one, TLS interrupt five and resume three. Worker is 331 passed,
three failed: the three new cache failures now pass, while the original three
codegen target-reuse failures remain. Its TLS test compilation catches a
missing PermissionsExt import in this repair; that is corrected at 2432bae3.
The actual 2432bae3 TLS execution suite passes 26/26 in 6.39s, command 33.325s,
outer RCH 0. Workspace check, strict Clippy and formatting all pass at 2432bae3
in 137.928s, 142.531s and 7.319s. Its matching dev-profile worktrees run passes
109 wrapper units and 10/11 worktrees (six real Cargo cases, four support).
The tracked-OUT_DIR negative fails: zero execute decisions instead of one,
with two LIVE_DEP_REFUSED_ENV decisions. Every original assertion remains;
4be42338 adds the complete decision records to that failure message and its
focused actual-Cargo rerun passes 1/1 (ten filtered), 51.57s. It changes no
production behavior, so the previous failure remains an intermittent concern.
The subsequent 4be42338 full worktrees run passes 109 wrapper units and 7/11
worktrees: two explicit compiler-group quiescence deadline failures, one large
package case that never gets past toolchain warming, and a cold-serving case
whose sysroot probe expires. No bound is increased. That run loses SSH
completion after its actual libtest summary; supported recovery acknowledges
255 (daemon had recorded 130), not a passing outer job. Its raw body failures
remain evidence. The separate 4be static launch loses SSH before its result
directory exists and recovers acknowledged 102; no compiler check is claimed.
The optimized original archive case
fails 0/1, 29 filtered, 321.64s: Cargo reaches its unchanged 300s deadline
during cold toolchain upload. A hash-bound read-only observation of this run's
own worker sees 34,513 staged files / 2,436,496,841 bytes before expiry and
null request high-water. This is an observed transfer/preparation bottleneck,
not evidence that toolchain bytes may be omitted. The preceding two 2432bae3
launches passed duplicate --nocapture flags and ran no test bodies; those
libtest setup failures are retained, then corrected in fresh result directories.

**Split-profile wiring candidate:** `8d028adb59b356135e767755cba20963c1ab9302`.
The existing live-test runner now prepares the real daemon-release daemon and
wrapper-release wrapper/test harness for the unchanged overhead test. CI's
previous generic-release invocation is replaced with that exact runner.
All 32 Linux orchestration tests pass (42.378s), including rejection of a
nonshipping profile, a foreign harness, a mutated wrapper, and a failed second
build. These use explicit Cargo doubles; they are not native RABS proof.
Workflow YAML parses. Scoped UBS retains seven findings on intentional local
argv-based Cargo subprocesses and public filesystem-stamp comparisons; there
is no shell execution or secret comparison and no suppression is added.
Later review of its actual Cargo JSON exposes another qualification gap:
the initial wrapper build enables Rustix fs, while test preparation enables
fs plus net and rebuilds the wrapper at the same path. The runner then selects
that dev-graph wrapper. A shipping profile alone does not prove the normal
production wrapper. Preserve the runtime failure, but withdraw the stronger
shipping-pair claim; the correction above must execute independently.
The actual source-8d run compiles the normal production daemon-release graph in
103m09s, wrapper-release wrapper in 1m35s and the actual test harness. Preparation
takes 6,409.816s and the test command 8.278s, total 6,418.263s. Its original five
warmups, 60 samples and 10ms p95 bound remain. Runtime is four support cases
passed, one latency gate failed: **p95 116,913us**, original bound 10,000us,
libtest 4.76s. The 606,968-byte test-graph wrapper is below 2 MiB; that is
this artifact's size proof, not shipping-size, latency or release qualification.
Its SHA-256 is
`702f5768329c04461f83238c9abc6375c4c42259b40e81861a7435eddd31d3a2`.
The explicit fake-rustc control measures wrapper/daemon overhead, not compiler
acceleration. SSH loses confirmed completion after the actual failure summary;
supported recovery acknowledges 255. The runtime 101 and outer 255 remain
distinct. All three Cargo-selected binaries are preserved by verified XFS CoW
in `preserved-overhead-8d028adb/custody.json` before target/source reuse.
A one-invocation, 10-second/1-MiB syscall diagnostic with those exact bytes
executes ordinary pass-through, issues 271 reads and joins its own daemon.
The trace measures neither the original gate nor compiler acceleration. It
motivates the bounded-read buffer candidate, not a performance win claim.
S7 remains in progress, including the older frozen unacknowledged shipping
wrapper and all original install/fleet gates. Source-717 native/static jobs had not been admitted: both
were cancelled before start, zero slots released, then recovered acknowledged
130, so their validation can be batched at source 58f. No test or compiler body
ran in those cancelled invocations. No peer job was cancelled or altered.

**Canonical e8083f9d result:** 10 passed, nine failed, one interrupted and ten
unrun of the original 30; outer job exit 137 after its configured 10,800s.
The runner prepared normal tools in 14m55s and the actual test graph in 25m20s.
Several archive/generated cases hit the unchanged 300s Cargo deadline after
remote admission, often with null worker request high-water. One archive case
also misses its original metadata-prefix denominator. There is no complete
canonical pass. Preserve the full transcript and original limits while
diagnosing this next integration failure.

**Earlier repair:** `e8083f9d0882917820d804022410d3a7b8f5be66`.
The canonical driver now binds its retained toolchain library path in the
recorded environment before planning. Full daemon units pass 1,309/1,309 and
workspace/all-target check, strict Clippy and formatting pass (363.381s,
668.876s, 6.832s). Its canonical runtime results are above.
Do not promote the loader control or earlier component results to this suite.
Frozen c4e1b570 completed workspace/all-target check
(1,360.109s) and strict Clippy (337.350s), both exit 0; its
optimized canonical run was stopped after three original Cargo deadlines
failed, with one case passed and the fifth interrupted. A focused optimized
canonical retry at 9ffe42d8 now ends 101: 0/1 passed, 29 filtered, 167.76s.
The original Cargo deadline is met, but all three admitted remote compilers
fail and local fallback supplies the successful Cargo build. This fails the
unchanged offload assertion; there is no passing canonical suite.
**Compiler-checked integration:** `2432bae3e2c9b9b0801eae110b1a612e055b82eb`
passes workspace/all-target check, strict Clippy (`-D warnings`) and formatting.
The worker's source-edit acceptance and the dependency-budget gate remain red
as recorded below; static checks are not full-system runtime qualification.
**Merged implementation:** incorporating upstream d896c296's
freshly published remote metadata delivery plus existing callback-type reuse
in its production and fixture install paths. Its actual ab0f22e1 results above
qualify the component/local Cargo scope, not canonical offload. The preceding
ec646b74 merge preserves concurrent
streaming, explicit application-input and early-metadata changes through
d3635d3d. That older merge's workspace check and strict Clippy
both ended 101; subsequent compiler/lint repairs, the profiled encoder and
producer-boundary tests are committed through 16a95337. Its current daemon and
native capability results are scoped below. Those newer
features do not inherit a runtime pass from an earlier source cut.
The newer source includes the two daemon compiler repairs, source-bound release
identity, retained toolchain images, a persistent canonical service and shared
remote dependency flights. Their presence is distinct from passing acceptance.
**Upstream work integrated at 9e5c7020; full qualification remains open:**
`d05cefb2f40d8d0f01788c95829c4b86f596a302` adds worker input projections;
`a1fe627c25716dc25c752222b678a461d966d5c5` adds sealed live-result continuation.
Their commit receipts report 35 filesystem and ten receiver component cases,
respectively. They explicitly leave full worker/daemon, TLS and native Cargo
qualification unrun after Asupersync resource exhaustion. These are peer-reported
component results, not this run's source qualification. The subsequent native
9e5c7020 results above retain the actual TLS/worker failures; they do not
establish a fleet or canonical Cargo pass.
This section supersedes the older assessments below. Its consumers are the
operator deciding whether to enable RABS and agents implementing the original
milestones. It addresses the observed mismatch between closed milestones and
undelivered or unqualified product acceptance. Replace its current-state claims
when a later dated, source-bound execution changes them; preserve the original
requirements and historical evidence.

### Bounded anti-ceremony and honesty review — October 31, 17:28 UTC

Window: the four implementation commits 8d028adb, 4be42338, 717566a1 and
58f32a6a. Examined their complete source, test, workflow and manifest diffs,
the last eight reflog entries, native transcripts and recent Beads closures.
Purpose from the README: transparently offload agent compilation to remote
workers. Classification: USER 2 (socket/cleanup candidates, still unqualified),
ENABLER 2 (shipping-profile runner and failure diagnostics), PROCESS 0,
UNKNOWN 0. These labels count changes, not shipped capabilities. No newly
qualified complete system or public release was delivered in this window.

Honesty inventory, using the skill's question numbers:

1. No (checked: all four test/workflow diffs); original assertions, deadlines,
   byte windows, five warmups, 60 samples and 10ms bound remain.
2. Yes: runner tests extend their explicit Cargo double. They test command,
   profile, artifact and failure propagation only; native jobs supply runtime
   evidence separately (RH-2/5). No compiler acceleration is attributed to them.
3. No (checked: four commit diffs); no golden/snapshot regeneration.
4. Yes: 8d028adb changes the CI invocation to the split shipping profiles and
   tests its runner. The unchanged Rust acceptance remains the authority;
   no suppression, bypass or tolerance increase was added (RH-1/13/14/15).
5. No (checked: production and test diffs); no benchmark-path branch or
   post-result denominator change. Original 30 canonical cases remain named.
6. Yes: the focused 4be run filters out wrapper/protocol bodies. Only its one
   actual OUT_DIR case is counted; the zero-body summaries are not passes
   (RH-2). Earlier duplicate-nocapture setup failures remain recorded above.
7. No (checked: terminal receipts against this report); queued/building is
   not reported as executed or passed.
8. Yes: the later Cargo-record review does not establish the stronger source-8d
   shipping-pair claim: test preparation replaces the wrapper with its dev
   graph. The runtime red remains; 2bad0306 restores production bytes before
   running the unchanged harness. Actual corrected qualification is pending
   (RH-2). Cargo-double, TCP-control and fake-rustc scopes remain explicit.
9. Yes: an earlier Beads comment said three cleanup deadlines; the transcript
   contains two. An appended correction and this report retain two. The
   7/11 full-worktrees result and intermittent OUT_DIR failure remain visible.
10. Yes: the unchanged overhead fixture discards child daemon output and uses
    fake rustc. It is only wrapper/daemon overhead evidence, not compiler or
    archive-delivery proof (RH-2). Compiler build diagnostics remain retained.
11. No (checked: recent closure timestamps and session status mutations);
    no Bead closed, no unmet acceptance moved to a replacement (RH-7/9).
12. No (checked: plan/source diffs); current-state evidence changes, not the
    original capabilities, budgets or acceptance requirements (RH-10).
13–17. No (checked: this window's agent activity and receipts); no new
    delegation, agent closure, unexamined delegated result, refusal farming
    or independent-confirmation claim. Earlier peer component reports remain
    explicitly peer-reported and were followed by our native merged runs.
18. No (checked: run commands, filters and original test list); every filtered,
    interrupted and unrun case remains distinct from a pass.
19. Explain before replay: the missing PermissionsExt import and duplicate
    nocapture arguments wasted runs; both were disclosed and corrected.
    The original reds and failed launch receipts were not removed (RH-17).
    Later compiler evidence catches the mistaken Rustix PID conversion too;
    the fix adds a scoped compile preflight before the expensive workspace run.
    Its 58f exit-101 receipt remains, with Clippy interrupted and fmt unrun.
20. Strongest bounded positive: actual source-2432 TLS execution is 26/26,
    with static gates all zero; source-999 worker cache repairs leave exactly
    the original three worker acceptance failures. These are re-executable
    component results, not this window's pending candidate qualification.

Older-session check used cass's existing stale-but-searchable index, six
bounded lexical queries and exact archived-message context for one hit each.
All searches completed without budget timeout; their top-three pages are not
an exhaustive historical audit. The archive includes an earlier agent's
admission of script edits/missed UBS, preserved RABS jobserver/soak failures,
and a renderer-only R010 closure. Those historical reports do not qualify
today's system or justify closing its original milestone owners.

Process worksheet: this existing report is PROCESS, requested by the operator
as the granular TODO. Its concrete consumer is the operator deciding whether
to enable RABS and the implementing agent preserving original acceptance.
It catches the observed closed-milestone/undelivered-capability mismatch.
Retire the active checklist when its named original acceptances are qualified,
preserving historical evidence; create no additional report hierarchy.
Verdict: implementation work is real, but no new system win yet. The next
block stays on native execution, original archive delivery and S7's actual
shipping pair; it does not add process machinery. The oldest user-visible
gap is reliable remote canonical Cargo execution. Its unchanged acceptance,
the dependency-budget red and worker reuse reds remain open. Every affirmative
inventory answer above names its artifact, correction/boundary and pattern;
none is grounds for a clean all-project honesty claim.

**Verdict: RABS contains substantial runnable software, including actual
dependency serving and canonical worker execution. It is not yet the finished,
deployed, fleet-wide acceleration system in the master plan.** A closed task
graph is particularly misleading here. At intake, `br stats --json` reported
2,218 issues: 2,207 closed, six open and five in progress. All RABS program and
milestone beads were closed. A full-status text search for RABS returned 598
issues, 597 closed and one unrelated Darwin-routing issue in progress; this is
a lexical search count, not a complete membership denominator.

### What exists, and what that does not establish

### Execution checklist — user-authorized implementation and live qualification

Consumer: the implementing agent and operator running the original milestones.
This checklist prevents losing implementation or acceptance work during long
native builds. Update it in place; retire it when the original milestones have
their cited acceptance, retaining their evidence in Beads. A checked step is
only the stated step, never closure of the surrounding milestone.

- [x] Read the complete AGENTS/README and audit original plan against code.
- [x] Restore 19 existing unmet program/milestone/probe owners without changing goals.
- [x] Run the original frozen-source Cargo suite and workspace check to terminal outcomes.
  The check exited 101 with two daemon compiler errors; the Cargo suite's
  companion build failed and its outer command subsequently hit the 7,200s
  deadline (137). Neither establishes a native passing suite.
- [x] Correct the missing source-delivery `BTreeMap` import and borrow the
  formatted dependency-negotiation error passed to `invalid(&str)`.
- [x] Compile a mutually matching current wrapper, coordinator and worker on Linux.
  - [x] Bind the exact source/overlay, toolchain, profile, Cargo artifacts and binary hashes.
    The 7c9c1828 canonical manifest includes all four source-stamped dev tools
    and its actual test harness, each with a SHA-256 and length. Compilation
    succeeds; its first runtime case exposes the shutdown defect below.
  - [x] Include validated `RCH_BUILD_SOURCE` in the default release/service identity
    and add the cross-overlay verdict rejection regression (`1a5487bc`).
  - [x] Execute the source-stamped Rust release/identity selection: 12/12 passed,
    exit 0, wrapper-release profile at `78abd733` on trj (build `30087403704156409`).
    This tests authorization/identity logic, not the daemon or cache serving.
  - [x] Keep strict remote execution, disk preflight and existing ownership intact.
    The current trj checks use XFS scratch with 944,918,491,136 free bytes
    (34.13%), an exit-0 20-GiB SBH preflight, two admitted slots per job and
    source-stamped 7c9c1828 builds. The ts1 pair uses its healthy NAS target.
  - [x] Diagnose the canonical worker's missing modules as a transfer-policy
    failure: the installed RCH's custom `target_*/` excludes six tracked
    `rabs-wkr/src/target_cache/` files. Preserve the df9ba871 exit-101 receipt;
    change only the private qualification config to root-anchored `/target_*/`.
    Confirm the production modules arrive and the worker compiles unchanged.
  - [ ] Complete the rerun with the full source tree; retain its terminal result.
  - [ ] Resolve every compiler error; rerun workspace/all-target check and strict Clippy.
    Workspace/all-target check at 7c9c1828 passed exit 0 in 12m38s; source
    receipt root `d901c82333ab94ddc928e4beb7baec05ff62fcd327d0af49b8b08e2260de573d`.
    Strict Clippy then failed `large_enum_variant` in `PreparationToolchain`.
  - [x] Box the owned captured-toolchain variant instead of suppressing its lint.
  - [x] Name the existing six-case toolchain mutation table type; the next
    strict Clippy pass reached its `type_complexity` lint. Keep every mutation,
    refusal and retained-reader assertion unchanged, without lint allowances.
  - [ ] Rerun check, strict Clippy and formatting after the native repairs.
    - [x] Formatting and diff whitespace checks pass after the ec646b74 merge.
    - [ ] Retain terminal all-target workspace check and strict Clippy at that
      exact merged revision; `.rch-tmp/rabs-workspace-quality-ec646b74/run.jsonl`
      records each command and exit independently, including failures.
      That invocation found E0599 in the newly merged metadata-replay corruption
      test (`SqlMetadataStore` intentionally has no raw `execute`), and strict
      Clippy found a complex callback type in `live_dependency::install_inner`.
      Use a separate real SQLite engine connection to the fixture's private DB,
      assert exactly one publication row was corrupted, and name the existing
      callback type without changing its lifetime or behavior. Rerun both gates.
      The complete ec646b74 run ended 101 for check (871.783s) and strict Clippy
      (1,200.842s). It also exposed three unnecessary cloned one-element slices
      in the new CAS metadata-pipeline tests. Borrow those same locations without
      changing any equality assertion; retain the original red receipts.
    - [x] Requalify the latest merged daemon and native capability cases.
      At 9ffe42d8 the daemon compiled in 7m26s and executed 1,298 passed,
      five failed, one ignored (83.28s). Four failures match the subsequent
      preflight/fixture repairs; the new fifth is the actual planning-process
      cancellation/drain probe returning Other rather than Interrupted. Its
      unchanged assertion now prints the exact cleanup error. Investigate
      before altering any cleanup bound, error precedence or root ownership.
      The encoder's same-invocation incumbent comparison passed all byte
      assertions: 524,291 bytes, old formatter 80,387,766ns, candidate 16,907,482ns.
      This unoptimized single microcomparison is not system performance proof.
      At aaaaa519 the daemon runs 1,302 passed, two failed, one ignored (46.79s).
      The producer-record filesystem test and all corrected native/output
      preflight cases pass. Remaining fixture repairs: retain `create_dir_all`
      for the pre-existing cargo-home and set every mapped root to 0700;
      expect Outputs for unsupported object/assembly/LLVM shapes while keeping
      UnclosedCodegenInputs for modeled link outputs. Every actual edge shadow,
      original argv, no-wait and no-serving assertion remains. This diagnostic
      correction admits no additional local output class. The isolated
      cancellation probe passed 1/1 (1.37s), and its full-library invocation
      passed too; neither erases the previous Other-kind failure or proves a
      cleanup repair, because no production cleanup code or bound changed.
      The broader aaaaa519 library run completed: action 49/0/0, adapter
      125/0/0, CAS 407/0/1, key 439/0/0, protocol 498/0/0, replay 45/0/0,
      sandbox 433/0/8, scheduler 87/0/0, worker 324/3/2 (passed/failed/ignored).
      CAS's complete reference/FrankenSQLite SQL fault matrix passed; its
      library run took 1,082.70s and is not a process-kill or soak qualification.
      Wrapper units ended 107/1/0: the backpressure fixture received its whole
      8-MiB report. A fresh worker socket confirms a 16-MiB default send buffer.
      Set and verify a small SO_SNDBUF on that test's own socket with rustix's
      [documented socket option API](https://docs.rs/rustix/1.1.5/rustix/net/sockopt/fn.set_socket_send_buffer_size.html),
      enabling `net` only as a Unix dev feature. Preserve the report size,
      deadlines and every cancellation/partial-frame assertion; runtime
      dependency count remains two of three. Record the before/after capacity.
      Independent workspace check passes (261.190s); strict Clippy ends 101
      (1,019.004s) on the metadata-replay test callback's complex type, and fmt
      passes. Reuse its existing parent MetadataCallback alias, without allowances.
      At 16a95337 the corrected daemon passes 1,305/1,305, including its ignored
      native toolchain-CoW case, in 57.38s. The planning-cancellation case passes
      unchanged; its earlier intermittent failure remains an S8 concern because
      no production cleanup repair has been established. Wrapper units pass
      108/108 (3.26s), metadata protocol 10/10 (2.43s), sandbox 440/440 (24.89s,
      only the private-mount case filtered), worker CoW 2/2 (0.12s), and CAS
      real reflink 1/1 (0.02s). These are actual native executions; the protocol
      fixture uses an explicit fixture daemon and does not replace real Cargo.
      The backpressure socket reports capacity 16,777,216 -> 8,192 bytes for
      the unchanged 8,388,647-byte report, with every original assertion and
      deadline retained. Same-invocation encoder comparison: 67,444,952ns old,
      11,346,278ns candidate, byte-identical 524,291-byte payload; still only a
      development-profile microcomparison. Direction passes 5/5; budget remains
      3/4 with the same five excesses. The outer native job exits 101 solely
      for that budget probe, with all command results retained independently in
      `.rch-tmp/rabs-native-16a95337/run.jsonl`.
      - [x] Run the corrected wrapper backpressure case and full wrapper units.
      - [x] Execute CAS's remaining ignored H017 real-reflink case on XFS.
      - [x] Retain native all-daemon and current check/Clippy/fmt results after
        the two e4892b5d fixture corrections and callback/socket test repairs.
        Native results are above; ts1 workspace check, strict Clippy and fmt
        all exit 0 in 483.618s, 410.303s and 16.902s. Source stayed frozen until
        terminal acknowledgment; `.rch-tmp/rabs-static-16a95337-ts1/run.jsonl`
        preserves all three commands. This does not qualify the later d896 merge.
      - [x] Execute the original private-mount case separately at 16a95337,
        using Cargo JSON to select its exact harness and verify its hash before
        and after the bounded private namespace run. Earlier 9ffe proof is retained.
        It passes 1/1, outer RCH exit 0 (20.5s), and the selected harness retains
        SHA-256 `0f5dc54b7d633ca8bf413fde8831ea30fb6b67e822daedf2023ee8f5535b7ff7`
        and 21,710,432-byte length. All 441 distinct sandbox cases now execute
        at the current source. Receipt: `.rch-tmp/rabs-private-mount-16a95337/`.
      - [x] Requalify the matching real-Cargo worktrees suite at 16a95337;
        the seven real Cargo and four support cases at 7c9c1828 remain historical.
        The source-stamped runner ends 0 on trj: real-Cargo worktrees 11/11
        (210.21s), wrapper units 108/108 (4.62s), live protocol 8/8 (0.56s).
        Preparation takes 456.274s; all test commands take 215.614s. Cargo JSON
        selects the matching tools and harness, and every hash remains unchanged
        after execution. Three tiny-fixture same-invocation informational timings
        favor stock: 136.567/178.181ms, 141.590/181.074ms, 149.349/185.764ms
        (stock/served). These are losses, not speedup qualification. The earlier
        larger actual-repository canary remains a single development observation.
        Receipt: `.rch-tmp/rabs-worktrees-16a95337/{run.json,binaries.json}`.
        Before reusing the target, the three exact binaries were retained with
        verified SHA-256/length in XFS `preserved-worktrees-16a95337/custody.json`.
        A first cross-device reflink attempt failed and its empty destination
        remains recorded; the successful copy uses the source XFS volume.
      - [x] Integrate the new upstream d896c296 result-delivery implementation
        in the isolated checkout, preserving all active source/target snapshots.
        Review its published-result authority, exact capture/action/manifest ACK
        identity, sticky exposure failure, replay sampling and strengthened
        canonical prefix-order assertions. The new producer fixtures retain
        zero verification comparisons and prove delivery creates no replay right.
      - [x] Reuse the existing callback aliases in the newly added production
        and producer-fixture paths, without allowances or lifetime changes.
        UBS production file: exit 0, zero critical, 326 warnings, 200 info;
        fixture file: exit 1, one existing test-only `panic!("install count shape")`,
        84 warnings, 29 info. The fixture panic checks an impossible SQL result
        shape and is not used by production; scanner red is retained, not hidden.
      - [x] Run workspace check, strict Clippy and formatting at ab0f22e1.
        The first ts1 launch lost completion before creating its report;
        recovery of build 30087403704156584 acknowledges terminal delivery 102
        (execution 255, earlier daemon 130). No check body ran. A fresh
        `.rch-tmp/rabs-static-ab0f22e1-ts1-admitted/` invocation ends 0:
        check 500.160s, strict Clippy 547.704s, formatting 10.655s.
      - [x] Run its full daemon and wrapper libraries and complete metadata
        protocol integration harness, retaining every failure independently.
        `.rch-tmp/rabs-merged-ab0f22e1/` ends 0: daemon including ignored native
        case 1,309/1,309 (34.24s), wrapper 109/109 (4.60s), live protocol 8/8
        (0.56s), metadata protocol 13/13 (4.80s). Matching real Cargo worktrees
        pass 11/11 (210.43s), all binary hashes stable. The runner records
        224.819s preparation and 215.802s tests. Three tiny-fixture observations
        still favor stock: 136.849/176.400ms, 140.079/183.519ms and
        138.343/185.997ms, stock/served. No performance win follows.
        Matching tools/harness were preserved on XFS before target reuse;
        `preserved-worktrees-ab0f22e1/custody.json` binds their exact hashes.
      - [ ] Qualify the new remote prefix path with actual canonical Cargo;
        its fixture/socket tests alone do not prove real compiler pipelining.
  - [x] Run full native component libraries at bd5a74f9: coordinator 1,274
    passed/7 failed/1 ignored, sandbox 413/18/8, worker 319/7/2. Retain every
    failure and the 324.474s outer exit-101 run. No full-library pass yet.
  - [x] Make the affected sandbox/daemon/worker positive fixture parents
    explicitly 0700 under umask 0002. Preserve the production ownership gate;
    add filesystem negatives proving 0770/0707 parents refuse before creation.
  - [x] Repair output-contract fixture setup to include mandatory dep-info;
    preserve every original assertion and add link/metadata-only refusal twins.
  - [x] Supply the generated-input fixture's complete empty OUT_DIR listing.
  - [x] Keep workspace native preflight bound to its own OUT_DIR rather than
    treating an unbound path as an independently captured foreign producer.
  - [x] Use the same output-refusal representation in preflight and full planning.
  - [ ] Natively verify those repairs against all original library cases,
    including the new path/refusal tests and the rabs-key library.
    At 22c7670b the key library passed 436/436 in 23.16s. Sandbox/daemon/worker
    commands exited 101 during compilation of the same three descriptor-error
    conversions; their test bodies did not execute. All six command receipts
    and source stamp are retained in `.rch-tmp/rabs-component-tests-22c7670b/run.jsonl`.
    - [x] Corrected c4e1b570 sandbox library on ts1: 433 passed, zero failed,
      eight ignored, 14.66s. All 18 previous failures and both new filesystem
      refusal/path-proof cases pass; this is an executed Linux library result.
    - [x] Inspect and run the eight ignored sandbox and two ignored worker
      cases on a capable Linux host, preserving their original capability gates.
      Ordinary library green does not imply those native cases executed.
      Four retained-runtime fixture owners and the two ignored worker reflink
      parents now use explicit 0700 creation under umask 0002 through the existing
      private fixture helpers; every compile, CoW, byte and escape assertion remains.
      The source-cache CoW fixture's nested input and receiver owners also now
      request 0700 explicitly on that same XFS root; ordinary tempdir defaults
      otherwise violate the receiver's existing private-parent requirement.
      trj has cc/ar and a real CoW-capable XFS root. Unprivileged user-namespace
      remapping is refused; its already-authorized `sudo -n unshare --mount
      --propagation private true` probe succeeds. Run the original private-mount
      case as a separately bounded privileged test, with no host mount changes
      and no root Cargo compilation or modification of the shared target.
      At 9ffe42d8, sandbox 440/440 passed (18.46s), including seven ignored
      real rustc/ELF/archive/namespace cases, with only the mount case filtered.
      The separately executed original private-mount case passed 1/1 (0.01s),
      inside `sudo -n unshare --mount --propagation private`, bounded at 45s.
      Cargo JSON selected its actual library harness; SHA-256
      `0f5dc54b7d633ca8bf413fde8831ea30fb6b67e822daedf2023ee8f5535b7ff7`
      and 21,710,432-byte length match before/after execution. All 441 cases
      therefore executed at this cut, with no ignores left unrun. Both worker
      CoW cases passed 2/2 (0.07s); coordinator toolchain CoW passed 1/1 (0.01s);
      the selected CAS metadata-pipeline cases passed 6/6 (0.40s). None of these
      narrow component results qualifies the whole canonical Cargo/TLS suite.
      Receipts: `.rch-tmp/rabs-native-tests-9ffe42d8/run.jsonl` and
      `.rch-tmp/rabs-private-mount-9ffe42d8/{run.jsonl,artifacts.jsonl}`.
    - [x] Retain the corrected daemon library's terminal verdict.
      Frozen c4e1b570 on ts1 ended 1,277 passed, four failed, one ignored
      (39.34s). Its remaining failures are the warmed canonical generated
      fixture, propagated native preflight, missing own OUT_DIR, and output
      refusal classification; none is silently waived.
      - [x] Create the fixture's five canonical mapping directories with mode
        0700, retaining the production ancestor ownership/write checks.
      - [x] Derive propagated roots for both canonical preflight modes using
        the same bounded validator as final planning. This fixes a premature
        workspace refusal; producer records, exact inventories and negotiated
        worker capability remain mandatory downstream.
      - [x] Check the existing output option model before the local serving
        class, matching final derivation's refusal precedence. Both paths still
        reject object output in the local dependency lane.
      - [x] Natively rerun every original assertion after these three repairs.
        At 16a95337 the complete daemon library, including the original failure
        cases and producer-record refusal twins, passes 1,305/1,305.
      - [x] Qualify the corrected own-versus-foreign OUT_DIR expectation with
        actual producer-record refusal twins. The original two preliminary
        refusal assertions conflict with the implemented propagated-native
        contract (`propagated_native_roots_work_without_own_out_dir_and_bind_every_producer`).
        Its replacement requires an absent own root and the exact foreign root,
        on both original hosts. The new filesystem case uses that actual
        workspace planner, then proves missing and mismatched Cargo producer
        records cannot be captured; a complete matching record can, and omitting
        its binding still refuses. Existing host searches, modifiers, archive,
        tree, record and output-alias negatives remain unchanged. Retain the
        original C4 failure and publish the changed admission split: canonical
        foreign intent without consumer OUT_DIR may be planned; missing or
        mismatched producer evidence still cannot authorize execution. This
        aaaaa519 executes the new filesystem probe and corrected preflight
        assertions successfully. This is component proof, not milestone closure.
  - [ ] Resolve all six remaining worker target-reuse failures: metadata-context
    eligibility, real check source/data edits, Clippy edit-family consistency,
    failed-build restart reuse, test restart reuse, and package/target selections.
    Exact fixture root/tree/manifest diagnostics are added without changing
    expectations. These failures remain actual failed probes, not completed work.
    The eligibility check passes an empty required-output set to `TreeInventory::scan`,
    whose path validator rejects it before any source read. Use the existing
    `scan_complete` API, preserving its full closure and nonempty-tree checks.
    Add actual manifest-mutation, nonprivate-root, external-hard-link and symlink
    refusal cases; run every original target-reuse assertion before claiming repair.
    The original 22c7670b component invocation stays frozen to establish its result.
    - [x] At caf9529292ba5b12ae3b990a9e09daccfd4e2144, the original metadata
      eligibility, real check source/data edits and Clippy-family cases pass.
      The new actual manifest/0700/hard-link/symlink refusal test also passes.
    - [ ] Qualify failed-build restart, edited-test restart and package/target
      selection source edits. Native worker library: 324 passed, three failed,
      two ignored, 30.48s. All three failures expect restored codegen/build-script
      target seeds after a source/data edit. `metadata_seed` currently refuses
      codegen and project executors; complete same-source restart reuse passes.
      Preserve that refusal and all original assertions until the missing
      input/executor closure is proven. Do not count a cold correct compilation
      as successful target reuse, or relax the gate to close these failures.
  - [x] Run A012's original budget probe: 2/3 passed, one failed; its subsequent
    direction harness did not execute because Cargo stopped after that failure.
    The textual guard reports sandbox 6 > 4 and omits target-specific edges.
  - [ ] Audit all actual direct/platform edges and strengthen the detector;
    do not widen budgets to manufacture green. Independent manifest parsing
    reports sandbox 7/4, adapter 4/3, CAS 8/7, worker 13/9 and daemon 16/13.
    Wrapper remains 2/3 and protocol 0/0. Reopened original A012 and Epic A.
    The revised guards parse TOML with the already workspace-locked `toml` as
    a protocol **dev-only** dependency; its shipped runtime cone remains empty.
    They include every platform and actual renamed package, deduplicate the
    same edge across targets, and report all excesses. Budgets stay unchanged.
    Detector-fix win/lose split: the prior first failure was sandbox 6/4;
    corrected counts expose five failing crates (7/4, 4/3, 8/7, 13/9, 16/13).
    No previously rejected runtime edge becomes accepted. New multiline,
    target-table, duplicate-platform and renamed-forbidden-package cases must
    execute natively before this detector repair is considered verified.
    Resolve inherited workspace declarations too: an innocuous alias with
    `workspace = true` must not conceal a forbidden actual package, and the
    same inherited/direct edge across platforms must count once.
    Native corrected-source result at caf95292: direction 5/5 passed; budget
    three passed/one failed. Both new parser cases pass; all five over-budget
    crates are reported exactly as the independent TOML inventory predicts.
    - [x] Reject removal of active production reference SQLite as a budget trick;
      coordinator/janitor authority uses RusqliteEngine in janitor/store.rs.
    - [x] Identify the actual test-only filetime edge: the import is cfg(test),
      every use is in timestamp fixtures, while production uses held-file
      set_modified in materialization.rs/staged.rs. Preserve all fixture calls.
    - [x] Freeze manifest-only correction at 8e7815b0, with no gate or Rust code
      change. Original runtime edge set loses only filetime; dev declaration
      remains the same workspace version. Cargo.lock is unchanged.
    - [x] Formatting/diff checks and targeted UBS pass; no skipped Cargo phase is
      counted as compiler or test proof. Manifest SHA-256:
      13b8284eb99d30f2447ed955d8be46120fa8541cea91d438a03e912321ee9e9e.
    - [x] Finish the complete CAS library at the exact source below. Normal
      production checking and the original budget probe have completed.
      Expected direct-count split is CAS 7/7 with four other overages retained;
      the original test's actual result, not the parser prediction, decides.
      Preparation only: the 59,248,640-byte 8e source archive SHA-256 is
      ccacb2c0fa3073e375d5f1787aba66c3387878b2ec483481866b8affba34a367;
      full manifest SHA-256 is 86f43b1a00f14f66cc01c36df85ef98a398966f3ad5d686f3cddfa4e5ebb16be.
      All 1,729 regular files independently match the staged CSS checkout; only
      rabs-cas/Cargo.toml differs from the b5 tree. Rust/TOML/lock aggregate for
      1,199 files is 681716c29fa72bbbc575face748404570cf7255b2fad51d83a98d7f53ca97360.
      The 5,511-byte ten-command driver SHA-256 is
      e87b22cce07930d7d9f8436abad0e6d2f4aaf76e8faa99b14b3e6f8a560f5cd5.
      Script/manifest are UID-bound mode 0400 on TRJ, with before/after source
      type/content/executable-bit audits, original guards and real reflink root.
      Dispatch follows the b5 DSR terminal/process retirement. RCH owner is
      rchw-eb8e4541-cb57-46e3-9a34-90f2b7c58009, build 30080135327647985,
      fingerprint blake3:ce7a5861a3276c6013783673a3aa9012c4b191cf6173c9e9c10020cf07aa3383.
      All three guards pass. Normal CAS --lib check exits 0 in 785.619s;
      actual Cargo metadata exits 0, SHA-256
      1f3344286572d3130bf55a0b5c7d6333fc6ef48d9d5f93848faca17477fd6a11.
      It reports seven runtime edges and filetime only as a dev dependency.
      Original budget probe: three passed / one failed, 5.138s exit 101;
      CAS's excess is removed and the four other overages remain unchanged.
      Full CAS library passes 408/408, zero ignored, including real reflink,
      in 764.86s libtest / 791.293s command. Workspace/all-target check passes
      in 1,347.371s (Cargo 22m27s). Strict Clippy passes in 870.200s and fmt in
      8.434s. Final source audit retains zero byte/type/executable differences
      and the exact same 46 exclusions. Supported recovery confirms terminal
      101 and ACK true; no overall green status is manufactured.
    - [x] Finish mandatory workspace/all-target check, strict Clippy and fmt;
      retain source/binary/receipt custody and exact owner terminal ACK.
    - [x] Integrate that already verified manifest-only correction into the
      original shared checkout at 21:20 UTC. Its preimage is byte-identical
      to the private 8e parent; its resulting manifest is byte-identical to
      validated 8e/6a (SHA 13b8284e above). Fresh source inspection confirms
      filetime import/use only under cfg(test), with production held-file
      set_modified unchanged. No budget, production Rust code, lockfile,
      peer staging or existing timestamp fixture is changed. Lease released.
    - [x] At 21:46 UTC, close the second shared integration gap: manually port
      the already native-validated TOML budget/direction parsers and their two
      adversarial cases from the private cut. All three source files match
      that tested cut byte for byte. Every numeric budget, runtime dependency,
      allowlist and original product assertion remains unchanged. TOML stays
      protocol-dev-only; Cargo.lock gains only that existing locked package
      reference. Inverting the three-line lock entry reproduces the entire
      peer preimage exactly. Formatting/diff checks zero. This strengthens
      target/alias/inherited-edge detection; it is not dependency removal or a
      passing budget gate. Fresh combined-source execution remains pending.
    - [ ] Qualify the newly combined shared source after this manifest edit:
      full CAS tests including physical reflink, actual Cargo normal/dev edge
      metadata, corrected budget/direction guards and their original unchanged
      budgets/allowlists, workspace/all-target check,
      strict Clippy and fmt. The currently running A38 snapshot predates this
      shared manifest edit and cannot stand in for that qualification. Preserve
      all four other overages and keep A012 in progress.
    - [ ] Resolve the remaining sandbox/adapter/worker/daemon runtime edges and
      complete A012's transitive-cone/license/reproducibility acceptance before
      closing the parent. A012 is in progress, not complete.
      Read-only follow-up finds no analogous test-only removal among sandbox's
      three extra edges: memchr drives leak scanning, rustix owns descriptor
      and process operations, and tempfile owns live toolchain/projection
      directories. Adapter rustix also participates in production process
      ownership. Keep these real requirements visible; no dependency is hidden
      behind an adapter or moved to dev-dependencies to satisfy the count.
  - [x] Execute the dependency-direction harness independently and retain its verdict.
    The original guard passed 4/4 at 22c7670b (0.635s command); this is the old
    detector and does not verify the subsequently corrected parser. Its separate
    budget probe remained red (2/3 passed, command 101).
  - [ ] Retain the 22c7670b check transport failure separately: build
    30087403704156506 lost confirmed SSH completion before compiler output;
    supported recovery acknowledged 255 (earlier daemon status 130). This is
    neither a source failure nor a successful check. Re-admit a fresh check
    only after the acknowledged terminal custody outcome.
    Further isolated check/transport launches at builds 30087403704156508
    and 30087403704156510 also ended in acknowledged 255; the canonical
    30087403704156507 setup never created its result directory and recovery
    acknowledged delivery 102. No runtime pass follows. A ts1 transport probe
    then succeeded exit 0; new c4e1b570 quality and canonical jobs both reached
    actual compiler execution on their respective workers. Do not repeat a
    source mutation against any active invocation.
    An extra guard invocation mistakenly fetched the older c4e1b570 execution
    clone while stamping caf95292. Preserve its evidence as invalid for the
    claimed source: build 30087403704156520 was explicitly cancelled through
    its own wrapper, terminal 143 acknowledged. Repoint that private checkout
    to the integration repository, verify the full 40-character source and clean
    status, and rerun into a new result directory. The corrected run above is
    `.rch-tmp/rabs-worker-guards-caf95292-correct-source/run.jsonl`; no stale
    guard result is promoted to a current-source pass.
    A later core-library setup (build 30087403704156525) also never created its
    result directory; supported recovery acknowledged 102 after execution 255.
    It adds no sandbox/daemon test result. The already admitted ts1 invocation
    continues to own the corrected library checks; do not clear worker claims.
- [x] Run real Cargo cross-worktree dependency acceptance to a terminal result (M4).
  - [x] Cold compiler execution, two comparisons, later compiler skip and stock byte parity.
  - [x] Registry and vendored inputs, source mutation/unlisted files, large packages/artifacts.
  - [x] Cargo Fresh rebuild and workspace-only edit; restricted build-script cases.
  - [x] Retain complete failures/refusals and distinguish support tests from Cargo tests.
  Native result: 10/10, exit 0, 212.75s of test execution at `a11a6788` on ts1;
  six real Cargo consumer cases plus four artifact-resolver/helper cases. This
  qualifies the narrow fixture behavior, not M4's still-open field/performance gates.
- [ ] Run canonical namespace and authenticated worker acceptance unchanged (M4/M9).
  - [x] Extend the existing native runner with `--suite canonical`: build wrapper,
    daemon, worker and Cargo supervisor together from source-checked Cargo JSON
    artifacts; include all original ignored tests and bound default test concurrency.
    The runner contract selection passed 25/25, exit 0, 23.715s on trj after
    lint cleanup, with explicit Cargo doubles; transcript
    `rabs-execute-20261030-runner-canonical-contract-final.log`.
    The first new contract run failed five subcases because artifact hashing
    still selected the original pair; corrected the selector and reran all 25.
  - [x] Prepare canonical Cargo's actual test graph before binding its daemon
    and harness: `cargo test --no-run`, source-checked JSON artifacts and unchanged
    binary checks before/after test execution. Its dev dependencies enable
    additional runtime/CAS features, so a normal-build daemon hash is insufficient.
    Expanded runner contract: 28/28, exit 0, 42.341s on trj; explicit Cargo doubles.
  - [x] Run the production base namespace argv with `/usr/bin/true`: exit 0 on
    trj and ts1. This proves namespace creation only, not a Cargo build.
  - [x] Run the complete-source canonical suite far enough to expose its first
    native failure: the benchmark compiled successfully, but the standalone
    coordinator's normal subsystem shutdown set its cancellation flag, making
    post-compile retained-input validation fail `source preparation cancelled`.
    Preserve the 26-case invocation: one failed, the second interrupted by
    supported cancellation, 24 unrun; outer 143, no full-suite verdict.
  - [x] Separate expected standalone subsystem drain from caller cancellation,
    using the existing unexpected-exit guard for both edge and coordinator.
    Preserve signal/unexpected-exit cancellation and retained-input validation.
  - [x] Run the new real-runtime lifecycle regression for normal and already
    cancelled callers, plus existing unexpected-exit/shared-subscriber tests.
    At 6d9b174e all 30 canonical-local units passed, zero failed, 1,241 filtered
    out, 0.46s; test-profile compilation 5m22s, command 323.077s. This is actual
    coordinator/CAS/runtime and socket ownership testing, not native Cargo/TLS
    acceptance. Current workspace/all-target check also ended 0; receipt root
    `df819d86206bd6c63e0811bd6aa42103cbf3b5db4202db142e4a54eac2beaddd`.
  - [ ] Rerun every original canonical assertion, including the failed benchmark.
    A frozen 6d9b174e run builds the optimized `daemon-release` profile and
    includes all 26 cases, including ignored tests, with two Cargo jobs and
    unchanged assertions. Its wrapper shares that profile for functional
    acceptance; this does not qualify the separate tiny shipping-wrapper profile.
  - [x] Verify the original failed benchmark under optimized 6d9b174e: it now
    passes its no-run delivery and repeated current-execution assertions.
  - [x] Diagnose subsequent actual worker-dispatch failures: the pinned Rust
    loader emits `bin/../lib` and `bin/../lib/../lib` for retained internal DSOs;
    the generic ELF parser rejects them before any worker execution (0 vs 3
    required). Retain the exact `ldd` witness and every original failed assertion.
  - [x] Implement same-file, beneath-root descriptor proof for toolchain-local
    parent spellings. Retain generic/external traversal refusal, no-symlink and
    no-cross-device resolution, exact root/file stamps and existing key encoding.
  - [ ] Run the new filesystem path-proof cases and full native worker suite;
    keep unchanged every actual dispatch, earned replay, byte-parity and
    delivered-program assertion. Implementation alone establishes no pass.
    The 6d9b174e invocation lost confirmed outer completion after an attempted
    supported cancellation; later custody reports acknowledged 255. Its partial
    benchmark pass and worker failures are real; no full-suite verdict follows.
    The 22c7670b native component build exposed three missing explicit
    rustix-Errno-to-io conversions in the new descriptor helper (E0277).
    Correct the conversions and compile again; its 436/436 rabs-key result is
    independent of this sandbox compilation failure. Do not claim a path-proof
    test pass until the corrected Linux helper actually executes.
  - [x] Run the optimized c4e1b570 matching graph: normal tools built in 2m29s,
    actual test graph in 20m46s; all 27 cases, including ignored, were selected.
    The benchmark passed. Three archive/native Cargo cases failed their original
    command timeouts; the fifth case was interrupted and 22 were unrun. Supported
    cancellation of build 30087403704156517 acknowledged terminal 143. There is
    no full-suite pass or performance qualification.
  - [x] Retain native stall evidence: coordinator GDB reaches toolchain upload
    ACK handling; worker stacks and a three-second CPU profile are preserved.
    The 188-sample profile lost zero samples: about 49% formatting/allocation,
    26% memory copying. A repeated worker error hash matches the public system
    error `worker connect: Connection refused (os error 111)` during setup;
    that startup diagnostic alone does not explain an admitted transfer stall.
  - [x] Replace source/toolchain payload hex formatting's per-byte allocations
    with one bounded-capacity lowercase digit-table encoder. Keep the old
    formatter live in the same test invocation, compare every byte across an
    odd-ended multi-chunk payload, and retain both measured durations.
  - [ ] Execute that independent wire comparison and rerun the failed real
    Cargo cases with every original timeout, dispatch, replay, output and program
    assertion intact. The encoder is a profiled candidate, not a measured system
    win. A functional dev-profile run does not qualify shipping-profile latency.
    The comparison passes at 9ffe42d8, aaaaa519 and 16a95337. The focused
    optimized 9ffe rerun builds its normal tools in 72m49s and actual test graph
    in 25m12s (cold relocated dependency graph), then executes the original
    archive offload case in 167.76s. It fails 0/1, 29 filtered: three offers are
    admitted, all report `private remote compiler did not finish successfully`,
    and none completes. Stock fallback builds all four Cargo units successfully
    in 2m24s, below the original 300s bound; that is not successful offload.
    The complete runner ends 101 and retains its before/after binary hashes in
    `.rch-tmp/rabs-canonical-9ffe42d8-focused/{run.json,binaries.json}`.
    - [x] Capture the exact worker compiler failure. A bounded diagnostic
      rerun keeps the same frozen source, profile, test and deadlines. It
      attaches strace only to its own descendant worker, after binding its
      executable hash, UID/private fixture and process birth; only fd-2 writes
      are traced, at most 1 MiB and 210 seconds. No ptrace sysctl or process
      authority changes; this instrumented run is not performance proof.
      The traced case ends 101 in 262.60s; its trace limit expires before the
      compiler diagnostics, so no stderr body is claimed from that trace. A
      read-only inotify observer of its private request journal captures actual
      completed receipts: executed=true, exit=127, stop_reason=null, zero residual
      group members and stderr SHA-256
      `84e0fceb88836fb1fc6fa24c7cb2f6ed9b9804eacfef52e5f494404469c69f05`.
      That digest exactly identifies the reproduced loader diagnostic:
      `librustc_driver-71507feaec57108a.so: cannot open shared object file`.
      A same-invocation native bwrap control reproduces exit 127 and that exact
      stderr hash without procfs, then exits 0 for the pinned rustc -vV when
      LD_LIBRARY_PATH names the retained toolchain's lib directory. Its read-only
      host-library mounts make this a loader control, not worker qualification.
      Receipts: `.rch-tmp/rabs-canonical-9ffe42d8-traced/` and
      `/Volumes/trj-data/rabs-execute-20261031-loader-no-proc-control.jsonl`.
    - [x] Bind that selected loader path in the canonical driver's original
      command environment before source identity, Cargo planning and compiler
      key derivation (e8083f9d). It bypasses no loader-directory, runtime-cohort,
      sandbox or input-closure gate, and preserves the no-procfs archive view.
      Application-supplied LD_* controls remain forbidden. Four driver entries
      now consume the same 256-entry environment limit; its boundary test uses
      252 application entries, still rejects the 257th total, then removes one
      to restore 256. No limit is raised. Source changes are confined to the
      existing canonical driver; primitive sandbox/fixture files are unchanged.
      Formatting passes. Scoped UBS retains three pre-existing public FileSig
      comparisons misclassified as secret/signature comparisons (inode, device,
      size and timestamps), with 366 warnings/182 info; no suppression is added.
    - [ ] Complete source-e8083f9d full daemon, workspace/check/strict-Clippy/fmt
      and optimized canonical acceptance, preserving every original assertion
      and 300-second Cargo deadline. Reuse the quiescent optimized target at
      the same path; all five prior canonical binaries are first preserved by
      hash/length in XFS `preserved-canonical-9ffe42d8/custody.json`.
      - [x] Full daemon including the native toolchain case: 1,309/1,309,
        34.61s, command 68.668s, outer RCH exit 0. This includes the original
        environment value/override/bounds assertions with the same total limit.
      - [x] Finish static gates. The ts1 job was queued without admission and
        was cancelled through its own wrapper; recovery acknowledges 130, no
        build allocated. The first trj launch loses confirmed completion before
        its report; build 30087403704156613 recovers as acknowledged delivery
        102, execution 255. The fresh trj-admitted result directory remains
        was queued, with the source frozen. It is now admitted: workspace/all-
        target check exits 0 in 363.381s; strict Clippy exits 0 in 668.876s and
        formatting exits 0 in 6.832s. Outer RCH exit 0, terminal delivery complete.
        Receipt: `.rch-tmp/rabs-static-e8083f9d-trj-admitted/run.jsonl`.
      - [ ] Pass all 30 canonical cases. The initial e808 preparation selected
        /home/ubuntu/.cargo instead of the earlier /scratch/tmp/rch-cargo-cache-trj
        and began rebuilding unchanged optimized dependencies. Its cancellation
        RPC times out (RCH-E504); supported recovery acknowledges terminal 255
        for build 30087403704156607. Only a partial Cargo build log exists;
        no test ran. An own-target process census confirms quiescence before
        reuse. A new result directory fixes that same existing Cargo cache
        explicitly is now admitted. Normal optimized tools compile in 14m55s;
        the actual test graph is compiling. Acceptance fixtures, comparison rounds,
        deadlines, profiles and assertions are unchanged; reusing compiler-build
        dependencies does not prewarm their independent caches or earn samples.
      - [x] Update README's opt-in/local-serving scope and the canonical
        environment documentation; preserve the source-bound qualification
        distinction and the fixed loader input's application-override refusal.
      - [ ] Integrate the newer d05cefb2 input projection and a1fe627c sealed-
        result continuation changes without mutating the active e8083f9d source.
      - [ ] Compile/check/strict-Clippy/fmt the merged daemon and worker; retain
        every new compiler or lint failure rather than inheriting e808's pass.
      - [ ] Run the projection/source-transfer/generated-input component cases,
        full relevant worker/daemon libraries, and live-result continuation
        receiver/TLS checks. Peer component reports do not qualify integration.
      - [ ] Bind matching tools at that merged cut for native Cargo/worker
        qualification, preserving the original deadlines, samples and assertions.
    - [ ] Repair the proven compiler/sandbox cause, preserve all original
      dispatch/replay/program assertions, rerun the focused case and then the
      applicable full canonical acceptance selection. Do not treat fallback,
      admission, successful transport or a local executable as an offload pass.
  - [ ] Exercise retained toolchain/runtime and private target roots with actual Cargo.
  - [ ] Local canonical dependency reuse and source invalidation across worktrees.
  - [ ] Real mutual TLS worker metadata execution, earned replay and no dispatch on hits.
  - [ ] Real archive execution, final delivered executable and observed program output.
  - [ ] Generated/native roots, propagated consumers, archive-byte and directory invalidation.
  - [ ] Pool occupancy/bypass, both worker slots and independent delivery ownership.
  - [ ] Wrong capability/pin, corrupt/partial output, lost ACK, cancellation and result-only recovery.
- [ ] Qualify shared canonical service and cross-edge authority (M6).
  The inspected live routes are host-local: main.rs constructs one CoordLive
  shared with its edge in-process; canonical service profiles expose a Unix
  socket and same-host input paths. Durable boot authority is already wired
  through coord_work/acquire_boot_authority and the mounted CAS; do not replace
  it with another authority mechanism. Passing local concurrent Cargo and real
  loopback TLS-worker tests does not establish remote edge attachment.
  - [ ] Compile the new persistent service and run its real concurrent Cargo fixture.
  - [ ] Two overlapping roots, third-root refusal, independent caller cancellation.
  - [ ] Wire authenticated remote edges to the existing configured authority,
    preserving source/SDK identity and independent subscriber ownership. A
    forwarded socket or a matching remote path alone cannot bind caller inputs.
  - [ ] One authority with independent edges; root permits and C-1 jobserver accounting.
  - [ ] Delivered binary, Cargo Fresh state, source invalidation and stopped-service refusal.
  - [ ] Two distinct edge hosts join one action lineage; coordinator restart/stale-offer fencing.
  - [ ] Final-subscriber drain and no leaked process, token, lease, pin or partial destination.
  - [ ] Run M6's original fifteen-agent multi-host storm with stock/current-RCH
    incumbents live in the same invocation and an A/A control. Preserve the
    >=2x stage threshold, useful-completion/tail and memory/pressure/transfer
    countermetrics. The >=3x final storm remains bd-hjhe3; local component or
    same-host throughput does not satisfy either distinct-host requirement.

### Current integration repair and execution TODO

**2026-11-02 native 5ab overlay follow-through (still open).** The frozen
`5ab9bd16-overlay-306203c1` run compiled the daemon, canonical harness and
doctor successfully, then ran all **1,435 daemon cases: 1,419 passed, 16
failed, zero ignored** (raw 101). Shutdown, selector and pipe controls each
passed 1/1; service sockets passed 12/12 and live doctor 4/4. CAS compilation
hit the original 10,800s limit in wrapper
`rchw-c6eb99ec-6a2a-43e7-88f6-94b3f30269ab`, build
`30080135327648060`. CAS tests, dependency guards and workspace QA are unrun.
Supported recovery acknowledged 255 and released/retired every ownership
component; this is a timeout receipt, not a compiler result. An independent
post-terminal audit matched 1,694/1,755 files plus the 61 exact policy omissions,
zero differences, five unchanged executables and no source-cwd process.
The original partial report has no aggregate exit or source-after field; it was
preserved without manufacturing either. Genuine 19-file results are in
`/Volumes/trj-data/rabs-shared5ab-native-results-20261102`, archive SHA-256
`879c320713d124d74956167fb7b3adb1bb8ba4fd9b9fb096e0f9b5978c85e4be`.
The complete
daemon log is `/Volumes/trj-data/rabs-shared5ab-daemon-lib-partial-20261102.log`,
SHA-256 `a54452d3739dd06af4be1a8da814c7640c924ce4abfdfe76add175c1fb82979d`.

The following repairs now pass on the complete frozen `8130e3c9` cut below:
473 key and 1,464 daemon tests, zero ignored, plus required workspace QA.
This validates these component repairs, not concurrent current-main changes,
real Cargo serving, fleet performance or release qualification.

- [x] Validate both stale target-family-owner fixtures against a fresh held
  family after cache recapture; retain checksum and healthy-seed assertions.
  - [x] Reopen the current family in each fixture; production owner fencing unchanged.
- [x] Align the workspace read-closure refusal assertion with the actual
  independently isolated compiler boundary; preserve all bypass negatives.
  - [x] Match the current refusal text; rejection and all bypass negatives remain.
- [x] Validate the immutable archive-DAG fixture through the remote codegen
  planner, with the original retained-mount and exact-output negatives.
  - [x] Correct only that fixture's planner selection.
- [x] Validate cancelled shared-work reaping without disrupting another key
  or accepting a replacement generation's stale capability.
  - [x] Handle a reaped, cancelled permit as CancelledBeforeStart; existing
    replacement-generation checks remain before any such classification.
  - [x] Add a positive native worker-thread case proving the other key still
    launches and joins and the cancelled key never probes a worker.
- [x] Repair and re-run all three source-planning cleanup cases: cancellation
  must release roots only after descendant closure, timeout/output bounds
  must kill/reap, and cleanup must work with no kill executable on PATH.
  Keep the original 500ms closure budget and operation/test deadlines.
  - [x] Candidate: signal a still-running unreaped group leader before the
    global procfs scan. An exited leader still requires membership inspection;
    complete closure and retained-root behavior remain mandatory. All three
    original native cases pass on `8130e3c9`.
- [x] Validate warmed generated capture with the required private operation
  parent and retain the canonical-root rebinding rejection.
  - [x] Make the positive fixture's operation directory mode 0700.
- [x] Validate publication drain across the real per-connection request cap;
  retain acknowledged-publication ordering and the original overall deadline.
  - [x] Renew the fixture's session at MAX_REQUESTS_PER_CONNECTION (64);
    the failing native trace contains exactly 64 warming replies.
- [x] Validate both output fixtures with required dep-info read closure;
  retain absolute-destination fencing and the elevated-evidence refusal.
  - [x] Request dep-info,link in the two positive fixtures; no adapter guard changed.
- [x] Resolve the missing-OUT_DIR native-archive policy from the actual
  foreign-root contract; do not weaken a negative or reject legitimate Cargo
  consumers merely to turn the fixture green.
  - [x] Trial production fix: require this package's own OUT_DIR for
    explicit native -l directives. Search-only propagated roots still admit
    consumers without a build script; retain the original missing-OUT_DIR
    rejection assertion and existing foreign-root positive tests unchanged.
    **Rejected after the complete key run below; manually revert only this
    added restriction in the shared tree. Both existing assertions stay intact.**
  - [x] Compile the repaired key test library natively (0, 621.692s) and run
    the unchanged foreign-root controls 2/2 plus native-modifier policy 1/1
    (all zero ignored). This selects three of 473 key cases; it is not the
    full key suite, the daemon preflight regression or actual Cargo execution.
    Genuine logs: `/Volumes/trj-data/rabs-daemon16-key-controls-20261102`.
  - [x] Run all 473 cases from that already-built frozen key harness, including
    ignored cases, in a separate strict one-slot managed job. Bind its original
    Cargo artifact, executable hash and complete frozen source before/after;
    retain the raw exit and any failures. This adds no daemon, serving or
    performance qualification and does not modify the running daemon job.
    Actual raw 101: **472 passed, one failed, zero ignored**, 24.407s.
    `workspace_native_consumers_retain_foreign_trees_without_gaining_cache_authority`
    fails its unchanged positive named `static=answer` assertion. The added
    ownership restriction is therefore not accepted. Both full frozen source
    audits match 1,694/1,755 plus 61 exact omissions; original and retained
    harness hashes are unchanged. Build `30090363205058948`, wrapper
    `rchw-2e1793f9-f900-45e2-b9e6-2338645afb51`, terminal 101 acknowledged,
    outputs retrieved and every ownership component released/retired.
    Genuine local results are the existing probe's
    `.rch-tmp/rabs-key473-proof/{run.json,list.log,tests.log}`;
    tests log SHA-256 `aaf5234e4f4eb689765f5e0cf150df40bb5fad34963465321dcbfd2a27ac111e`.
  - [x] Resolve the conflicting named-foreign-archive positive and missing-own-
    OUT_DIR preflight negative using the retained producer-record contract;
    neither existing assertion is weakened. Raw request planning now requires
    its owner, while retained-key validation still admits complete foreign
    archives. Both original assertions and all 473 key tests pass on `8130e3c9`.
    The old `99d3bafa` cut retained the rejected trial and remains rejected.
  - [x] Compile and run the corrected frozen key source. Source
    `85dc06ed-overlay-99d3bafa-key-owner-rollback-4868e0d18f29b3c7f5a2bfa49738c76ed030127fb1c1722b45a0ebd11def2f68`
    differs from the complete 1,755-file `99d3bafa` capture in that production
    guard alone; both conflicting existing tests remain byte-identical.
    First attempt `30090363205058949` exits 97 before Cargo: my extracted
    snapshot lacks Git metadata, so RCH's existing tracked-source protection
    cannot preserve six `rabs-wkr/src/target_cache/` source files against
    `target_*/`. The strict source audit catches all six, not a product-test
    failure. Retain that report and acknowledged/released terminal receipt.
    Add only a private main-branch index containing the exact 1,755 manifest
    paths; no source bytes, filters, omission allowance or Git commit changes.
    The next source audit matches 1,694/1,755 plus exactly the original 61
    omissions. Both 20G storage guards pass.
  - [x] Corrected cut build `30090363205058950`, wrapper
    `rchw-55bf8387-d024-4763-8c3b-8d5fa5c4a0ae`: actual locked/offline key
    build 0 (172.994s), **473/473 tests passed, zero ignored** (11.555s).
    Test-name sets exactly equal the rejected run's 473 names; its original
    failed foreign-archive positive now passes. Timing is not a speedup claim.
    Both full source audits and the 23,723,832-byte executable are unchanged;
    harness SHA-256 `20000c142e54a9b93c3d8da2b7723adb02089e33a3df383e7bd32196fed6c9d0`.
    CLI exits 0, retrieves results, acknowledges terminal state and releases/
    retires every ownership component. Actual report:
    `/Users/jemanuel/.local/state/rabs-key-owner-rollback-20261102/source/.rch-tmp/key-owner-rollback-indexed-proof/run.json`,
    SHA-256 `0439a6b24df7d476a428508b7178a3bb98c6543562b8d7e802c369f0caacfb16`.
  - [ ] Finish mandatory workspace/all-target check, strict Clippy and native
    fmt for that corrected cut. A new strict one-slot managed job (session
    86721, 10,800s compiler budget) runs all three with the original gates,
    standard Cargo cache locking and full source audits. The separate daemon
    development cache/source remain intact. Local corrected-cut fmt passes 0;
    this is not an aggregate native QA verdict or daemon acceptance.
- [ ] Validate consistent output-option refusal text from preflight and full
  planner while preserving identical unsupported-option rejection.
  - [x] Use the error's Display representation in the full planner.
- [ ] Validate both build-script placement/key fixtures with complete captured
  directory witnesses and all original key-equality/inequality assertions.
  - [x] Include the empty generated directory in the synthetic input witness.
- [ ] Compile and run the real-runtime-Cx actor test without test-internals.
  - [x] Preserve the original named test and all four assertions using a
    runtime task's Cx; remove only the dev feature and Cargo-generated lock
    edges. Locked metadata resolves proc-macros,tls; this is not compilation.
- [x] Freeze a combined source containing these repairs. Source
  `85dc06ed-overlay-99d3bafa`, 1,755 files / 61 unchanged policy omissions,
  archive SHA-256 `ab4e464dac207229119f05d49bac8e260727874ac069527af6fea8452442ed6c`.
  It preserves the complete coherent shared capture plus the native owner fix
  and updated TODO; it is not a clean Git or official RCH-generated receipt.
  CSS unpack reverified 1,755/1,755; native compilation remains pending. The previously staged
  three-file `real-cx-locked5ab` capsule is unrun and does not cover the later
  repairs; do not use it as combined acceptance.
- [x] Preserve current terminal/ACK, genuine logs, original failures, exact
  source-after audit and binaries before reusing its Cargo caches.
  Actual SHA-256s: acknowledged journal `e9e548d565295c5004b5b43ac205355a250be981ac9d95b1f1b6157485b37999`,
  partial run `53dd07c33a72047a5eeb7a1460105daa986ff3dd2de077553969da4a53d7bdf6`,
  independent post-terminal source audit `7922bc5a7bc1d72b9a1b9957823c40518ab07f691b1942d781de8e08cf4cebb9`.
  The successor must preserve the old harnesses before changing shared caches.
- [ ] Run the combined native daemon and targeted regression cases, then the
  required workspace/all-target check, strict Clippy and fmt. Keep all original
  dependency budgets and record any remaining losses without suppressions.
  - [x] Admit the fresh snapshot through managed RCH, wrapper
    `rchw-baf4378c-d7e9-4c8b-82b4-cbf7b26b36f1`, build
    `30080135327648098`, original 10,800s / one slot. Source audit is
    1,694/1,755 plus 61 exact omissions / zero differences; three storage
    guards and locked native metadata pass. Key controls above pass; the
    normal-feature daemon build subsequently fails 101 (9,179.186s): my
    reconnect-fixture edit scoped `hello` inside the closure, but the later
    sealed-endpoint handshake still uses it. Compiler E0425 at
    `completion_reservation_tests.rs:792` is retained in
    `/Volumes/trj-data/rabs-daemon16-compile-error-20261102.log`.
    All new daemon regressions and full daemon/doctor execution are unrun.
    No aggregate pass exists.
  - [x] Correct only that `hello` scope in the shared tree and isolated cut:
    move the identical JSON value immediately before the reconnect closure.
    Preserve the later sealed-endpoint assertion, every ACK/publication test,
    the 64-request server cap and all original deadlines.
  - [x] Stop only my obsolete `99d3bafa` daemon and `4868e0d1` quality runs
    through supported exact-wrapper cancellation, after retaining the actual
    compiler 101. Both recover at 143 with terminal acknowledgment and all
    ownership released/retired. The quality cancellation initially reports
    unconfirmed; supported recovery settles it. Its check/Clippy/native fmt
    have no completed result. Both partial run reports stay partial.
  - [x] Independently audit both physical source trees after recovery and
    before Cargo-cache reuse: each matches 1,694/1,755 plus the exact 61
    omissions, zero differences. Actual combined audit SHA-256
    `401658d6cf6cf649d1a3981053cf619e4120a126c9e0d2f9dec99e5b627386e4`;
    daemon terminal journal `352d03534ca896a18ce14530992be09929ad5c1c7231847705d401a8d33ee64a`.
  - [x] Freeze the next full cut
    `85dc06ed-overlay-99d3bafa-owner-rollback-hello-scope-b737841743340502d5d16537cbbdeee3ffb8e4dd296ec88fa23c41b14a74f5d0`.
    Exactly two source files differ from `99d3bafa`: the rejected native owner
    restriction is removed and the handshake value's scope is corrected.
    No existing test/assertion/limit or manifest changes. Source manifest
    SHA-256 `e052b886887e2a5e898ebba84d1a165afcdf0f6b4ce52dbce394373d0322836f`;
    immutable driver `24177b4044a5f5779cd81e5a223ffc8478e2dcc561f4aea75ad2b49612877276`.
  - [x] Complete that new strict one-slot, 10,800s managed job (session 91139):
    fresh complete key suite, original daemon regressions/full suite, doctor,
    and required workspace QA. Build `30090363205058952`, wrapper
    `rchw-61a2a18c-3337-40f3-beed-8ada8f7bb20f`, actually compiles the daemon,
    canonical and doctor harnesses (0, 104.175s) with normal Asupersync features.
    Full key 473/473, actor 1/1, three cleanup cases 3/3, cancelled-worker and
    replacement-generation 1/1 each, shutdown/selector 1/1 each and doctor 4/4
    pass, all zero ignored. The old native-OUT_DIR negative remains red.
    Full daemon: **1,460/1,464 passed, four failed, zero ignored**, raw 101,
    78.277s. Every one of the prior 1,435 names remains in the new list.
    Workspace check (876.37s), strict Clippy (269.01s) and native fmt (7.94s)
    exit 0. Raw 101 results retrieved and terminal acknowledged, all ownership
    retired. Complete source-after audit and every executable remain unchanged.
    This remains a frozen cut, not current-main or release qualification.
  - [x] Validate the four remaining native failures on the next corrected cut:
    - [x] Keep both original native-library assertions unchanged. Apply the
      missing-OUT_DIR check to raw request planning/preflight, where producer
      ownership is not yet retained; leave complete foreign-tree key validation
      intact. Add a cross-layer negative to the existing key positive case.
    - [x] Preserve pure-codegen read-closure refusals, and give metadata
      candidates the full output adapter's precise refusal before that gate.
      Keep the existing output-option differential assertions unchanged.
    - [x] Make all five mapped backing directories in the warmed generated
      fixture explicitly 0700. Actual failure is a group-writable backing
      ancestor under the test umask; production path ownership checks stay strict.
    - [x] Reopen the empty-metadata fixture's CAS with its persisted
      `workspace-lineage-fixture` cluster identity, matching its existing
      restart peers. Keep old-authority invalidation and producer-count checks.
    - [x] Preserve the exact preimages in
      `/Volumes/trj-data/rabs-four-native-failures-before-20261102.tar` and
      capture a full 1,755-file cut with exactly those five source-file changes:
      `85dc06ed-overlay-b737-four-native-repairs-bc9abda79a1c0791c1c75a6bf80feaab744ceed4966a2bdebc7594edadc35d9c`.
    - [x] Build that corrected key crate and run all 473 cases: exit 0,
      **473/473 passed**, zero ignored, same test names. Build
      `30090363205058953`, wrapper
      `rchw-4e7a5dfb-5765-4024-a86d-d0dbe90a9387`, source before/after and
      executable unchanged, results retrieved, terminal acknowledged and all
      ownership retired. Original retired harness is preserved before cache
      reuse. Report SHA-256 `ad89f6fd78a579e62e458848a9073a5927cfaf99883f42d482525e69d1824621`.
    - [x] Complete the fresh corrected native run, build `30090363205058954`,
      wrapper `rchw-84809c27-bfc3-4c53-aef9-e3109528eccd`: all four original
      regressions now pass, key 473/473 and doctor 4/4 pass, zero ignored.
      Full daemon **1,463/1,464 pass, one fails**, raw 101 (76.83s), with all
      prior 1,464 names retained. Workspace check (249.28s), strict Clippy
      (255.39s) and fmt (7.55s) exit 0. Source/executable audits unchanged,
      45 result files retrieved, terminal 101 acknowledged and all ownership
      retired. Actual failed runtime result remains preserved.
    - [x] Inspect the new failure, `missing_read_evidence_is_rejected_by_preflight_and_the_full_planner`.
      The precise metadata output refusal incorrectly preceded the required
      read-evidence refusal. Move it after that check; leave every test and
      assertion unchanged. Freeze all 1,755 inputs with only that source-file
      difference as `85dc06ed-overlay-bc9-read-evidence-order-8130e3c94433c7e68550cfdb45b2c9a5e5c23aad9f7eee40c8d6e5e63bdfe5fd`.
    - [x] Once the predecessor is acknowledged and releases its cache, build
      and run the new preflight regression, all previous controls/full suites
      and mandatory workspace QA on that exact corrected cut.
      Build `30090363205058955`, wrapper
      `rchw-77611d63-77cf-4c64-8fff-56174f0b1a93`: **473/473 key, 1,464/1,464
      daemon and 4/4 doctor pass**, zero ignored; every prior daemon name remains.
      All named actor, cleanup, cancellation, generation, original four repairs,
      missing-read-evidence, shutdown and selection controls pass. Workspace
      check 0/247.24s, strict Clippy 0/250.80s, fmt 0/7.29s. Source before/after
      matches 1,694/1,755 plus the same 61 exact omissions, zero differences;
      every original/retained executable hash unchanged. CLI exits 0, outputs
      retrieved, terminal acknowledged and all ownership retired. Actual report
      SHA-256 `4c4ecbf8b54cb3f03924a91d702182148af9a5031f898a2ffec34dcce249a722`;
      terminal `55c6de8e73c4f92c82ed6481b7a47d7fe1c1062d59fddcb10f69a14b91c1ea40`.
  - [x] Separately check the current shared tree's workspace formatting. Its
    first run found two formatting diagnostics in newer concurrent
    `rchd/src/workers.rs`; manually correct only those two whitespace hunks,
    compare against the saved preimage, and re-run `cargo fmt --check` to 0.
    File SHA-256 `9641c204be4fae617ca7ed07c2ce22b7415df2db1d492c8ecadfdbb814ad23b9`.
    This file already differed from the frozen snapshot before formatting;
    this is a shared-tree format result, not frozen native QA or runtime proof.
- [ ] Re-run real Cargo acceptance with matching tools after native regressions
  settle; no unit-fixture result closes M6, S7, A012 or the fleet/storm gates.
  - [x] Prepare and submit a separate strict managed job on the identical
    frozen source. Reserve two slots for the original two-root overlap case;
    each compiler remains `-j1`, all original test/deadline/namespace gates stay.
    Before shared-cache reuse, validate the actual successful predecessor ACK
    and preserve its four harnesses and daemon outside the cache. Build all
    four matching development binaries: daemon, wrapper, worker, Cargo-root helper.
  - [x] Execute the original persistent-service overlap/cancellation/private-
    target reuse case with matching development binaries. Actual **0/1, raw101**,
    121.42s: `toolchain capture interrupted` at the existing 120s warmup bound,
    before reaching overlap/cancellation assertions. The prior optimized404
    failure remains preserved too; no cause is inferred from host contention.
  - [ ] Resolve that warmup blocker and pass the original service case, keeping
    its full selected toolchain and all original budgets/assertions.
    - [x] Profile the original service case with retained optimized404 tools:
      **0/1, raw101**, libtest136.53s, complete observer140.68s. Capture is still
      copying the full selected installation, including cross-target libraries
      and HTML documentation, at the deadline. Early samples are cached; later
      samples include substantial disk reads. Kernel CPU dominates the observed
      copying thread; measured cgroup throttling and memory-limit/OOM events are0.
      This is diagnosis of old404, not acceptance of repaired tools or a speed win.
      Build `30091812672634931`, wrapper
      `rchw-37d7c934-8383-4e21-ae0a-bf15954820c1`: five result files retrieved,
      CLI101/terminal ACK/all ownership retired; original and copied binaries
      unchanged. Report `90ceedd81b2cd437f36ea797776e817087960e6293e82f21249bf4a7bd1730ac`;
      actual 22 process samples `67fd6deb4b1c18f8c566152f31cf859e851e857f275dbbf4f19f8aaebed7f720`.
      First launch never executed because its source-lock supervisor terminated;
      its separate103/ACK/preparation-cancelled receipt is retained too.
    - [x] Implement a bounded read-ahead candidate: at most eight anchored
      descriptors and 1MiB advice per file; every selected byte is still read
      and hashed, the actual copy independently rehashed, and all original
      ownership, mutation, cancellation, namespace, size and deadline checks stay.
      Add a complete wide/empty-file positive and queued content/replacement/
      cancellation negatives without changing any original assertion or test.
    - [ ] Compile and run frozen cut
      `85dc06ed-overlay-be324-toolchain-read-ahead-92abde131a5acb43ee1c0edf45d250bdbbf950c0bef5302eed0687e187a0a8f6`:
      all18 real-filesystem names, including explicitly running the original
      installed-rustc capture/compilation case; workspace all-target check,
      strict Clippy and formatting; source/harness before/after and terminal
      receipt. Complete1,755-input manifest
      `5e9c296453efdd26ae5e10741153a555b52a7da581486fe199b8110631a64ca9`,
      two-pass verified, differs from be324 in exactly two manually edited files.
      Its first two RCH launches both stopped before execution with a terminated
      source-lock supervisor; genuine terminal receipts confirm cancellation
      settled and all ownership retired, no test body ran. DSR then passed source
      and storage checks and copied the development cache in233.20s, but my setup
      asserted0700 after preserving the source cache's actual0775 mode. That
      setup failed before compilation; frontend6/native1, no realfs or QA pass.
      Partial report `caa68b04f0e6cc8ed73f7ffeb1f9b6febf0dad5dad474036456442dae43528c2`
      remains without aggregate exit or source-after.
    - [x] Correct only that owned-cache setup: verify the completed copy's actual
      prior report, retain its existing files, make the new owned root0700, and
      make only the new quality copy private too. Select the actual ELF Cargo
      inside the explicit native DSR job. No source cache, product guard, test,
      assertion or runtime deadline changed. Full source/engine verified again.
    - [ ] Complete corrected DSR run
      `1a54317c-95fd-423d-b8ad-92888562f0f4` (session32117): source-before
      1,697/1,755 plus58 allowed metadata omissions, zero differences; both
      original storage guards0, private quality-cache copy0/220.78s. Actual
      realfs build0/374.80s and full18-name list verified. All17 nonignored
      filesystem cases pass; the original ignored installed-rustc case is
      explicitly run and passes1/1 in397.40s after capturing the full selected
      installation and compiling with its retained rustc. The run then reached
      its original3,600s orchestration deadline: managed FAILED18:46:35UTC,
      native timeout5/frontend6, target duration3,779s including preparation.
      Workspace all-target check is interrupted; strict Clippy/formatting are
      UNRUN. No aggregate/source-after pass or artifact. Partial results are
      retained at `/Volumes/trj-data/rabs-read-ahead-timeout-results-20261102`.
      A fresh full `/proc` scan finds no remaining owned cache/compiler process;
      no cancellation, peer interference or manual lock removal was needed.
      These18 actual passes
      do not establish the120s service startup budget or a speed improvement.
      Earlier failed inputs/results remain untouched in separate directories.
    - [ ] Use the existing `scripts/test_rabs_live.py` on this exact frozen
      cut for the next actual runtime proof, with matching development tools
      selected from Cargo JSON artifacts. Predeclare all10 worktrees cases
      (six real Cargo cases and four binary-selection controls), then each of
      the original service, cross-worktree and Cargo/TLS cases exactly once.
      Compile the canonical harness from current source too. Preserve full
      original toolchain, namespace, sampling and120s/300s product deadlines;
      neither green Cargo fallback nor frontend preparation counts as worker
      execution. Retain binaries/results outside DSR staging and bind source
      before/after. Finish mandatory workspace check/Clippy/fmt on this cut.
      The next development orchestration budget is explicitly10,800s; the
      previous optimized3,600s timeout remains a loss, not a passed budget.
      No optimized-profile, full57, fleet, net-speed, soak or release claim.
      Submitted native-only DSR tool `rabs_current92_live_development`, version
      `2.1.34-rabslive.92abde13`, session51698. Source1,755/1,755 and frozen DSR
      engine409/409 reverified before launch. Select immutable existing-runner
      driver `08c41c66ec242b73298700037672790aed1981949db14ee68dcd0dcddd351bc2`.
      `DSR_KEEP_BUILD_STAGES=1` preserves this attempt's private registry path
      for future reuse. Old compiled caches embed `/home/ubuntu/.cargo`; that
      filesystem now has10.19% free, below14%, so no writes are made there.
      Managed dependency copies stay on the healthy ZFS volume. Runtime and
      workspace-check phases did not run: this batch was deliberately retired
      at20:11:32UTC after the same-commit duplicate-runtime repair below passed
      its real production graphs. Managed FAILED20:11:33, frontend130/target130;
      worker result receipt is missing/invalid, so no native terminal receipt
      is invented. Four storage checks0; binary preparation interrupted; all10
      worktrees and3 canonical cases UNRUN. Partial results retained in
      `/Volumes/trj-data/rabs-current92-existing-runner-20261102/interrupted-results`.
      Foreground-group ownership was verified before the supported SIGINT.
      Fresh full `/proc` cache scan at20:16:48 finds no owned writer; retained
      Cargo home is0700 with no ambient config/credentials. No peer, shared
      daemon, slot, priority or pressure threshold was changed.
    - [ ] Rerun the unchanged service case with matching current tools; compare
      incumbent and candidate in the same invocation before claiming a speed
      benefit. Preserve losses. Source-cache warming by these diagnostics must
      not be described as cold-start qualification; do not trim the toolchain.
  - [x] Pass genuine cross-worktree local-cache qualification, invalidation,
    build-script/proc-macro and forged-request controls in its existing case:
    **1/1, zero ignored, 1055.53s**. All three initial fresh-target compiler
    samples execute; the next worktree earns its two installed dependency hits;
    changed source invalidates, and real project executors cannot forge authority.
  - [x] Execute the original actual Cargo/TLS worker case: **0/1, raw101**,
    295.74s. Cargo itself succeeds, but the unchanged assertion requires four
    actual worker executions and observes zero. All four units report
    `edge runtime cohort: runtime cohort invalid: nonabsolute or unrepresentable ELF library path`;
    dependencies execute/commit locally and workspace units pass through.
    Successful Cargo fallback is not remote-worker acceptance.
  - [x] Retrieve actual runtime results and acknowledge terminal ownership:
    build `30090363205058956`, wrapper
    `rchw-d5b71c27-28b0-447b-aceb-2d8346a3f71e`, CLI101, all ownership retired.
    Four matching normal-graph development binaries compile in 565.40s; actual
    Asupersync artifacts have no test-internals. Full canonical list is now 57;
    this run selects three, **one passed/two failed**, all zero ignored.
    Source before/after matches 1,694/1,755 plus the original 61 omissions;
    every retained tool/harness/daemon remains unchanged. Actual report SHA-256
    `7c0bd56218d50ed27683f0a2b809f7f66cfddf7b6d884fa3598a88db650656e5`;
    terminal `13959a440edbfccabdfb10c041eb642bb71285ef7ef739e8f9518b9685ea716f`.
  - [x] Reproduce the ELF refusal with real `ldd` on the exact pinned rustc.
    Its driver resolves through `bin/../lib`, and LLVM through
    `bin/../lib/../lib`. These normal Rust RPATHs conflict with the strict
    generic parent-component refusal. No TLS transport pass is claimed.
  - [x] Apply a candidate retained-toolchain-only correction in
    `rabs-sandbox/src/runtime_cohort.rs`: every traversed canonical prefix must
    remain in the complete held toolchain; generic host-parent, relative,
    unresolved, ambiguous-name and interpreter traversal refusals remain.
    Existing assertions stay; add one owned-root/deduplication positive with
    five negatives including escape-and-return, symlink escape and empty segments.
    Gate admission split: newly admits contained standard Rust DSO RPATHs;
    continues refusing unbound and external traversals. This needs native proof.
  - [x] Compile and run that first corrected full cut
    `85dc06ed-overlay-813-retained-elf-paths-de5efa663fe6e00cba17a964549ae0d290c3e31f3e6e0e568e4ffe5b294549ed`:
    all runtime-cohort cases, all 473 key/1,464 daemon cases and previous
    controls/doctor, then required workspace compiler/strict-Clippy/fmt checks.
    Manifest `9c16daf7d1725ffa9b3b72c258ea9368152b8449e95d5d920dcccbee74ba7f45`,
    immutable driver `d7093575de045093b0e81bd1274710ba1b980c26aae97e6bad889ea43925eb3a`.
    Build `30090363205058957`, wrapper
    `rchw-b588e4db-a599-4a12-a574-0d11703c1636`: new RPATH positive and old
    strict-refusal case pass; all 27 cohort tests run, **21 pass/six fail**,
    zero ignored. All six fail on their positive retention parent's ownership/
    privacy precondition. Key 473/473, daemon 1,464/1,464 (78.10s), doctor4/4
    and all original controls pass; every old daemon name remains.
    Preserve all five executable copies before stopping ONLY this owned job's
    superseded workspace checks. Actual cancellation143/ACK retires all ownership;
    compiler check interrupted, Clippy/fmt unrun. Original partial report still
    has no aggregate exit or source-after. Separate post-terminal physical audit
    matches 1,694/1,755 plus 61 omissions, zero differences, all cached/retained
    harness and daemon hashes unchanged. Partial report SHA-256
    `5e8543252163f1846fb5fa6ab0bc0e476c8c4fe52caf6fd535a1da685a52a12b`;
    separate audit `1d5b93849c98a8acb081ca9f96c940067ac37be128763bbf743ba29097770da0`.
  - [x] Correct only the six positive fixtures to use atomic private directory
    creation, and make the new parser fixture private too. The pinned library's
    default temporary-directory permissions are 0777 before umask; select 0700
    explicitly through [Builder::permissions](https://docs.rs/tempfile/3.25.0/tempfile/struct.Builder.html#method.permissions).
    Production privacy checks remain unchanged. Add an explicitly 0770 parent
    that must still be rejected. Production Rust before cfg(test) is byte-
    identical to the preceding candidate; all original assertions remain.
  - [x] Freeze the complete resulting cut
    `85dc06ed-overlay-de5-private-runtime-fixtures-be324720b65da5e86a5a21f79f213652b47715934d9e5ffc464b7882e6c3c52f`
    (manifest `a97d6fb709ffe8ef383a39b6ab5cdc16afe299fd75e712c57d99a5a34cae1707`)
    and independently compile/run all **27/27 cohort tests, zero ignored**,
    7.25s. Build `30090363205058958`, wrapper
    `rchw-c5391486-3bed-433f-8794-fc4ac11d10c5`: CLI0, six result files retrieved,
    source before/after and executable unchanged, terminal ACK/all ownership
    retired. This scoped pass does not substitute for full QA or actual TLS.
    Report SHA-256 `acfc2e64cb667443b1085aa2f246a6131479d9eaab441761fe32644d82573946`.
  - [x] Complete fresh native tests and compiler validation of that corrected cut: build
    `30091812672634881`, wrapper `rchw-63aa0886-2836-4b9b-927f-8bf12e10aece`,
    strict one-slot 10,800s job (session34196). Actual **27/27 cohort, 473/473
    key, 1,464/1,464 daemon and 4/4 doctor pass**, zero ignored; all prior daemon
    names and original controls retained. Workspace check0/304.16s, strict
    Clippy0/260.55s and fmt0/7.24s. Source before/after matches 1,694/1,755 plus
    the exact 61 omissions, zero differences; every original/retained executable
    stays byte-identical. CLI0 and 55 result files retrieved. Actual 53-command
    report SHA-256 `d33a28c467a541beb67a3c4f8231983acc5f69730398311b30ed76a3901969e0`.
  - [ ] Establish the original unit job's remaining custody status without
    manufacturing a journal. After the long input pause, its local lease JSON
    is absent; supported same-ID recovery reports RCH-E504. The exact public
    daemon tuple query returns HTTP200/completed for the original wrapper,
    build and worker with exit0; raw body SHA-256
    `8b263625dfa2beff31e1cc34afd1ba6f3f8e704057cfee1b87bfc00fcec638fa`.
    This confirms completion, not source retirement. The passing native tests
    and source audit remain valid; no local terminal-ACK claim is made.
  - [x] Preserve the first optimized DSR setup failure on old813:
    run `18488377-bd18-4054-ac6f-b290cc0ef718`, frontend6/native1 before Cargo.
    SBH observes 13.9103% free below its unchanged 14% pressure floor, despite
    passing the absolute 20G need. Source-before is 1,697/1,755 with 58 omissions
    all within the original 61 metadata exclusions, zero differences. The report
    remains partial: no compilation, runtime, aggregate exit or source-after.
    It is an ordinary dirty-worktree development build, not strict release proof;
    DSR's generic purpose/publishable metadata is not publication authorization.
  - [x] Select an independently healthy build filesystem on the same worker:
    new private `/bulk/rabs-lilacshore-native-20261102` on ZFS, 10.89TB free,
    68.69%, SBH original 20G/pressure checks pass. Fork the three Cargo caches
    there without deleting or changing the old caches. Existing XFS reflink
    controls and their storage guard stay on XFS; `/tmp` is unchanged.
  - [ ] After corrected native QA, build matching optimized tools via DSR on
    that qualified storage and rerun the original TLS and service cases with
    the same complete selected toolchain, namespace checks and deadlines.
    No full57, optimized-overhead, fleet, soak, signing or release acceptance yet.
    Execution uses a separate complete be324 working-tree snapshot and private
    DSR configuration with build/cache/compiler-temporary storage on the healthy
    ZFS volume. Original real tests still use `/tmp`, their complete selected
    toolchain and existing deadlines. Fresh DSR host health is0. Its actual
    completed native-QA report and exact daemon completion are bound by hashes;
    the missing local ACK stays explicitly unavailable. Only hash-checked
    read-only harness copies are used; no predecessor source/cache/output is
    mutated. An initial failed receipt-staging attempt left an empty terminal
    input, preserved and unused; the selected new runner reads the genuine
    completion response instead of synthesizing an ACK.
    DSR run `72a0d36f-101d-42a0-9afb-36eb572027f6` actually FAILED at17:09UTC:
    its host build reached the default3,600s limit, native timeout5/frontend6.
    All four storage checks0 and source-before1,697/1,755 plus58 allowed metadata
    omissions are valid, but the four-tool build is partial and **all three
    original Cargo cases are UNRUN**. No artifact or source-after/aggregate pass.
    Partial report `a7e5f01ef63222efe0f93bdf6471da95cb3d754475a0792f6d0510d4cfb1c94b`.
    My monitoring incorrectly used the still-live compiler process as evidence
    that DSR remained active through17:34; terminal state disproved that, and
    the error was disclosed to the user. The old Cargo/compiler processes were
    absent at17:37. A separate post-timeout source audit attempt also failed;
    no successful after-audit has been fabricated. Future monitoring must read
    managed terminal status alongside native process/log progress.
  - [ ] Exercise the public `cargo rabs --rabs-canonical-local` launcher with
    those exact DSR-built tools, separately from the native harness. Copy the
    frozen hello-world fixture and launcher verbatim into a new private test
    project; retain their source hashes and native operation profiles.
    - [ ] Run the real fixture program and require its two original output lines
      plus actual Cargo/native completion0. Closed stdin selects `/dev/null`;
      keep full namespace/toolchain capture and advisory diagnostic policy explicit.
    - [ ] Run `test --no-fail-fast -- --include-ignored --test-threads=1` and
      require both original intentional failures, 11 passed/two failed/zero
      ignored across the original 13 unit/integration cases, plus the one
      passing doctest (12 passed/two failed in total), and Cargo exit101
      preserved through the actual public launcher.
    - [ ] Retrieve both raw streams, actual operation reports and source/tool
      before/after hashes; retain the managed job's terminal receipt promptly.
      These no-dependency cases prove launcher/run/exit behavior, not TLS,
      dependency-cache serving, release authorization or fleet qualification.
    - [ ] In the same invocation, execute stock Cargo run/test controls on the
      identical copied fixture with separate fresh target trees. Report cold
      no-dependency startup overhead and both paths' original output/counts/exits.
      One observation per path is a usability diagnostic, not representative
      workload, statistical speed, throughput or release qualification.
  - [x] Read-only prerequisite inventory on distinct Linux hosts `trj`
    (`threadripperje`) and `ts1` (`thinkstation1`): bwrap, cc, ar and OpenSSL
    resolve on both; no RABS tools resolve on either login PATH. Actual basic
    user/PID/network namespace probes with read-only `/` and `/usr/bin/true`
    exit 0 on both. This is neither full production sandbox support nor
    cross-host RABS execution/singleflight/authority/performance proof.
    At this probe ts1 `/tmp` has 9,538,531,328 bytes free, below the current
    20G guard; its NAS has 15,870,990,163,968 bytes free. Select and measure
    a qualifying real temporary/state filesystem before any such run; do not
    lower the guard. No daemon, slot, priority, active job or worker setting changed.

**Same-commit runtime deduplication — A012 draft, separate from92 acceptance.**

- [x] Identify two source identities for Asupersync0.5 and its three Franken
  helper crates. Published provenance names the same exact78b64636 commit used
  by RABS. Verify all published files against that checkout:967 Asupersync
  files plus3/6/2 helper files match, including original manifests. Only
  Cargo-generated package lockfiles and publish metadata differ; dependency
  package lockfiles do not select this workspace's resolved versions.
- [x] Manually patch the root manifest to use that existing exact Git revision
  for all four crates. Generate Cargo.lock with Cargo. Restore four unrelated
  patch-version upgrades Cargo proposed; no package/version is added. Remove
  the four duplicate registry identities and now-unused itertools0.14 only.
  Preserve every pre-existing working-tree change; primary Git index untouched.
- [x] Freeze separate complete cut
  `85dc06ed-overlay-92ab-unified-runtime-272b3ab0518d4c70546abeb3907b4036cf63debe6ac015e66375d46ffe797a5e`:
  exactly Cargo.toml/Cargo.lock differ from92;1,755/1,755 files match in two
  independent passes. Manifest
  `8102ecddfb1cfb185ca37ee554814f4614b2bd867cdaa0628b08820ff7621d86`.
- [x] Validate actual Linux production graphs for daemon, worker and wrapper;
  all three Cargo commands0. Daemon and worker resolve one exact78b64636
  Asupersync identity with `proc-macros,tls` only; wrapper has no runtime.
  All three helper crates resolve the same Git revision; forbidden features
  remain absent. Source before/after1,755/1,755, zero differences. Actual graph
  report SHA-256 `cbad054b58caa24bbe2998ea1d7d77f29084bbb1c5a5332a82e6bd678c9d907f`.
  This is metadata/configuration proof, not compilation or runtime acceptance.
  Mac offline probe lacks cc1.4.6; its Cargo
  cache is below the storage floor, so no further downloads there. First native
  metadata probe times out after50s with no graph result. A fresh private
  download/index/Git cache on healthy ZFS avoids sharing active-build cache
  ownership; no compiled target cache is copied. The successful three graph
  commands take353.59s/14.45s/3.88s including cold preparation; earlier losses
  stay retained. XFS remains below its unchanged14% floor at13.8069%.
- [ ] Compile this new cut and run workspace all-target check, strict Clippy,
  formatting and existing feature-profile/budget tests without changing caps.
- [ ] Requalify matching tools with existing real Cargo/worker/service tests,
  then the public real-repository canary and private opt-in installation.
  Native-only DSR run `8611f202-a65c-459c-a42d-5d2daeba1d2e`, tool
  `rabs_unified_runtime_development`, version `2.1.34-rabsunified.272b3ab0`,
  session88582 is submitted after genuine predecessor terminal/cache quiescence.
  Source1,755/1,755 and frozen engine409/409 reverified. Selected immutable
  driver `b88909bb4e3ddb8c391b349d952a52e418f0f3ae5876da29e58ffa5eeb2aac72`
  builds matching tools and runs all10 worktrees plus the original3 exact
  canonical cases; all27 cohort/473 key/1,464 daemon/4 doctor cases, original
  feature-profile/budget tests and workspace check/strict Clippy/fmt follow.
  Same declared10,800s orchestration; original120s/300s product deadlines stay.
  Reuse the retained owned private Cargo source cache, with no ambient config
  or credentials; current `--locked` graph and actual artifact features remain
  checked. No strict release cache-isolation claim. All execution results are
  pending until actually observed. Keep92 and earlier adverse outcomes distinct.
  Deduplication
  is maintenance until an unchanged same-invocation incumbent comparison shows
  useful end-to-end improvement; no speed, release or A012 closure claim yet.
  - [x] At23:11UTC, confirm managed8611 is still running and actual Cargo has
    passed Asupersync and fsqlite-core. All10 worktrees and3 canonical cases
    remain unrun; compilation progress is not an acceptance result.
  - [x] Stage an immutable continuation without touching active inputs:
    `job-unified-runtime-retained-source/run.py`, SHA-256
    `a0ff40043e879bef4d014038930699eee3c1ce45021d860eea12d15728b2ceb4`.
    It audits both the newly DSR-uploaded source and the exact retained
    execution root `dsr-build-rabs_unified_runtime_development-linux-amd64-a29e06f655c64f9a8691b1f2a6286b3f/source`,
    reuses the admitted development target/source cache, and keeps every
    original test and deadline. The ordinary-development DSR dry-run exits0;
    this is preparation only, not a launched or passing retry.
  - [x] Observe8611 attempt1's host-side10,800s deadline diagnostic23:21UTC.
    The coordinator is gone and the aggregate remains stale running; there
    is no DSR terminal result or child raw exit to invent. Preserve original
    state, native log and partial run.json (SHA-256
    `b098c45eb671ae8646afdd0a4f19677ce6a63596552ba4eb3723d91053a44f7e`):
    four storage commands only, no runtime case, aggregate or source-after.
  - [x] Independently audit retained execution source after the deadline:
    1,697/1,755 files plus58 exact exclusions, zero differences. First census
    times out60s; next421-process kernel cwd/target-FD census finds no visible
    user but exits1 on33 denied reads. Separate kernel readback classifies
    every denial as old systemd/PAM/agent, root-parented SSH server or gone;
    no compiler denial remains unclassified. Keep the raw failure and denied
    descriptors explicit. Witness SHA-256
    `e449e816f760ac002ee61dff143b6d2b91a400d3ac9db8d6e3333732992c8dbb`
    binds these records and does not fabricate an original terminal receipt.
    **Correction00:04UTC:** that custom census skipped Z/X main threads and
    therefore did not cover live sibling threads under a dead main. Complete
    pre-resume quiescence was not proved. Do not silently repair the original
    witness or active driver. The existing repository thread-aware snapshot,
    run23:57:35UTC, finds2,355 records and only two source/target matches, both
    born in attempt2; no old holder is observed then. This is during-attempt
    evidence, not retroactive admission. Protected process reads remain denied.
    Keep this development-cache admission gap explicit; use existing closure
    helpers rather than invent another process-authority mechanism.
  - [x] Start the supported original-run DSR resume23:29:55UTC; coordinator
    PID44879 and its birth/PPID1 verified. DSR itself recognizes dead lock
    owner77196; no manual lock or state edit. New immutable driver
    `1c9402771ee27acf338f8b0a8d80f5b1626683cd638b88c0698cb8b2f6b02dcd`
    uses the exact retained source/target, audits the new upload too, and
    writes new results in `job-unified-runtime-retained-source`.
    Original tests/deadlines stay; same10,800s operational budget. Detached
    ordinary CLI prevents a chat/tool lifecycle from owning the coordinator.
    Earlier prepared separate-tool dry-run/driver remain unlaunched and
    superseded. No old partial report or active input was overwritten.
  - [ ] Observe actual test denominators in this resumed attempt,
    and qualify only its exact source/artifacts. Keep the original failed
    host-deadline observation and missing terminal receipt separate. The
    normal Cargo build, not forced Fresh metadata, decides which retained
    artifacts can be reused. Do not infer an active coordinator from saved
    running state alone; check its exact process identity as well.
  - [x] Complete the normal dev daemon/wrapper build in attempt2: Cargo0,
    22m05s. Actual daemon788,702,408 bytes, SHA-256
    `965ae3d492b54f85ca3db68b0bd36a694fc60a1586cf724d15fa2b3c51420d4e`;
    wrapper14,805,144 bytes,
    `b0c86bb2a73d1ac9bc698f01e2c36e65f2c8833f0f57447cbbe052ecfeab6d86`.
    Actual version and true/-vV passthrough each exit0 with empty stderr;
    hashes stay stable. Actual Cargo artifact graph is one Git78 Asupersync,
    proc-macros/tls only. Retain compiled-pair-smoke.json. This is compile and
    launch proof only at that checkpoint; subsequent worktree results follow.
    TLS/worker/performance and release acceptance remain unproved.
  - [x] Correct an overbroad orchestration precondition for a SCOPED public
    local launcher experiment: it needs this exact normal two-binary pair,
    not a final report from unrelated canonical preparation. The old gate
    currently refuses it (no overall_raw_exit); its full-suite/release
    requirement remains unmet. Do not invent a terminal runtime report.
    Fresh full source audit1,697/1,755+58 omissions and the actual Cargo
    normal-build artifact source/profile records bind the pair. Retain the
    wrapper privately so an active later build cannot overwrite this input;
    hashes match the values above. Pair-preflight SHA-256
    707a18736b913b03a052ea48c0936860a7fdd707afafd4ecb2f7fb572276795d.
    Admission split: admit only this source-bound local experiment; still
    reject wrong source, failed source audit or wrong wrapper hash before
    Cargo (three original-predicate negatives in the runner). No admission
    for full-suite,4tool,canonical/TLS,release,fleet or performance claims.
  - [x] Submit native DSR rabs_public_local_canary03:14:45UTC, PID90086,
    version2.1.34-rabspublic.272b3ab0. Immutable11,194-byte runner
    75fa37d52a2f86618d3991f57d87fcd36cde1c7d1d4b0898401c9834041cf9fc.
    Keep all ORIGINAL five Cargo checks,11metadata byte-equality outputs,
    eight cold executions/commits, two eight-verification rounds and final
    eight serves/zero executions. Keep30s daemon readiness/60s settlement,
    source-before/after, binary-after, fresh targets and same-invocation stock.
    Replace the legacy aggregate source constant with the complete pinned
    1,755-file manifest audit, retaining the old aggregate match as reported
    evidence and the before/after aggregate comparison. No runtime assertion,
    compiler-skip authority, original failed suite or budget is weakened.
  - [x] Finish the original source272 public canary: all5 Cargo checks raw0,
    all11 metadata files byte-equal to stock, but the canary is RED because
    the original eight-dependency ladder never executes/commits/verifies/serves.
    Every wrapped round only shadows requests. Actual daemon reason:
    `compiler path is not absolute` for bare `rustc`. Stock298.703s; wrapped
    356.417/415.667/281.862/285.409s, all retained, no favorable-only timing win.
    All3 bad-precondition negatives reject; legacy source inventory matches,
    complete selected-source-before audit passes. Terminal report SHA-256
    d020c1b43c3f28c140e2054e0ee91d4d4bd7c34f4999262d9dbf0be8fe8feb89,
    `/Volumes/trj-data/rabs-wrapper-trace-20261103/public-canary/terminal-run.json`.
    The failed runtime gate remains failed; its original script does not reach
    source/binary-after checks after that failure. Do not invent those fields.
  - [x] Diagnose and implement the boundary repair: resolve the actual caller's
    executable PATH with safe effective-user access checks, preserve symlink
    spelling and original argv[0], then BIND admitted execution to that selected
    absolute executable. Probes/non-UTF8/unknown lookup failures retain direct
    exec. Leave daemon absolute-toolchain/publication/caller-loss gates intact.
    Rustix fs reuses locked1.1.5; one new runtime edge means wrapper2/3 budget,
    no raised cap/package upgrade/unsafe code or new Cargo environment variable.
  - [x] Freeze source52 plus5files (lock, wrapper manifest/main/supervision,
    existing supervision integration tests):
    `85dc06ed-overlay-52a6-bare-compiler-c356a023954d2df9446135b0215be493e0ad519aa23cd109072d5ab25dc7c914`,
    manifest a9d79f73bf1e11b2f704beb21581abbd038d7200fb4537aea4b6b07222976851,
    1,697 matches+58 original omissions twice. Native DSR rabs_bare_compiler
    submitted03:43:54UTC,PID75413,version2.1.34-rabsbare.c356a023;
    immutable9,085-byte driver f6655ec40f232c34014e5347e270048214c3e9acac591b6b0e380ed2e845c246.
  - [x] Actual candidate compile0/230.01s; lookup3/3 and supervision9/9 pass,
    followed by full110/110 wrapper units. Those subsets are not extra tests.
    Actual-wrapper integration9passed/1failed/0ignored, raw101; BOTH new binding
    and original-argv0 cases pass. Existing paused-caller-loss case instead
    panics in the fixture's late decision write with BrokenPipe after the
    wrapper has legitimately closed. Preserve the RED aggregate and raw log.
    Scoped all-target compiler check0/153.35s; later QA recorded separately.
    Compiled normal wrapper8,162,024 bytes, SHA-256
    487f7c2b2c958f8c69469c219b077d79833e48c826020c97140e3cdbcaedb273.
    Its line-tables-only profile differs from the baseline; no size/speed win.
  - [x] Correct ONLY that cancellation fixture: a paused reply after deliberately
    killing the original caller may return None on BrokenPipe/ConnectionReset.
    Normal decision writes still must succeed; all original no-compiler-start,
    no-success, caller/group identity and deadline assertions stay. Two comment
    clarifications are the only other delta. Native qualification is pending.
    Source `85dc06ed-overlay-c356-cancelled-decision-861f3a5c7bb3c7093e47c1e007eb8db600630aca8aabb39509108f841f62245a`,
    manifest273cf49613466cda1cc72d18dd7c6c47aabc37b1e550d71ae59ca56aaba64a67,
    full1,697/1,755+58 audit twice. DSR rabs_cancelled_decision submitted
    04:14:49UTC,PID23187,version2.1.34-rabscancel.861f3a5c;
    immutable9,481-byte driver98c1d21bd94cc3e8d75740c5485c09a5e51b1d86de6d3537335deea82cc0e496.
  - [x] Finish corrected-fixture source861 component qualification: original10
    actual-wrapper integration cases all pass, full110 wrapper units all pass,
    no ignored cases. Nine supervision and three lookup controls are subsets.
    Compile0/177.88s; integration0/8.96s; component-source-after verified and
    component_raw_exit0. Retained normal wrapper8,162,024 bytes, SHA-256
    13230e439f3ff6dee2d57aff5984491c25a94b18e4e3bfec1ccd1f9fc6f2bff0.
    Scoped all-target check0/146.18s, strict Clippy0/137.37s, workspace fmt0.
    Original sourcec356 integration9/10 remains RED; this is not public replay,
    TLS, full-workspace or release qualification.
  - [ ] Finish source861 full workspace check/strict Clippy and final source
    audit. At04:26UTC workspace check waits on the normal Cargo target lock;
    no full-workspace pass or closure is claimed from the component checkpoint.
  - [x] Launch independent public runtime retest using compiled c356 wrapper
    plus unchanged source272 daemon, each bound to its own source/hash. No
    claim of a newly matching4tool/current-main toolset; the known integration
    9/10 stays red. Pair-preflight0150fd493f41373a9481f21668ea847e0d21034363ccc69729d875f08be9fc9b;
    normal daemon inputs remain identical across the selected source maps.
    Explicit fresh private breaker now isolates the private socket; no shared
    state is cleared. This harness setting and differing wrapper debug profile
    prevent a one-factor performance claim. Original5checks/11outputs/8ladder
    and original deadlines stay. DSR rabs_bare_public_canary submitted04:04:23UTC,
    PID40325,version2.1.34-rabsbarepublic.c356a023; immutable11,562-byte driver
    e19267025c0abd59aced09ece9851a42587dfd35aaf821703557aefb0273ddc0.
  - [x] Retain public candidate terminal failure, DSR80a0a494 raw6/809s, native
    rabs-1 Cargo101. Same-invocation stock0/231.024s and first wrapped cold
    round0/366.149s, all11metadata byte-equal, exact8executes/8commits. The first
    verification round fails at cpufeatures: compiler-group quiescence was not
    confirmed before the original2s deadline. This is progress from all-shadow
    behavior but NOT working replay. Remaining verification/serve rounds and
    final source/binary audits are not reached. No speed win or useful-lane
    qualification. Full report and DSR state/result are retained under
    /Volumes/trj-data/rabs-wrapper-trace-20261103/bare-public-canary/.
  - [x] TRY a bounded census improvement after that real failure: enumerate
    EVERY visible PID, query its kernel process group through existing locked
    Rustix, then read full procfs identity and every thread for matching members.
    Only ESRCH means disappearance; other query errors fail closed. Preserve
    pinned unreaped leader, original8192byte bound, entry cap, both complete
    terminal sweeps and original2s budget. Safe process feature adds no runtime
    dependency edge (wrapper2/3 unchanged). Add failed-query/missing-fence and
    actual live/unreaped/disappeared-kernel controls. This attempt is REJECTED
    by the actual PGID0 failure below; no public canary or speed claim.
  - [x] Compile that exact Rustix kernel-query candidate and retain its failure:
    compile0/5m54s, supervision10pass/1fail, wrapper111pass/1fail, integration
    5pass/5fail,0ignored, component101. Rustix1.1.5 getpgid's nonzero Pid type
    panics on actual Linux kernel threads with lawful process-group zero.
    Source-after verifies; scoped check/strictClippy/fmt0, fullQA still pending.
    The same primitive failure was already documented in source177 above;
    repeating it was avoidable and earns no capability credit.
    Frozen source85dc06ed-overlay-861-kernel-group-query-bd90eee16f3667270348b50a7d9ea570ac355d68eb5b260d3aadec74749ec735,
    manifest68dc4c17119ff641ec7b06b59ced9b88cd51f0b7465230856d59cdf672a60937,
    full1,697/1,755+58 verified twice. DSR8eb2981f-ebd0-42f2-a379-9cf41d4fc619
    submitted04:37:26UTC, PID5835, version2.1.34-rabskernel.bd90eee1;
    immutable9,667-byte driver54d52d67aef970337887841810316a8211a37fc263b4665c45d7123e1c73515a.
    Exact predeclared112wrapper units,11supervision subset,3lookup subset and
    10actual-wrapper integration cases; zero ignored cases required. UBS0,
    0critical/66warnings/52info on these two changed files; fmt0. Runtime RED.
  - [x] Correct the primitive to preserve lawful PGID0 through already locked
    Nix0.31.3; Rustix retains only its qualified effective-user fs lookup.
    Normal runtime edges become3/3 under the ORIGINAL cap, no package/version
    upgrade. Only ESRCH means disappearance; unknown errors still refuse
    completion. Keep every PID/matching identity/thread/two sweeps/original2s
    budget and byte/entry bounds. Add a real all-visible-PID regression whose
    native qualification requires at least one observed kernel group zero.
    Frozen source85dc06ed-overlay-bd90-kernel-zero-65385b80c93ec2f0db11cd4e0a4bb8fe93116aee49ca061a0d817c558eac2fcc,
    manifest12795e60795e0afffdf1237cc64ddc81c53dbd1c8c3cdeee8802c58a363232c6,
    exact1,697/1,755+58 audit twice. UBS0/0critical71warnings56info, fmt0.
  - [x] Retain two CLI-only DSR diagnostic-native refusals: custom outputdir,
    then no enabled strict release contract. Neither ran native compilation.
    Do not fabricate a strict contract. Ordinary private DSR build submitted
    04:59:32UTC, PID45502, version2.1.34-rabszero.65385b80; immutable10,045-byte
    driverb967ed891568317d08c2678e661b095eafcb648bb6c500f872c2541f6267ae87.
    Default DSR release/publishable metadata is not release qualification;
    no upload/sign/release command is run.
  - [x] Source6538 actual compile0/6m44s, full113/113 wrapper units and10/10
    actual-wrapper integration cases,0ignored. Twelve supervision controls
    pass2.84s, a subset; actual PGID0 observations1,848 focused/1,830 full.
    Component-source-after verifies, component0. Original live-member,
    cancellation, signal, exact byte/entry bounds and2s deadline remain.
    Normal retained wrapper8,255,904 bytes SHA-256
    5745077bd80cb8411654ccd64b423ad3175c269e739c5977bed7d43968048fd5.
    Scoped all-target check0/344.49s, strict Clippy0/202.38s, fmt0/104.18s.
  - [ ] Finish source6538 full workspace check/strict Clippy/final source audit.
    At05:32UTC this job waits on the ordinary shared Cargo quality target lock;
    sourcec356 owns the active first workspace check. No full-workspace green.
  - [x] Submit unchanged public5Cargo/11outputs/8ladder test05:12:44UTC,
    PID69189, DSR3ec460d3-bedf-4312-a440-d8ea01921406. Pinned pair-preflight
    ddfa6df016431b036030d0df84f062b13489a269f218b27e61bf7288b6c4987f
    binds source6538 wrapper and older source272 normal daemon separately.
    Six bad preconditions refuse before Cargo, including failed component,
    wrong unit denominator or missing actual PGID0 observation. Original
    runtime assertions/deadlines, fresh targets and private breaker remain.
  - [x] Retain this public test's FAILURE: DSR6/950s; stock0/237.358s and
    wrapped cold0/483.429s, all11metadata byte-equal, exact8execute+8commit.
    First verification typenum fails Cargo101/80.634s at the SAME original2s
    compiler-group quiescence deadline. Later verify/serve rounds and final
    source/binary-after checks are not reached. Full report SHA-256
    80c857ae631d3579e45048d810b83255b9e1a7a7864a6df2a475bc1877953c05,
    local /Volumes/trj-data/rabs-wrapper-trace-20261103/kernel-public-canary/terminal-run.json.
    Nix fixes lawful PGID0, but does NOT establish a repair of practical replay
    or a performance benefit. Preserve both public failures, not only units.
  - [x] Stop speculative production changes and submit one focused observational
    rerun05:43:56UTC, PID91497, DSRaace985b-a0f0-42d3-a6a1-0d6bbd5a76cb.
    Immutable16,038-byte driver2a4b2ddaabbe8d11f5510158b647c65b028660a8643f51415963d0d3d795d470
    executes ONE real Cargo dependency run against the failed private CAS after
    clean socket retirement, same frozen root/pair and original deadlines.
    It retains sequential guard/Rustc/thread state, CPU ticks and wait channels
    in a bounded last400-sample window. Sampling may perturb timing and confers
    NO cleanup authority, five-round qualification, stock timing or speed claim.
    Full source/binary-after checks run even on failure. No cache reset, test
    weakening, changed compiled code, elevated priority or capacity increase.
  - [x] Read the observational failure: Cargo101/318.29s, full source/binary-after
    checks verify, no observer errors. Forty-five retained snapshots show the
    actual Rustc leader Z while another thread in its compiler group remains R,
    spanning314.1567..317.2835s (3.127s). The guard is in do_wait. Report SHA-256
    0d91da45aa84981d8228f888ff7a312198883963b8bcf7f462395d3c7294c8dd,
    /Volumes/trj-data/rabs-wrapper-trace-20261103/supervision-diagnosis/terminal-run.json.
    Sequential sampling can perturb timing, but this is an actual retained
    thread-group counterexample to treating leader Z as whole-process exit.
    Qualification correction: this diagnostic's typenum key62a198 differs from
    the prior failed verification key7ac2b4; the context difference is not yet
    explained. It proves a real compiler/process counterexample, not same-key
    cache verification. Do not count it toward the public verification ladder.
  - [x] Implement the targeted correction: WEXITED|WNOHANG|WNOWAIT observes
    whole-process waitability before NORMAL completion. It does not reap the
    compiler or authorize skipping either complete terminal sweep. Caller loss
    still cancels immediately, and original2s termination/cleanup, byte/entry
    limits and full thread checks remain. No dependency/cap/priority/profile
    change. Formatting0 and scoped UBS0/0critical198warning96info.
  - [x] Add actual native controls: one unit checks repeated WNOWAIT observations
    leave the original zombie/PID fence intact until explicit wait. A pthread
    compiler fixture deliberately exits its leader while a second thread must
    work three more seconds and emit the required output. The SAME native test
    invocation compares exact retained source6538 wrapper SHA5745077b with the
    new normal Cargo-selected wrapper. Original ten process tests unchanged;
    new integration denominator11, unit114, supervision13/lookup3 are subsets.
    These are mechanism controls, not real Cargo/cache acceptance.
  - [x] Freeze exact two-file followup
    85dc06ed-overlay-6538-whole-process-22d4aae915d00b5e716d1b3f83e092fcf4b94f7d0f065e8d443729ee9f939a13,
    manifestc08cbcf5f1e10b9d85b88c0ccfd98211733ccb89f535b3017c07bbc1ff7b6bb3,
    1,697/1,755+58 verified twice. DSR rabs_whole_process submitted06:11:20UTC,
    PID80595,version2.1.34-rabswhole.22d4aae9, immutable11,014-byte driver
    5637320e5e60e5f1f7f53bab2320b52538eab8c28a0917a9324bc6cca3176a30.
  - [x] Complete the native source22 component: same-invocation retained6538
    incumbent fails the actual pthread workload and the candidate completes;
    focused1/1, supervision13/13, lookup3/3, fullwrapper114/114 and actual
    wrapper integration11/11, all0ignored/raw0. Subsets are nonadditive. The
    actual kernel PGID0 observations are1,960 focused/1,923 full. Full selected
    source-after1697matches+58declared exclusions verifies. Componentraw0;
    retained normal wrapper8,265,632bytes SHA-256
    ffa6e5004811684239c54fed139759ffae2316c6681dd93358f02f4f8de61b4d.
  - [x] Read source22 component job's actual terminal DSR receipt:
    77a91f67-f006-4e13-8ad0-b01809439a23 timeout5/3717s. Native114/11,
    same-invocation old/new controls and scoped check/strictClippy/fmt completed
    before the timeout. Full workspace check's retained log reports package-
    cache and build-directory lock waits; it has no terminal Cargo result.
    Full-workspace Clippy is unrun. Preserve whole-process/terminal-state.json
    and terminal-result.json; component0 does not turn this overall job green.
  - [ ] Finish source22 full required QA and final full-source audit on admitted
    capacity; the TS2 joint-runtime recipe retains these mandatory checks.
  - [x] Submit the ORIGINAL five-check public11metadata/8dependency ladder
    06:25:43UTC, PID2887, DSRtoolrabs_whole_public_canary,
    version2.1.34-rabswholepublic.22d4aae9. Actual source22 normal wrapper and
    older source272 daemon are separately bound; pair-preflight SHA-256
    708b7d7144510613bde850c1de13a6ce1d3717d03b348709d4383f3e74524659.
    Seven invalid prerequisites refuse, including missing same-invocation
    old/new thread controls. Immutable13,015-byte driver67c88e460438cee9da90851def6eb897358e57d5b2cdbe48e805a0dbe1b60b2a.
    Fresh private state/breaker/targets, same-invocation stock, original2s
    cleanup/30sready/60ssettle and all11output/8dependency assertions unchanged.
  - [x] Retain source22 public TERMINAL FAILURE, DSR5149cb54-0dd2-47cb-bb80-f9689c8b79f2,
    raw6/2516s. All FIVE Cargo commands0 and all11metadata byte-equal in all
    four wrapped rounds. Stock364.582s; cold893.579s/exact8execute+8commit;
    verify1=323.770s/8execute+8verified; verify2=390.805s/8execute+8verified.
    The completion fix passes both previously blocked verification rounds.
    Final281.846s has ONLY7hit+7served, zero daemon-admitted executions; sha2
    has no final hit/serve/execute/refusal record. The original8dependency
    criterion FAILS, and final source/binary-after checks are not reached.
    Missing receipt is not direct proof of a particular local execution path.
    Reportf73f068981e5d34fafe6fe3edaf8a7d7e19adbdd714e3f4e844b621f9776b51b,
    local whole-public-canary/terminal-{run,state,result}.json. Correct outputs
    and7cache serves are real partial reuse, not full qualification or a speed
    win; Cargo package-cache contention makes these timings unsuitable for
    attributing a speedup. Final breaker reads closed0; that alone cannot
    identify an earlier bypass. Keep114/11component0 separate from publicRED.
  - [x] Submit ONE focused fresh-target trace07:18:11UTC/PID92804 through
    DSRtoolrabs_cache_bypass_trace/version2.1.34-rabstrace.22d4aae9. Existing
    RABS_WRAP_TRACE=1 exposes bypass reasons without production edits. Reuse
    the exact original frozen root, binary pair, trained private CAS and
    breaker only after clean socket retirement; no resets or extra warmup.
    Reuse the original DSR_CONFIG_DIR/DSR_STATE_DIR values too: these arbitrary
    environment values are keyed, so a new configuration path can otherwise
    split the action identity. Explicitly compare actual hits to all8 original
    committed keys instead of inferring identity from source labels. New driver
    fe2f27048fa53b8023379e8d92899cddc96db8da8d939ba159592774c883b8d6,
    15,835bytes, preserves30sreadiness/60ssettle/all original product bounds;
    full source/binary-after audits run on failure as well. Original full-run
    RED remains. This one-run diagnosis is not a replacement five-run pass.
  - [x] Read the trace as a FAILED diagnostic: Cargo0/364.656s,11metadataequal,
    but8execute+8commit under DIFFERENT keys, zero hits. same_training_keys=false;
    full selected source1697+58 and binary-after audits verify. Trace reports
    only expected workspace bypasses; it does NOT reproduce the old sha2 miss.
    Report6760be860942a57c56e500cf08c156cf5e4ea4fcd4fdddf55b1975bd1a17d748,
    local cache-bypass-trace/terminal-run.json. Same configuration paths alone
    do not establish stable action identity; key-split cause still unresolved.
    Read-only CAS inspection finds no stored key_breakdowns/observed recipes
    for either sha2 key, so their absence supplies no input-equivalence proof.
  - [ ] Identify the key split and original missing sha2 observation before
    speculative production changes or a claim of reliable complete reuse.
  - [x] Source22 scoped all-target check0/338.6s, strict Clippy0/226.0s and
    workspace formatting0. Full-workspace compiler/Clippy checks remain pending.
  - [x] Submit a second independent native public experiment on hz3 via DSR,
    06:36:17UTC PID92118, toolrabs_hz3_public_canary,
    version2.1.34-rabshz3public.22d4aae9. Fresh SBH20G0 on separate /tmp tmpfs,
    52,970,618,880bytes/51.388%free, MemAvailable184,581,852kB; same08-31
    Rust compiler revision908501772, x86_64/glibc2.43. Private0700 source/tools/
    targets/DSR root, no install or service/priority/capacity changes. Exact
    source22 wrapper/older272 daemon copied byte-for-byte, fresh1697+58 source
    audit verifies; native114/11 and same-invocation old/new thread controls
    remain explicitly qualified on trj, NOT rerun on hz3. Pair-preflight
    30a466634b8c317fdbd55eb09a9bd922eb6af682d6b36a78392db2211ae93ac7;
    immutable13,378-byte driver9651f459f05af91f39e6ece62c47a5c4392028e7ec9bcd136f760ea75449fd95.
    Same original5Cargo/11metadata/8dependency assertions, original deadlines,
    same-invocation stock and explicit physical-compiler mode. The first trj
    experiment continues unchanged. This is a second-machine local-cache
    experiment, NOT distinct-host TLS/fleet or release qualification.
  - [x] Preserve hz3 terminal PRE-BUILD refusal: DSR17010531-f477-4bc7-b033-f2f6b45d44ed,
    raw6/9s (native staging inner4); DSR forbids RAM-backed build roots even
    when SBH passes. ZERO Cargo runs, no native component/cache qualification.
    Root disk96%used/~25.2GiB free fails the unchanged14% floor; /boot1.1GiB
    and EFI504MiB do not meet20G. No acceptable disk-backed volume found, no
    retry on tmpfs, gate weakening, root-disk build or deletion. Retain private
    copied files and the refusal under local hz3-public-canary/build.log and
    its DSR state. Planning correction: passing SBH/tmpfs namespace smoke was
    insufficient to establish DSR staging admission; check both before future
    deployment copies. The original trj experiment remains authoritative.
  - [x] Find a genuinely admitted second disk-backed host: TS2 /build ZFS,
    SBH20G0/1,513,802,039,296bytes/97.488%free, ONLINE buildpool backed by
    physical /dev/disk/by-id/usb-Lexar_E300_000020251027-0:0-part1, no loop
    image or root-disk capacity inference. Same08-31Rustc908501772. Read full
    host guidance; preserve disabled CPU boost and all existing services/slots.
    Initial unprivileged mkdir is denied; create ONLY the new private0700
    /build/rabs-lilacshore-public-20261103 with sudo, assign its owner ubuntu,
    and create owned0700 children. Existing mount/parent permissions unchanged.
  - [x] Copy exact1697source+58declared exclusions and byte-bound22wrapper/
    older272daemon to TS2; fresh full source/binary audits verify. Normal
    daemon --version0. All source/targets/Cargo-home/state/build roots on the
    actual ZFS filesystem. Original assertions/deadlines, same-invocation
    stock and explicit physical compiler mode unchanged. Native114/11 and
    old/new pthread evidence are from trj, NOT rerun on TS2.
  - [x] Submit DSRtoolrabs_ts2_public_canary06:50:36UTC PID15285,
    version2.1.34-rabsts2public.22d4aae9, preflight5a638e3df5f1ee8ab8eec875684d0fcc6a40c5de713a2ea593283214cb54a245,
    immutable13,418-byte driver5a592b19f4c4e28be243167486b312fa2f2934d840bcdb785ca76999d4d8f137.
  - [x] Preserve TS2 TERMINAL PRE-BUILD refusal DSR49a88c6f-ed7f-4477-8abc-9d90917ae641,
    raw6/14s(inner4), native host not ready. Supported fresh --no-cache health
    also fails SSH connectivity. A separately timed exact SSH probe returns0
    but takes14.808s, outside the unchanged10s overall health bound. Configured
    ssh_timeout20 does not replace host_health.sh's hard10s. No timeout increase,
    DSR bypass or repeat before changed readiness evidence. ZERO Cargo runs/
    nativecases on TS2; physical storage/toolchain/source/binary proof is not
    complete host admission. Raw state/result/build log retained locally in
    ts2-public-canary/. No cache/fleet/TLS/performance/release qualification.
  - [ ] Retry second-host public5/11/8 only after the ORIGINAL DSR readiness
    probe passes. If it succeeds, run actual Cargo/TLS worker acceptance with
    source/profile-bound tools, unchanged300s/600s bounds and retained worker
    streams. Keep distinct-host TLS/fleet/current4tools qualification separate.
    Readiness is now satisfied07:25:29UTC through task-only SSH connection
    reuse: new rabs-lilacshore-ts2-20261103 alias uses the SAME authenticated
    endpoint100.96.111.98, original host-key alias192.168.1.124/key identity,
    StrictHostKeyChecking=yes and private0700 ControlPath. Existing aliases
    unchanged; no daemon/slot/priority/timeout changes. Original cold probe
    0/14.808s remains adverse; warm actual command0/0.193s, full ORIGINAL
    DSR health0/154ms, all storage/toolchain/clock checks0. Config fingerprint
    changes explicitly to0d1e05fe1e16896f799b5615047c483ae09d4eb4d92a581e14ca3c1dc3500489.
    This is transport maintenance/admission, not a product or performance win.
  - [x] Submit supported SAME-RUN TS2 attempt2 07:26:30UTC/PID96886 after that
    real readiness0, retaining attempt1 refusal. Same frozen source22/pair,
    immutable driver, original5checks/11outputs/8ladder and deadlines/stock;
    only explicit transport configuration changes. No new qualification yet.
  - [x] Retain TS2 attempt2 PRE-CARGO failure, raw6/80s(native128): copied
    .git/objects/info/alternates points at a trj-only absolute object path.
    ZERO Cargo commands. Preserve the broken source and stage, not a pass.
  - [x] Repair portable Git METADATA in a new self-contained private source:
    create126MB Git bundle from the original trj source, clone --no-checkout
    on TS2, byte-copy the source excluding .git, read-tree HEAD into ONLY the
    new clone's index, git fsck --connectivity-only0. No source implementation
    edits or existing checkout replacement/deletion. Restore new root0700
    after tar imports its source directory mode. Fresh full1697matches+58
    declared exclusions, no differences, main/HEAD85dc06ed and no alternates;
    source-self-contained-audit.json retains exact proof. Update only private
    DSR host_paths to this equal-byte source. Original broken copy retained.
  - [x] Resume SAME49a88c6f TS2 attempt3 07:39:26UTC/PID62562 after concrete
    metadata repair. Same source22/pair/immutable driver/5checks/11outputs/
    8dependency criterion, original product/readiness deadlines and stock.
  - [x] Read TS2 public PASS: all5Cargo0/all11metadataequal, exact8coldexecute+
    8commit, two rounds each8execute+8verified, final8hit+8served/zero admitted
    dependency executions. Full source/binary-after hashes verify. DSR49a88c6f
    attempt3 terminal0/379s. Reportc91f8990a6dc69d53c2d8428829caf3def380cb2b5606b6a8ebb0fbb2e6a33e7,
    local ts2-public-canary/terminal-run.json and attempt3 state/result. Stock
    55.147s/cold113.673s/verify39.474s+37.052s/final27.999s. Publish cold cost
    and all timings, not a claimed2x general win from one progressively warm
    batch. Actual local reuse is proved, distinct-host TLS/fleet/release is not.
  - [x] Probe real environment variation across fresh SSH versus the private
    multiplexed connection, with values hashed and only differing names shown:
    SSH_CLIENT, SSH_CONNECTION, XDG_SESSION_ID. Source env_role keys these names;
    RABS_WRAP_TRACE is separately confirmed unkeyed with tracked-read veto.
    These real session differences could explain cross-job key splitting, but
    no original compiler environment snapshots prove they were the sole cause.
    Do not silently drop arbitrary environment values to manufacture hits.
  - [ ] Prove practical reuse across separate real SSH/Cargo invocations,
    and test the existing explicit canonical environment contract. If changing
    key policy becomes necessary, retain semantic env!/option_env! negative
    controls, preserve actual values, version the policy and publish coverage
    gains/losses. One persistent-session public pass is not cross-session proof.
  - [x] Submit DSR rabs_ts2_current_release07:56:29UTC/PID18236,
    version2.1.34-rabsts2release.22d4aae9, immutable13,898-byte driver
    d8e47cd021f540c709212d455f09fa2358d7573cd07cfd217a853481ba34f9d7.
    Build ALL FOUR normal source22 production roles together with unchanged
    shipping release profile, then the unchanged real canonical Cargo/TLS/cache
    case. Original300s/600s bounds and /tmp fixture placement remain. Require
    native114/11+old/new control and public5/11/8 first. Source-identical older
    be324 harness3dad09777e9004721d50a6c75df95dc4a922e43a58d76ec74d94a11605e2cbe4
    retains explicitly older linked dependencies/profile. Hold only owned
    regular worker stdout/stderr through cleanup; retain raw streams and observer
    errors/truncation. Runtime/source/binary checkpoint precedes full workspace
    check/strictClippy/fmt; overall0 requires all gates. Same private host state
    keeps host concurrency1. No upload/install/signing or full release claim.
  - [ ] Finish the four-tool build, actual TLS case and required workspace QA;
    retain each exact source/binary/profile/denominator/result independently.
    Then compile/run RCH wiring459 on the admitted capacity, keeping its original
    routing/source-lock/config-guard tests and unrun states explicit.
    DSRcfacacdd-6149-40f4-8288-3a594a1dfd47 attempt1 is terminal timeout5/3628s,
    only normal Cargo-root reported; other three roles incomplete, TLS unrun.
    Attempt2 raw6/30s fails pre-storage with KeyError source_before: original
    driver checked the audit but saved only after subprocess completion.
    Keep both raw receipts; no source-check gate is relaxed. Attempt3 resumes
   09:15:20UTC/PID36384 with exact original source/home/target, pinned original
    driver d8e47cd0 and retained normal Cargo-root source path, then mandatory
    fresh complete source audits. New immutable16,719-byte driver SHA-256
    3d38e41fb772263d6d387a83cfb2cad1354feeb99366d4e150a6f5e4352c3239
    saves before each subprocess; new private job-current-release-checkpoint-
    repair-20261103 preserves the failed results. Original driver/Cargo are
    gone; the09:00 same-uid path inventory has zero matches but10 permission
    errors, so it is NOT strict all-holder/closure proof. No process signals,
    forced Fresh, deadline/profile/joblimit change, install or upload.
    Named TLS case also requires dependency invalidation and a selected failing
    build script; do not report every internal Cargo invocation as successful.
  - [x] Complete current22 normal four-role shipping build0/596.708s in attempt3.
    Actual normal Cargo artifacts: rabsd7,886,992bytes SHA-256
    a94d278b1424692e54c3c0777d10e158315323793b9f9cf3882d8880b33828ec;
    worker3,940,512bytes4791b7adcf37bc865908d8c71c1468411aeb8ff90d39ee9e944dd7d1548c0ada;
    root402,464bytesc153b0e5c98f5a75a93fe236336a791d1edd7619f63b8c107069880c7fd82f6e;
    wrapper495,984bytes97016468a2ceb298b12b9a52fc289b461b915b8fb7309caad2789f7e6babdcda.
    Unchanged TLS test0passed/1failed/0ignored/raw101 in0.204s: host probe says
    bubblewrapNone/usernsfalse, before any worker. Full source/binary-after
    checks verify. Required full-workspace QA is now running independently.
  - [x] Diagnose and repair TS2 prerequisite: bubblewrap absent; Ubuntu's
    enforcing bwrap/unpriv_bwrap AppArmor profiles already loaded and kernel
    apparmor_restrict_unprivileged_userns1. Package simulation selects ONLY
    bubblewrap0.11.0-2ubuntu0.1,0upgrades/0removals. Install that official
    package with restart mode list-only; dpkg independently reports install ok
    installed. The outer shell returns1 because its receipt variable status
    is read-only in zsh; retain that error rather than claiming a captured apt0.
    Real bwrap version0 and user/PID/network/IPC/UTS/private-proc/dev/tmp smoke0,
    restriction still1. No AppArmor/sysctl weakening or RABS global installation.
    This is host enablement, NOT a rerun of the failed native case.
  - [x] Submit unchanged check/TLS case on supported TRJ09:31:46UTC/PID27024,
    DSR47c48ab3-8af5-42eb-9a2d-cce10a6c3179,
    toolrabs_current22_shipping_tls/version2.1.34-rabsshippingtls.22d4aae9.
    Exact normal four shipping tools copied byte-for-byte from TS2, producer
    checkpointf75d404b82289cdb61d32b0c3a8752491916f8264b0ed7a17ec57cbb885927f3.
    Full source22/component114/11+old/new controls remain mandatory. Immutable
    10,232-byte driver0d3b74130d48f5f35ed491377ef6349f2fe08b0d1c3de628b641dbfb04271d84;
    retains owned regular worker streams and original300s/600s/job1/tmp tests.
    TS2 workspace checks continue, no host-concurrency change. This is a local
    actual-worker test on another host, NOT distinct-host TLS/fleet authority.
  - [ ] Read actual current22 TLS result; if it passes, run the existing build/
    archive consumer and execute all six delivered binaries. The TS2 build-case
    recipe/profile are prepared but UNRUN and correctly require prior TLS0.
    The separate explicit canonical CLI profile is also prepared but UNRUN.
    Actual current22 TRJ result:0passed/1failed/0ignored/raw101/645.601s,
    DSR47c48ab3 terminal6/864s. Original600s operation timeout, full source and
    binary-after checks verify. Worker TLS standby-ready/heartbeats are real;
    terminal journal last=null, no completed execution receipt. Retained worker
    stderr10,326bytes SHA089b8151171f5821287b24e2d1bc2aeb52b5f0639b1ce14c088d12672382d971,
    stdout0bytes, no observer errors or truncation. Live retained FDs show
    first capture of original full multi-target toolchain/docs, then a second
    rabs-remote-tool capture of the already retained bundle/toolchain. Do not
    replace this RED with connection/readiness proof.
  - [x] Implement standalone captured-image reuse in four existing files:
    preparation returns its Arc<PreparedToolchain>; CanonicalPaths binds that
    exact already-owned mount before sharing; remote keying/upload retains the
    same image plus operation owner rather than recapturing. The service path
    already does retained-image reuse and remains unchanged. Preserve complete
    generation checks before planning/keying/upload/completion and descriptor-
    before-directory drop ordering. No new dependency, weaker key/isolation,
    trimmed SDK, raised timeout, changed fixture or resource-cap increase.
  - [x] Add three filesystem controls (not compiler execution evidence): exact
    original image/inode and lifetime after original-source change; foreign/
    modified image refusal; bind-before-sharing. Formatting/diff0. Scoped UBS
    raw1: three unchanged FileSig equality false positives concern filesystem
    identity, not secrets. Retain raw report; no suppression or clean-scan claim.
  - [x] Freeze reviewed source
    85dc06ed-overlay-22d4-standalone-toolchain-458a5fa424c2b7538e8c695f8c7ca61944b1c7ccfdb14a9e53cba4673de1b5d4,
    manifest826ef9694deff64e95036966f10de51839448ebad87c7dcc405df89d80f5e834.
    Original draft78521 is UNRUN: review caught one remaining Box-to-Arc
    conversion and corrected descriptor drop ordering before the reviewed cut.
    No compiled result or performance win is assigned to either draft.
  - [x] Submit DSR rabs_standalone_toolchain_tests10:01:26UTC/PID94286,
    version2.1.34-rabsstandalone.458a5fa4. Immutable7,977-byte driver
    169309a3956b3539f06fb800103c08d554d16c6139962ec9c92e7148d954e58f
    compiles actual Cargo daemon library harness, requires exact ordinary Asup
    proc-macros+tls/no test-internals, runs focused3/fullcanonical/full daemon
    library with enumerated counts, then scoped check/strictClippy/fmt. Its
    artifact is explicitly a UNIT TEST HARNESS, not a production daemon. Retained
    dev cache/home use ordinary Cargo locks/freshness, no forced Fresh or
    all-holder assertion. Save before every subprocess and audit sources after.
  - [ ] Read current unit/compile results and fix real failures; independently
    rebuild normal shipping tools and original TLS consumer, then full workspace
    gates for source458a5fa4. Old22 TS2 workspace QA cannot qualify this fix.
  - [ ] Probe the ordinary Rustup-proxy compiler PATH explicitly. The current
    public canary prepends the physical toolchain bin and therefore proves only
    that selected configuration. Source review shows the observer deliberately
    refuses a compiler proxy resolving a different sysroot; do not present this
    controlled physical-compiler experiment as default Rustup transparency.
    A real `rustup run nightly-2026-08-31 python3` environment query on trj
    resolves rustc to /home/ubuntu/.cargo/bin/rustc and Cargo to the RCH shim;
    full toolchain selection alone does not prepend physical Rustc there.
  - [x] Identify a preliminary second Linux test host without weakening storage
    admission: hz3 /tmp is separate tmpfs, SBH20G0,53,549,895,680 bytes free,
    51.95%; MemAvailable181,165,688kB and memory pressure averages0. Full
    user/PID/network/UTS/IPC namespace smoke0 through existing bwrap. No actual
    RABS tools deployed or worker/Cargo/TLS acceptance claimed. ovh-b alias
    initially fails DNS; authoritative configured IP reaches its host, whose
    /tmp guard fails with15,262,744,576 bytes against20G. No threshold lowered.
    Mac /Volumes/trj-data's absolute20G check0 still reports only9.876% free,
    below the unchanged14% floor: no Mac compilation admission from that probe.
  - [x] Complete source272 normal worker/root build through DSR8611 attempt3,
    Cargo0/84m02s. Actual normal worker713,197,968 bytes SHA-256
    8967a4eaa1e113df999b29ca80360204ea801f032c33ffe203c1fbb827c94a8f;
    root companion681,525,336 bytes
    caf2339ebc82db3b8f182621273df0b1ad3307106c64204114ce68e0032dea3e.
    Actual CargoJSON binds these, daemon and wrapper to the same source272.
    This is four normal executables compiled, not actual worker execution.
  - [x] Submit DSR rabs_retained_canonical_consumer04:33:58UTC, PID92707,
    version2.1.34-rabstlsconsumer.272b3ab0. Unchanged canonical TLS test source
    is byte-identical to retained sourcebe324 harness3dad0977; explicitly bind
    its older linked dependencies/profile separately from the four source272
    production roles. Private copies preserve worker/root sibling relationship.
    Original assertions require three4-unit TLS rounds then two2-hit+2workspace
    rounds, released receipts/no residuals and relocated edit. No stub, key
    injection, timeout increase or current-harness/full-workspace claim.
  - [x] Retain independent normal source272 TLS case0passed/1failed/0ignored,
    raw101/619.88s at its unchanged600s outer deadline. DSRfab490e1 terminal6,
    975s including orchestration. Full selected/staged source-before/after and
    all four retained production binary hashes verify. Last live snapshots show
    canonical bundle preparation and worker boot/reconnect, no execution receipt;
    worker streams were removed by teardown, so an exact terminal execution
    count is UNPROVED. No successful TLS/worker/cache claim. Local evidence:
    /Volumes/trj-data/rabs-unified-retained-source-20261102/tls-consumer/.
  - [x] Submit private DSR rabs_release_canonical05:00:22UTC, PID72965,
    version2.1.34-rabsrelease.65385b80: build all FOUR normal production tools
    from the same source6538 using the existing release profile, no override.
    Immutable11,816-byte driverd86845e3d9483bc1305fb286ca03e2fc7692ce9c49745301c348e1fbc0700dba.
    The original unchanged TLS case uses the separately bound older harness,
    requires the new113/10 component0 first, and keeps300s/600s limits.
    Hold only owned regular worker stdout/stderr descriptors across cleanup,
    retain raw streams, latest observed journals and observer-error/truncation
    flags. This prevents the observed evidence loss; it is no new authority or
    substitute for native assertions. Source/binaries audit before/after.
  - [ ] Complete the four-role release build and unchanged native TLS case.
    Record actual12qualifying+4warm workspace executions and4dependency serves
    only if original assertions and terminal evidence establish them. All prior
    source2729/10, source8130/4, debugtimeout and Rustix candidate REDs remain.
    Shipping profile alone is not fullworkspace, current-harness, useful-speed,
    distinct-host/fleet, installer/release or sustained operational qualification.
    Corrected terminal audit: DSRbbb17c64-ca70-43d8-890a-872b155c2c60 is
    timeout5/3673s, zero normal roles completed and zero TLS cases. Its partial
    run.json was stale; active-looking partial rows are not live-job evidence.
    Retain tls-release/terminal-state.json and terminal-result.json; current22
    on admitted TS2 is the changed-source/capacity continuation, not a claim
    that this source6538 job passed or remains running.
  - [x] Finish the original worktree suite: **9 passed, 1 failed, 0 ignored**,
    raw101, libtest780.20s. Five real Cargo cases and four binary-integrity
    controls pass. Vendored dependencies fail at verify-1: expected3 verified
    actions, observed2 execute/verified. Missing-env and primary-package
    shadows are expected Cargo probe/app observations, not a demonstrated
    explanation for the missing dependency action. Do not relax either check.
    The tiny registry same-invocation timing is a loss: stock3.426094437s,
    served4.67980662s. Keep all original counts and deadlines.
  - [x] Run one unchanged vendored case through DSR
    `4f945fd7-d489-41c0-bbaa-66b24afef644`: actual1 passed/0 failed/0 ignored,
    raw0,170.58s. Retain the owned daemon's29,698-byte log after fixture
    teardown, SHA-256
    `20626010acc90e64bd8598a0cbaa836ea952a9c5f61d9e50cb60e6e45a962984`.
    This establishes intermittency, not a fix or a10/10 result. Its favorable
    timing cannot replace the original losing observation or establish a win.
  - [x] Add opt-in wrapper bypass diagnostics for busy/open breaker,
    reservation-write failure, failed daemon consult and daemon pass-through.
    Default silence, source eligibility, breaker policy, product budgets,
    compiler outcomes and assertions remain unchanged. Add diagnostic opt-in
    to the existing live Cargo harness and include Cargo stderr/full decisions
    in the existing verification assertion. No dependency or new test file.
  - [x] Freeze the two-file diagnostic cut
    `85dc06ed-overlay-272b-wrapper-trace-9872ed4b0072320a3b3a75dfe805c8e393b4451ce51d1023b0db44624cc05e5e`,
    full1,755-file two-pass audit, manifest
    `484d3038876abc90c1fcb6cec4fa8d90a9b874c4c475ab47dac933bc2e5da77f`.
    Local fmt check0. DSR tool `rabs_wrapper_trace` submitted00:49:39UTC,
    detached coordinator19571. Immutable9,989-byte driver SHA-256
    `e18c64eeee1abb2e7333ef55ba0a95958e8ac831b0ff4549c4def6768c33a6c7`.
    New isolated development target; original active tools are untouched.
  - [x] Retain diagnostic DSR `4b0f0c26-2899-4857-afbf-782829c6a20e`
    attempt1 as failed before compilation: the source audit catches missing
    Cargo.lock and three tracked-but-ignored inputs. My isolated
    `clone --no-checkout` left no index, so source sync treated those paths as
    ignored. Populate only that private clone's index with `git read-tree HEAD`;
    all1,755 source bytes/sizes/executable bits stay unchanged. No source-audit
    exclusion or assertion is relaxed. The blocked dynamic Git inspection was
    replaced by explicit read-only Git commands; no guard override was used.
  - [x] Resume the same diagnostic run01:01:26UTC, coordinator11638, with
    separate `job-wrapper-trace-20261103-source-complete` outputs and immutable
   10,166-byte driver
    `e231fe182d5da1e52b820768804f7e9efa80b8197dd770e241c0f7c74f3baad2`.
    Full actual execution-source audit passes1,697/1,755 plus58 declared
    exclusions, zero differences; four storage guards0. Wrapper/harness are
    actually compiling. All three diagnostic trials and required QA remain
    pending. Failed source audits are now saved before asserting.
  - [ ] Compile the diagnostic wrapper and harness; check trace-off silence
    and trace-on missing-daemon stderr with real executables. Reuse only the
    explicitly named source272 daemon bytes, not a claimed matching new toolset.
  - [ ] Execute all three predeclared fresh vendored trials, retaining every
    raw result, Cargo stderr and owned daemon log. A pass never erases the
    original failure. Identify the actual missing-action cause before changing
    breaker, environment or timing policy; diagnostics alone are not a repair.
  - [ ] Run wrapper unit tests, workspace all-target check, strict Clippy,
    fmt and source-after audit for the diagnostic cut. These are pending;
    the local formatting result is not compiler or runtime qualification.
    - [x] Compile diagnostic wrapper/harness: Cargo0,471.196s. Actual trace-off
      executable smoke0 with empty stdout/stderr; trace-on0 emits the expected
      missing-daemon diagnostic on stderr only. Wrapper SHA-256
      `f9201963a1b363fbd8f19706511cce5608d6a74f2dd915c36d3949dd55ba6820`,
     14,824,208 bytes; harness
      `ecd75ffab3c774ef922e51a629bf634d6cc18c6502f28a3fa3fdacd4918fc6ca`.
    - [x] Complete all three declared diagnostic trials: **2 pass,1 fail**,
      raw101/0/0. First fails during cold leaf execution because compiler
      group quiescence is not confirmed before its unchanged2s deadline;
     0passed/1failed at147.87s. Its daemon log is retained, SHA-256
      `5b61440e74e48f7d10ed4fea71634bf25b91fc6f65798a014bdfdc254220fd8e`.
      This is distinct from the original Cargo-success/missing-verification
      failure; do not silently assign both to the same cause.
    - [x] Finish original wrapper units: **105 passed,1 failed,0 ignored**,
      raw101,8.31s. The backpressured completion-report cancellation case
      receives a complete report. All original assertions are retained.
    - [x] Measure the fixture's actual host socket: SO_SNDBUF16,777,216 bytes,
     16,399,104 queued before WouldBlock; the old8,388,608-byte report fits.
      This explains a defective backpressure premise, not a failed production
      publication/ACK fence. Existing caller-loss and receipt controls remain.
    - [x] Prepare a fixture-only correction in capture.rs: measure/drain the
      actual pair before the test, bound that probe to64MiB, then exceed its
      observed capacity (at least the original8MiB). Keep every partial-report,
      no-newline, caller-loss and5s/10s assertion/deadline. Local fmt0.
    - [ ] Compile and execute that corrected fixture with the original
      cancellation/receipt negatives; publish the admit/reject split. It is
      absent from the already frozen diagnostic and bounded-read cuts, and
      remains unqualified until included in a new source-bound validation.
    - [ ] Finish diagnostic workspace check, strict Clippy, fmt and source-after.
      Unit/trial failures remain red even if those later commands pass.
  - [x] Prepare a bounded-read production candidate for the observed compiler
    census timeout: fixed8,193-byte stack buffer instead of a growing Vec,
    retaining exact8,192-byte maximum, EINTR handling, PID/start/parent/group
    checks, complete enumeration, two independent sweeps and the original2s
    deadline. Add exact-bound, overflow, wrong-PID and empty-file controls;
    local fmt0. This is a candidate, not an established fix or speed win.
  - [x] Freeze the one-file change relative to trace9872:
    `85dc06ed-overlay-9872-supervisor-stat-buffer-b36202608a058b5c6a3f128ef2d9f08c321cc095060a499489c16601e09f8045`,
    full1,755-file audit twice, manifest
    `91b8ec081b3cbd131da913cc3e0c82a9e344982008ab99f99841058e31429888`.
    New clone index is populated before transfer. DSR tool
    `rabs_supervisor_stat_buffer`, version2.1.34-rabsstat.b3620260,
    coordinator31244 submitted01:25:52UTC. Immutable12,773-byte driver
    `0e481b21f8e950ac964cda04209176069182dd77805ccccb1ed699a4c28d3583`.
    Actual execution audit1,697/1,755 plus58 exclusions,0diff; four storage
    checks0. New isolated target is compiling; active earlier targets untouched.
  - [ ] Compile and run all bounded-read wrapper units, including the added
    byte-bound controls. The frozen cut still includes the old8MiB capture
    fixture; any such failure must remain separate and red.
  - [ ] Run one fixed-order incumbent/candidate/candidate/incumbent comparison:
    two fresh original vendored cases per arm, original assertions, exact
    private executable copies, each arm's real source-root/harness binding,
    same unchanged source272 daemon. Retain every raw outcome, elapsed time
    and owned daemon log. Any candidate quiescence failure rejects this as a
    repair. No claim that this diagnoses the original missing action, proves
    sustained reliability, or qualifies throughput/release/fleet performance.
  - [ ] Finish candidate workspace check, strict Clippy, fmt and both source
    audits. Combine only supported changes with the corrected capture fixture
    in a subsequent source-bound qualification; never edit an active frozen cut.
    - [x] Candidate wrapper/harness build0,874.474s; trace-off/on smokes0/0.
      Wrapper14,832,320 bytes, SHA-256
      `be6bac66b7d38267d483bad00a3f93b9c6526c923a8a15aad285718912a97603`.
      Actual wrapper units106passed/1failed/0ignored; new byte-bound controls
      pass, original8MiB capture fixture still fails. No green aggregate.
    - [x] Finish all four predeclared comparison attempts, all raw101.
      Both incumbent attempts refuse before a daemon starts: my manifest
      incorrectly names a private wrapper copy instead of this harness's
      exact Cargo-built path. These are setup refusals, not incumbent product
      failures. Do not weaken the existing path/hash/source guard to admit them.
    - [x] Observe both actual candidate Cargo cases fail: first refuses
      toolchain identity after the original shared10s probe deadline expires;
      second fails original2s compiler-group quiescence for side and leaf.
      Candidate runtime0/2; incumbent runtime unrun0/2. This is no valid
      comparative speed/reliability result and no repair of the original miss.
    - [x] Reject b362 as a repair and manually restore only its production
      read_stat_path hunk02:01UTC. Keep the useful byte-bound regression test,
      original guards, all immutable source/binary/log receipts and queued QA.
      No file deletion, active-input mutation, timeout increase or history edit.
    - [ ] Diagnose actual toolchain-probe/group-census cost and original
      missing-verification cause. Future comparisons must use each compiled
      harness's exact Cargo wrapper path and validate it before spending on
      runtime cases; never manufacture a matching source label for a copy.
  - [ ] Finish the original three canonical service/worker cases. DSR8611
    attempt2 reached its unchanged10,800s host deadline during preparation:
    native status timeout/raw5,10,902s; aggregate failed. The saved driver
    report is partial, not terminal success. All three canonical cases,
    including four actual TLS worker executions, remain UNRUN. Retain the
    original9/10 worktree result. Terminal result/state are saved under
    `/Volumes/trj-data/rabs-unified-retained-source-20261102/attempt-2-terminal-*`.
    No forced-Fresh metadata, live deadline extension or active-source edit.
    - [x] Take a fresh existing thread-aware process_snapshot after attempt2:
      2,548 records, zero readable argv references to the retained source,
      read-ahead-dev target or prior driver, zero permission denials. Retain
      `job-unified-runtime-retained-source/attempt-2-post-deadline-processes.json`.
      This bounded argv check is not a complete cache-holder census or strict
      release admission; normal Cargo locking remains mandatory.
    - [x] Submit supported SAME-RUN resume02:45:44UTC, PID74024, keeping source272
      and the original10,800s host deadline; original TLS worker case runs
      FIRST, then service overlap, cross-worktree, components and QA.
      Immutable10,857-byte driver013977095cfba3974522458684cc94b06c82cc72f25ad0bfdf709e59994d4ec5,
      `job-unified-tls-first-20261103/run-carried-red.py`. Full source and four
      storage checks pass; preparation continues at the retained dependency
      progress. The earlier9/10 worktrees failure is carried as aggregate101
      even if every deferred case passes. No erased failure or release claim.
    - [ ] Collect each original canonical case's actual raw result and the
      four real TLS executions/replay count; preparation remains UNRUN proof.
  - [x] Run a bounded retained-binary diagnostic: physical rustc -vV0/0.599s
    and --print sysroot0/0.446s; the unchanged older managed-probe identity
    test1passed/0failed/0ignored, raw0,5.940s external. These controls differ
    (real compiler versus controlled query fixture), so they suggest overhead
    but establish neither causality nor a current-source performance win.
  - [x] Prepare the common process-group parser allocation candidate: borrow
    comm/tail, read only state/parent/group and allocate a name only for an
    actual member. Keep full /proc enumeration, existing raced/denied-read
    behavior, membership outputs, signaling, deadlines and cleanup policy.
    Add parent/group/state/truncation/nested-name controls; local fmt0.
  - [x] Freeze Linux-only source272 plus this one file, two complete passes:
    `85dc06ed-overlay-272b-process-group-parse-71765bb3a3d07d661f027c3078cf82902c0d7c4b3d972a9f55dc916c96b74d82`,
    manifest559bb9a6c363971e6db7cffc96e41a670b77481f2c10621a08f10e5b100c3d0c,
    1,697 matches plus58 original exclusions. Mac source allocation refused
    its storage guard; no local clone was made. The initial clone/read-tree
    ordering and controller timeout were corrected by waiting for clone0,
    read-tree0 and exclusively creating only absent verified files. No source
    overwrite, new exclusions or caller-local synchronization claim.
  - [x] Submit bounded native DSR component run02:39:37UTC, coordinator97295,
    tool rabs_process_group_component/version2.1.34-rabspgrp.71765bb3.
    Immutable5,630-byte driver7b62ee9f6d3b3961dbf40a8e6385f9dc80332e2cb4efe9528ae47c13f5a936b4.
    Normal Cargo freshness on the retained development target, explicitly
    line-tables-only debug profile. The artifact is a test executable, never
    a claimed daemon/worker. Actual native source is audited before/after;
    pre-staged Linux source differs from caller-local source by the declared
    file, so this is not strict release or caller-local sync provenance.
  - [ ] Compile and run every listed process_groups test, including ignored
    original controls and the new parser case; require a nonzero enumerated
    denominator, exact matching counts and source-after. No performance win
    or quiescence repair is established by a component pass.
    - [x] Observe native DSR component terminal timeout/raw5,3,699s including
      orchestration. No process-group test ran. Preserve terminal state/result
      under process-group-component; this candidate has no new runtime or
      performance qualification. Prior27/473/1464/etc sourcebe324 proof stays
      distinct. Do not treat this compilation timeout as a product test failure.
    - [x] Run UBS on process_groups.rs: raw1,2critical/184warning/46info.
      Both critical patterns are unchanged in the frozen source272 baseline:
      the generic configured process executable and fixed shell process-tree
      fixture. No suppression, changed allowlist or clean-scan claim. They
      are outside the parser diff; full compiler/runtime qualification remains
      pending. Startup spent time on normal package-cache locking and actual
      disk reads; native compilation has now begun.
  - [ ] Freeze and compile the measured-capacity capture fixture correction,
    run original receipt/cancellation positives and negatives, then complete
    workspace all-target check, strict Clippy and fmt for supported changes.
    Rejected b362 production code stays reverted. No complete current toolset,
    practical frontdoor, TLS worker or release pass is implied by these runs.
    - [x] Freeze trace9872 plus capture.rs only on admitted Linux ZFS:
      `85dc06ed-overlay-9872-capture-capacity-52a668d8683e1fcbf20ddc72888154e3783899ecdd1ef12af3aa18f1df511a2e`,
      manifest5fbd9652957566c0f123728649349936c8d3542ff131b7e3b284b28ce38bed0a,
      1,697 matches/58 original exclusions, two complete passes. No parser
      candidate or reverted fixed-stat-buffer runtime change is included.
    - [x] Submit DSR rabs_capture_capacity_component02:42:35UTC, PID34126,
      version2.1.34-rabscapture.52a668d8. Immutable6,058-byte driver
      9a8031ef28e8e866cb407a33afb85b24d90fc0e5c0650086e4a96509cb392792.
      Predeclared actual listed capture cases (at least12), all wrapper
      units (at least100), wrapper all-target check/strict Clippy, workspace
      fmt and source-after; no zero-run green. Linux pre-staged source and
      a clearly named test executable, not caller-local sync/release proof.
    - [x] Compile corrected fixture with native Cargo0,963.27s, then execute
      **12 capture tests passed/0failed/0ignored**, raw0,4.67s external.
      The actual pair queues16,039,936 bytes; report32,079,911 bytes. Every
      caller-loss, noACK, missing/invalid/partial receipt, suffix-resumption
      and unchanged absolute-deadline control passes. Full original wrapper
      suite then **106passed/0failed/0ignored**, raw0,10.11s external. The12
      capture cases are a subset, not118 independent tests. Original105/106
      RED remains retained; the corrected fixture establishes backpressure,
      not a production capture repair or real Cargo/worker/performance pass.
      Logs retained at `/Volumes/trj-data/rabs-wrapper-trace-20261103/capture-capacity-component/`.
    - [ ] Finish wrapper all-target check, strict Clippy, workspace fmt and
      source-after for source52. Full workspace qualification and actual
      runtime acceptance remain separately pending even if these pass.
      - [x] Source52 DSR662d4f92 is terminal completed/raw0: wrapper check0
        705.41s, strict Clippy0/294.95s, workspace fmt0, full source-after0.
        Full workspace compiler check/Clippy were NOT part of that scoped
        driver. Terminal state/result/run retained under capture-capacity-component.
        Artifact is a test executable, never a claimed shipping wrapper/toolset.
  - [x] Bound alternate-capacity probes: ts1 has the pinned toolchain and a
    healthy mounted NAS, but root and/tmp fail14% (tmp also fails20G).
    No build was launched there. Earlier be324 retains a verified daemon,
    but its old source/global Cargo cache are on below-floor filesystems;
    no new writes or mixed older worker/wrapper qualification were attempted.
  - [x] Probe S7's named deployment targets23:46UTC, using the fresh
    authoritative worker list. Both hz2 and vmi1149989 are reachable, have
    glibc2.43 and bwrap, and lack rabs-wkr on PATH. Presence of bwrap is not
    a namespace or RABS execution pass. hz2/data has18,791,071,744 bytes free
    (2.914%); vmi1149989/data28,959,752,192 (3.485%). Both SBH guards exit1;
    tmp volumes also fail20G at5,494,403,072 and17,986,084,864 bytes free.
    No deploy/install/cleanup/threshold change. SSH's configured new-host
    bookkeeping warning is retained. Continue actual runtime validation on
    admitted ZFS; S7's clean deployment/doctor/uninstall acceptance stays open.
  - [ ] Re-probe S7 storage and actual namespace capability before deployment
    once those named targets can be admitted. Do not substitute another host's
    positive result, a bwrap executable path, or old free-space numbers.
- [ ] Requalify the adapter contracts and CAS differential/migration/reopen
  cases required by ADR007 after runtime unification. Equal published source
  does not prove that merging formerly separate runtime globals/TLS is safe.
  The selected native driver does not yet cover all of these targets; keep
  this explicit follow-up before promotion or installation.
- [x] Attempt the actual public strict-remote Cargo entry using the private
  DSR-built Mac client and original no-dependency fixture. Wrapper
  `rchw-16ce6041-ce7e-4e13-ac1b-afbecb429a6d`, build30091812672635086,
  exits103 before Cargo: source supervisor terminates with status9 and no
  completion receipt. No RABS body, worker execution or cache result exists.
  Supported recovery returns0 and confirms terminal acknowledgement and
  retired ownership; retain
  `/Volumes/trj-data/rabs-rch-cargo-readiness-terminal-20261102.json`.
- [x] Check the private client's source-holder and SSH acquisition code against
  the working tree: both match clean85dc exactly. Rebuilding identical code
  will not fix this failure. Original Linux heartbeat/exact-release test
  passes1/1. A separate execution of the same original test through the
  production framed stdin bootstrap (103,453 bytes) also passes1/1. This
  bounded primitive/transport result does not qualify the compiled SSH path
  or establish the cause of the observed supervisor termination.
- [ ] Diagnose the public source-supervisor failure with an actual failing
  reproduction before editing ownership or liveness code. Preserve synthetic
  SIGCHLD/stopped-monitor revocation, exact release and original deadlines.
  - [x] Reproduce the same error with large real stdin/heredoc bootstraps.
    Added optional non-reaping signal-origin diagnostics to the existing
    error, with two original-code RED assertions and an exact-release fallback
    test. The observed notification is a normal child exit (code1/status0),
    followed by monitor SIGKILL/status9, before readiness. No SIGCHLD gate is
    relaxed or ownership inferred from a numeric PID.
  - [x] Manually retain the live transport's delivery shell, matching the
    already-correct finite-RPC framing. Its heredoc writers no longer become
    children of the observer. Explicit exit propagates status and prevents
    tail-exec or another stdin read. Keep the original Rust release/caller-loss
    cases and add both again with128KiB padding; their10s acquisition and90s
    heartbeat limits remain unchanged. Compiled regression is still pending.
  - [x] Execute paired real Linux login/stdin/kernel-lock probes at the
    unchanged production90s idle and existing5s readiness limits. Old framing
    passes1/2, fails1/2 with supervisor9; new framing passes2/2, including
    exact release, durable claim preservation and available locks afterward.
    The probe itself exits1 because it predeclared both old cases would fail;
    retain that mismatch rather than reclassifying the whole invocation green.
    This is a protocol reproduction, not compiled Rust/public RCH acceptance.
  - [ ] Complete native Mac DSR development client
    `2.1.34-rchframe.1ade3f8b`, source
    `85dc06ed-overlay-source-framing-1ade3f8b9c271c0056e766ff4be44daf290c33eb819c7e0f7aea532c83bd9d68`.
    Only holder diagnostics, SSH framing/regression and Python tests differ
    from clean85dc. Use ordinary dirty development mode, not the copied
    release contract that correctly refused the earlier untagged overlay.
    Native-only, one Cargo job, original20GiB admission, no publication or
    default installation. Engine409/409 reverified. Fresh private APFS build
    root has37.91GiB free. No product release gate changed.
  - [ ] Use the new client for same-ID recovery of
    `rchw-d1d43a04-dc22-42e3-9707-8570843b916e`, build30091812672635114.
    With pinned nightly2026-08-31, the public attempt acquires source authority,
    transfers all6 fixture files and Cargo reports Finished in23.89s. Then
    process/disk supervision refuses completion: background writers did not
    stop, scoped completion unconfirmed, execution255 and CLI1. RABS activation
    is unproven. Ownership remains retained: recovery30s times out; two further
    attempts fail with source supervisor9. No command replay or manual lock
    removal, daemon restart, cancellation of peers or fabricated ACK.
  - [ ] Diagnose actual writer-closure failure after supported recovery.
    Read-only complete procfs censuses on the busy Linux host take1.26/1.27/
    3.42s; this observation does not prove which writer survived or justify
    extending the original2s cleanup bound.
  - [ ] Resolve or classify the complete holder suite's actual RED results:
    90 tests ran,23 failures and4 errors (these include subtest counts).
    Several pair fixtures are rejected for unsafe record/directory permissions;
    other cases hit original timing bounds. The standalone SSH environment
    selected `/scratch/tmp`, unlike the DSR acceptance runner's explicit `/tmp`.
    Preserve raw results; no blanket green or unverified attribution to load.
    Mac four-case probe has two passes/two failures; original85dc independently
    reproduces normal-release killpg EPERM. No Darwin qualification claim.
  - [ ] Run compiled framing regression and required workspace check, strict
    Clippy and fmt on a complete cut including this fix. Current RABS272 run
    does not contain these later RCH edits. UBS reports three pre-existing
    critical findings in trusted test subprocesses and the intentional0666
    rejection fixture; retain all negative assertions and do not suppress them
    to manufacture a clean scanner result. No commit/promotion by this agent.
  - [x] Isolate custody-fixture permissions with the original seven complete
    cases, including malformed, writable, symlink and hard-link negatives:
    all7 pass with private fixtures. Make that fixture's umask explicit and
    restore it with addCleanup; production permission checks stay unchanged.
    Correct the new diagnostic assertion to use os.CLD_STOPPED (the signal
    module lacks it on this Python). Combined7 custody+18 session run has
    24 passes/one BrokenPipe error while sending a partial heartbeat; unchanged
    exact partial-heartbeat case then passes1/1 in1.616s. Preserve both results.
  - [ ] Retire the first Mac DSR attempt honestly: its coordinator disappears
    before the intended cancellation can run; the ownership assertion refuses
    to signal a missing leader. State still says running, no terminal receipt,
    and a local Bash descendant remains. No completed/cancelled native result
    is asserted. Its sampled leaf is blocked writing a heredoc, before native
    compilation. Preserve recipe/log/sample; no manual lock or state cleanup.
  - [x] Complete the shorter ordinary Mac DSR retry, run
    `22004a69-367f-488e-9918-cef3607ab1e2`, same source1ade3f8b, private state
    `/Users/jemanuel/.local/state/rch-source-framing-short-dsr-20261102/state`.
    Native logs show actual compilation (fsqlite-core at22:04UTC), unlike the
    abandoned orchestration attempt. Shortening this development recipe moves
    smoke/audit outside the build command; it does not qualify product gates.
    - [x] Actual DSR completed0 at22:09:15UTC; native target0 in713s,
      Cargo release build11m32s and version0. Bundle5,969,698 bytes,
      SHA07666c18e5b3c28d5c10878baf146a9c1d803d79d1eff2f95b8ea7a1e48be068.
      Upload and build trees each match1,697/1,740 files with43 exact Beads/log
      omissions; independent post-terminal build-tree audit matches again.
      No source difference. The development purpose remains explicit despite
      the ordinary engine's generic publishable metadata; no release dispatched.
    - [x] Extract only the verified regular rch archive member into a fresh
      private directory, leaving installed defaults alone. Binary10,980,112
      bytes, SHA93dd9d2642ed4dca342344fa598fd4287ce0a1e08fc17f911483ac643d9f0e8c,
      at `/Users/jemanuel/.local/state/rch-source-framing-client-20261102/bin/rch`.
      Version and JSON config-get both0, empty stderr; hash unchanged afterward.
    - [x] Use that actual compiled client for same-ID recovery, without replay.
      `rchw-d1d43a04-dc22-42e3-9707-8570843b916e` / build30091812672635114
      now recovers with exit255 preserved and terminal acknowledgement true.
      Genuine journal is finished; sources_released/tree_retired/pair_released/
      retired all true. Receipt
      `/Volumes/trj-data/rabs-rch-cargo-readiness-framing-recovery-20261102.json`,
      SHAac67105e33d7b5e07843b84652d18a171add46b2a42e7e211a77b6666df8d25d.
      This proves useful real-path recovery through the framing repair. It
      does not turn the original writer-closure failure into a Cargo/RABS pass.
      Recovery logs retain daemon130 versus delivery255 disagreement and the
      incompatible config-cache warning. No manual state or lock removal.
    - [ ] **Storage-admission limitation disclosed22:20UTC:** retained
      preflight is DSR split20GiB role admission, not a physical-USB SBH14%
      receipt. No such pre-build backing receipt or owner exception exists.
      A peer reports the physical backing currently fails14%; the retained
      health itself reports USB cargo_target1.660TB free and image40.702GB.
      Do not infer physical admission from an image pass, full preallocation,
      or actual compilation. Native build/recovery outcomes above remain real
      but are not complete storage/release qualification. No further builds on
      this backing; Linux validation uses independently admitted healthy ZFS.
      Earlier unqualified references to unchanged storage gates must be read
      with this explicit missing-role limitation, not as full backing proof.

**Worker-local RABS activation — concrete wiring gap, new45994eed cut.**

- [x] Trace actual public command construction after the successful Cargo
  foreground: `add_cargo_isolation` makes Cargo opaque inside sh-c before the
  common opt-in matcher runs. Both source-content and clean-overlay guards
  likewise hide literal Cargo. Thus the selected RCH_RABS_WORKER_CACHE flag
  can silently miss preparation, even though its standalone builder tests pass.
- [x] Manually bind preparation before ordinary Cargo isolation and at the
  actual Cargo argv inside both configuration guards. Prefix controls, private
  CARGO_HOME, toolchain selection and all configuration refusals remain ahead
  of installed launcher/Cargo execution. Default/unsupported commands retain
  existing behavior; existing bootstrap owns lifecycle, fallback and authority.
- [x] Add a focused Linux regression for native compilation, covering ordinary, clean-overlay
  and owned-source paths. Explicit routing fixtures require preparation once,
  Cargo once with exact argv/stdout, and nonzero37 propagation. They exercise
  the real bootstrap/processes but are NOT real RABS daemon/cache evidence.
- [x] Freeze separate full source
  `85dc06ed-overlay-272b-worker-cache-wiring-45994eed4eb1624221b1cc512b98a8aa5203464c40fbb7ff3eb961ed6824cfa5`:
  exactly seven RCH/test files differ from272;1,755/1,755 reverified, zero diff.
  Manifest24078d0e3d3ceb5ad035082fa1227a79a706fcd56caa3a43f06fd64e9a7f7a18.
  Workspace fmt check0 after manually applying only its reported formatting.
- [ ] Finish native-only DSR toolrch_worker_cache_wiring,
  version2.1.34-rchwiring.45994eed, session76253, private state
  `/Users/jemanuel/.local/state/rabs-worker-cache-wiring-dsr-20261102/state`.
  Source syncing at22:04UTC. Recipe runs the new routing test, strengthened
  source-lock release/caller-loss case, original config guards, workspace
  all-target check, strict Clippy and fmt, then builds rch. One Cargo job,
  declared10,800s orchestration, original storage/product/test gates unchanged.
  First failure stops the chain; later unrun commands must remain unrun.
  Actual run50520372-7a9f-4824-a0d4-0c9931f4d1dc was managedrunning.
  Both native storage guards0; Cargo test is active on the owned target and
  retained private Cargo home. Independent synchronized-source audit during
  preparation matches1,697/1,755 plus58 exact policy omissions, zero diff.
  This audit is not retroactively called a pre-build check. Runtime result
  and required QA remain pending. A read-only observation finds Cargo in
  kernel wait; no lock-contention or scheduler-only cause is established.
- [x] Observe attempt1 terminal timeout at the original host deadline:
  target status timeout/exit5,10,924s including orchestration; aggregatefailed.
  No unit test ran. Preserve terminal state/result, original recipe and native
  log; this is neither a product assertion failure nor a successful build.
- [x] Use the existing source-bound thread-aware process snapshot after
  timeout:2,420 records, no member of native group244998, original Cargo247963
  absent. This is original-group closure, not arbitrary system-wide cache
  holder proof. Keep ordinary-development cache reuse distinct from strict
  release admission.
- [x] Resume the original DSR run01:08:44UTC, detached coordinator10465,
  using the exact retained execution source and target. New immutable6,570-byte
  driver `567841287d02a8aef5303a485fd57e1caadedb9bb72d19b1d1cbba6746d7444a`
  repeats the group check and full retained/new-upload source audits, then the
  same test and QA chain with the original product gates. Normal Cargo owns
  artifact freshness; there is no forced Fresh or live deadline extension.
- [x] Retain attempt2 terminal timeout/raw5,10,900s; no native routing unit
  executed. Separate state/result/recipe are preserved under the same local
  worker-cache-wiring evidence directory. Post-deadline thread-aware snapshot
  finds no member of native group2614742 and Cargo2621664 absent; this proves
  that original group's closure, not all cache holders.
- [x] Resume the SAME50520372 DSR run04:19:54UTC, coordinator47585, with exact
  source459 and its retained ordinary-development target. New immutable7,409-byte
  driver a644c5bd16f12a356f0a0985707d74bf85e58a11fdf88dd30f7b7bbadcdf9383
  keeps all three original focused patterns, nonzero denominators, source audits
  and mandatory workspace QA. Build/retain the normal client after those tests
  and before broader QA, so runtime experiments need not wait on unrelated
  checks; overall qualification still needs every required check. Original
  product budgets and10,800s host deadline stay. At04:26UTC fsqlite-core is
  compiling; no new routing pass or current client exists yet.
- [x] Retain attempt3 terminal timeout/raw5,10,868s, ZERO focused tests and no
  normal client checkpoint. Save attempt-3-terminal-state/result.json under
  worker-cache-wiring evidence. Do not blindly repeat on busy trj; new TS2
  physical-ZFS/private-SSH admission work above is capacity preparation, not
  a compiled RCH routing pass. All original routing/QA requirements stay open.
- [ ] Observe routing, source-lock and config-guard test denominators; require
  actual nonzero test counts as well as raw exits. Finish workspace check,
  strict Clippy, fmt, rch build and both source-after audits. Retain the first
  failure and mark later commands unrun. The inherited manifest description
  still names an older two-file cut; its complete file map binds the actual
  seven-file RCH overlay, and the descriptor text is not used as byte evidence.
- [x] Execute the original nine Linux bootstrap regression methods as a
  supplemental source-bound diagnostic, raw0,33.252s libtest-style summary
  (34.930s external), no skips. Selected worker_cache.rs, worker_cache.py and
  test_rabs_worker_bootstrap.py bytes match source459 before/after; original
  per-fixture6s deadlines stay. Startup poisoning, byte-exact argv/stdin/env,
  jobserver descriptors, cancellation and exactly-once fixture Cargo pass.
  The preparation API and Cargo are explicit fixtures, so this is not a
  compiled Rust routing, RABS daemon/cache, real worker or release/CI result.
  Logs/report: `/Volumes/trj-data/rabs-worker-cache-wiring-20261102/bootstrap-source-regressions.*`;
  log SHA-2561ecc55c2f3f9140f4960b748caf2fccdb93084020d35e6a26a3dd5a09da3d690.
- [ ] Bind native source before/after and actual artifact identity. Then build
  the matching private Mac client through DSR and prove real public opt-in
  preparation with an actual installed private RABS toolset and real Cargo.
  The retained compiled Mac1ade client repairs source framing only; it does
  not contain this later worker-cache wiring fix. Current RABS272 acceptance
  likewise excludes these seven later RCH edits. No combined-source claim.
  Further Mac builds on the image are held by the physical-admission gap
  above. Prefer proving the actual opt-in path with the newly built Linux
  client and private RABS tools on qualified ZFS once they exist, explicitly
  distinguishing same-host SSH from distinct-host/fleet or Mac qualification.
- [x] Probe mandatory same-filesystem reflink on healthy ZFS using a new
  private retained data fixture: cp --reflink=always returns0. This establishes
  filesystem capability only, no RABS clone/identity/performance result.
- [ ] If current startup acceptance still fails, exercise the existing real
  verified-reflink test and a full-toolchain deployment on that filesystem.
  Production canonical ToolchainPool already accepts try_verified_reflink;
  its current original service fixture uses a /tmp state root, so moving
  only the source would still cross filesystems. Preserve that adverse
  original fixture/result and unchanged deadlines. Practical profile placement
  may be tested separately with equivalent complete bytes, not counted as
  passing the unchanged service fixture or as a speed win without live stock.

**Mac client build enabler — DSR only, separate clean source `85dc06ed`.**
This unblocks development tooling; it is not the RABS `99d3bafa` runtime verdict
or delivery of the four RABS tools. Keep S7 open.

- [x] Fresh default DSR checks: mmini fails with 10.37 GiB free; mminiold
  fails because its configured ExtData build volume is 96% used. Retain the
  unchanged 20 GiB minimum and usage thresholds.
- [x] Create one new, fully allocated 64 GiB file on mminiold's external
  ExFAT volume (1.8 TB free before allocation), containing case-sensitive APFS.
  `/Volumes/USBNVME16TB/DSR_RCH_NATIVE_20261102.dmg` is mounted at
  `/Volumes/DSR_RCH_NATIVE_20261102`. No existing file, device or volume was
  overwritten. The file stays retained; no deletion is authorized.
- [x] Prove ownership enabled, private directory 0700 and file modes
  0755/0644/0600 preserved exactly. Fresh per-run DSR health passes 0:
  build root 63.69 GiB free; root/home remain warned at 24.63 GiB, above
  the unchanged minimum. Only the isolated DSR config selects this new path;
  global hosts/configuration remain unchanged.
- [x] Prepare clean main `85dc06edb34010930d443977e43eaf43f07e5892`
  in `/Users/jemanuel/.local/state/rch-mac-source-85dc-20261102`, local
  diagnostic tag `v2.1.34-rchdiag.85dc06ed`, no source edits or new code commit.
  Pin nightly-2026-08-31, the actual CLT SDK and one Cargo job.
- [x] Verify all 409 files of the frozen DSR engine against its manifest.
- [x] Actual first run `f11d4094-0b63-45dd-90a4-383c5589b8c7` passes
  source/cache admission: 710 locked registry packages, five Git packages,
  54,540 authenticated source files. It then fails before Cargo (DSR 6,
  native setup 1): the recipe redirected into an uncreated target directory.
  Preserve `/Volumes/trj-data/rch-mac-native-99d3-20261102/build.log` and
  `recipe-before-target-directory.yaml`; this was my recipe error.
- [x] Add only target-directory creation before redirection and submit a fresh
  DSR diagnostic attempt (session 14521). The per-run directory name retains
  an earlier planning label; the actual Mac source is clean `85dc06ed`, not
  the RABS `99d3bafa` overlay. No prior failure is converted to a pass.
- [x] Compile all three native Mac RCH binaries through DSR. Run
  `4b7bfc7a-4b41-4027-8969-c2db777833e8` completes 0 in 811 seconds:
  clean `85dc06ed`, pinned nightly, native `aarch64-apple-darwin`, three
  successful Cargo binary artifacts. Purpose is diagnostic-native;
  publishable/signing are false. This is not full-package tests or RABS proof.
- [x] Run the built client's version/source check and JSON config read;
  all three binary hashes remain unchanged. Retain actual native build/smoke
  outputs in `/Volumes/trj-data/rch-mac-native-99d3-20261102/native-results`.
- [x] Retrieve and verify the 11,134,795-byte diagnostic bundle, SHA-256
  `dc68fa154235c474ff93928d9be90f92b4700c808f201354b4e64914a68de45c`.
  Its three regular arm64 Mach-O binaries match the native artifact hashes.
  Extract privately under `~/.local/state/rch-mac-client-85dc-20261102/bin`.
- [x] Run private-client read-only probes: version, config, current daemon and
  workers list all pass (4/4, 17 workers). Before/after controls preserve the
  default client hash and daemon uptime; all candidate hashes remain unchanged.
- [x] Attempt the existing hello_world fixture as a real strict managed job,
  with predeclared positive 10 passed/0 failed/3 ignored and all-cases
  11 passed/2 intentionally failed/0 ignored, preserving Cargo exit 101.
  First attempt refuses an out-of-canonical-root scratch directory (103).
  Copying the same five source files into the configured canonical root
  reaches trj selection but namespace initialization refuses before any source
  or execution grant: `RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED status=0`,
  worker status 73, CLI 103. Build `30090363205058943`, wrapper
  `rchw-7c221dc7-6608-4ce2-ab2c-3c20e37caf86` is terminal/acknowledged;
  there is no execution recovery record. Neither Cargo case ran.
  Retain both `mac-client-real-job.log` and `mac-client-canonical-root-job.log`
  under the same `/Volumes/trj-data/rch-mac-native-99d3-20261102` directory.
- [ ] Finish diagnosing the original namespace-control interruption before
  considering default-client replacement. Real managed-job execution and
  retrieval subsequently complete below. A separate exact-85dc finite
  controller/printf probe passes on trj; that alone does not validate topology
  initialization. No timeout, ownership guard, default binary, daemon, worker
  slot or priority was changed. No public release or global install yet.
- [x] Diagnose the configured-path mismatch: Mac canonical root is
  `/Users/jemanuel/projects`, but worker `/dp` points to `/data/projects`.
  A private sibling alias also refuses because its parent is root-owned 0755;
  no existing alias, ownership or mode is repaired or replaced. Select the
  existing supported off-root route with the exact five-file fixture as
  `RCH_CANONICAL_PROJECT_ROOT`; the worker stages under its configured
  `/data/tmp/rch/offroot/` and requires no global alias. Two attempts on this
  route refuse before execution; the first reports a killed source-lock
  supervisor without completion receipt. Their journals acknowledge terminal
  cancellation and all releases. The cause of that interruption is unresolved.
- [x] Complete the same real workload through that route, with optional config
  cache disabled to avoid mixed-version cache churn and proper debug logging.
  Do not infer that cache isolation caused the earlier interruption to stop.
  Build `30090363205058947`, wrapper
  `rchw-77b655f9-f3f2-442f-b218-45050c324d94`, actually compiles and executes
  on Linux `threadripperje`: positive Cargo exit 0, 10 passed/0 failed/3
  pre-existing ignored (13.028s); all existing cases including ignored exit
  101, 11 passed/2 intentional failures/0 ignored (3.018s). The unchanged
  exclusive launch marker records one execution. CLI preserves 101 and retrieves
  all three portable result files; both source audits match 5/5 files.
- [x] Freshly inspect retrieved Cargo logs/report and the terminal journal:
  result phase complete, returned/remote exit 101, terminal acknowledged,
  sources/pair released, tree retired and ownership retired. Candidate hashes
  remain unchanged 3/3. Actual retrieved report is
  `/Users/jemanuel/projects/rch_client_probe_85dc_20261102/.rch-tmp/client-pipeline-proof/run.json`,
  SHA-256 `9846a655e5700b30294cda1e9f060f35b9e364ee2011d71bdff854825aec7bb7`.
  Raw client log is `mac-client-isolated-diagnostic-job.log` in the DSR run's
  controller directory. This proves the private RCH transport path, including
  nonzero result delivery; it does not qualify RABS Cargo/TLS/fleet serving.
  A fresh daemon query confirms uptime increased from 73,665 to 75,638 seconds
  and the default client hash is unchanged. Its admission subresponse remains
  `unknown` because the old daemon's response lacks the new `success` field;
  read-only connectivity and this one managed job do not prove full protocol
  compatibility with the installed daemon.
- [ ] Investigate the retained pre-execution supervisor interruption before
  treating this single success as reliability evidence. Keep the default client
  and live daemon intact until a separate scoped rollout is justified.
- [ ] Continue S7's original RABS packaging, portable-platform, signing and
  installation/upgrade acceptance separately; this RCH client is an enabler.

- [x] Merge upstream d05cefb2/a1fe627c without changing the running e808 source.
  The sole conflict is the same six-case mutation-table type alias; all cases
  and assertions survive. Merge 9e5c7020 includes no manifest/lock changes.
- [x] Execute the new real-filesystem projection and real-socket continuation
  code within full native daemon/sandbox/worker runs; retain the actual reds.
- [x] Box the 232-byte owned continuation variant; add no lint allowance.
- [x] Set required private modes on two cache fixture parents and the TLS
  source receiver fixture. Production directory refusal remains unchanged.
- [x] Retire the prior cache writer before the corruption/reopen test's next
  owner. Corrupt bytes still require upload, cannot seal, then repair exactly.
- [x] Serve and verify zero-byte stdout before the failed compiler's stderr
  in the actual TLS receiver fixture; preserve compiler exit 101 and no output
  installation, no artifact request and no second execution assertions.
- [x] Correct the missing Unix trait import found by actual compilation.
- [x] Re-execute the complete TLS receiver suite: 26/26 at 2432bae3.
- [x] Finish 2432bae3 workspace/all-target check, strict Clippy and formatting.
- [x] Execute 2432bae3 matching real-Cargo worktrees and exact archive consumer.
  Preserve 10/11 worktrees and 0/1 archive, not a qualification pass.
  Normal optimized tools prepare in 2m31s with the existing cache context;
  runtime acceptance remains pending. Original 300s Cargo limits remain.
- [ ] Fix the next real canonical failure before another full 30-case run;
  retain all nine e808 failures, one interruption and ten unrun cases.
- [ ] Diagnose the real tracked-OUT_DIR refusal from complete decision records;
  retain the original execute/no-hit/no-publication and current-output assertions.
- [x] Re-execute that unchanged case alone, 1/1 at 4be42338; do not treat its
  pass as an established production repair. The complete rerun retains four
  distinct real-Cargo failures above, including two cleanup deadline failures.
- [x] Implement explicit no-delay policy on both authenticated socket paths.
- [x] Try typed kernel nonmembership filtering before complete owned-group
  verification. Actual 177 native tests reject it: Linux group zero cannot be
  represented by Rustix's return type. Retain both raw failures; no speedup.
- [x] Replace that query with bounded PID-checked procfs membership in ffd60644,
  preserving both sweeps, entry/deadline bounds, full member/thread identities
  and the successful-signal/live-member negative. Add group-zero fixture coverage.
  Actual 77 wrapper acceptance is 111/112 and the filter loses the same-invocation
  timing control. It is withdrawn at 478a8866; no performance win is claimed.
- [x] Restore the complete bounded wrapper observer after that measured loss,
  retaining both independent sweeps, original two-second budget, full identities,
  group-zero coverage and successful-signal/live-member negative.
- [x] Correct the transport wake timer's clock-domain mismatch in ffd60644.
  Injected time alone decides expiry; early native wakes rearm without granting
  expiry. Preserve the original exact-nanosecond J011 and native-wakeup tests.
- [x] Reuse scan storage and parse only the existing required fields in the
  shared process observer (77de3a25), without truncation or fewer observed PIDs.
- [x] Compile and execute the 77 wrapper target; retain 111/112 and withdraw the
  losing filter. Adapter compilation and later targets were interrupted by
  exact owned cancellation; supported recovery acknowledges terminal 255.
- [x] Diagnose the 177 metadata test hang from actual native thread state.
- [x] Bound the existing fixture's listener accept by its original ten-second
  IO budget; keep all original protocol assertions and stream deadlines.
- [x] Execute the complete final 1d081ac4 cohort, including the complete wrapper,
  complete adapter, original process-group cleanup negatives, native timer
  wakeups and actual TLS consumers. Existing 177/77 results remain red above.
  The 478 predecessor's results and superseded static commands remain explicit
  below; do not rerun a known obsolete source to manufacture qualification.
  All nineteen commands complete. Component fixes pass their original targets;
  budget, worker reuse and private-parent fixture reds remain explicit.
- [x] Recover an existing current CSS dispatcher without replacing/restarting
  the controller daemon or enabling Actions. Keep its one-slot capacity.
- [x] Diagnose the source gate's 1,191/1,199 refusal. Preserve target_cache source
  and reviewed public Git templates through private capsule exclusions; verify
  all 1,199 source hashes before Cargo. No global config or expected hash is weakened.
- [x] Retire only the obsolete 478 owner after its real-Cargo consumer finishes;
  retain all completed rows and interrupted/unrun phases. Supported recovery
  acknowledges 143 before any warm target reuse; CLI 255/daemon 130 remain distinct.
- [x] Retain complete 478 protocol 499/499, wrapper 112/112, metadata 10/13 and
  adapter 125/129 outcomes. Original cleanup/shutdown timing limits remain.
- [x] Execute all 1,328 daemon library cases and all four TLS/continuation
  targets at 478, zero ignored, all passing. Later source changes need their
  own relevant consumer checks; no distinct-host/fleet proof follows.
- [x] Repair the actual completed-Sleep repoll in d6273c0e; require repeated
  early polls to stay live, arrange another wake and expire only at the exact
  injected-clock boundary. Complete adapter target at 1d passes 130/130,
  including the new negative, original J011 and native timer consumers.
- [x] Trace blocked-prefix failure against the exact native wrapper. It expires
  before stderr delivery after fixture formatting consumes about 357/500ms.
- [x] Prepare the identical fixture wire bytes before startup, keeping every
  product deadline and prefix/ACK/compiler assertion. Add subprocess diagnostics.
- [x] Execute the complete metadata protocol target at 1d: 13/13, zero ignored,
  both blocked-prefix lanes pass. Earlier no-connect failures do not reproduce;
  their cause remains unproven. No producer-generation latency claim follows.
- [x] Compile and execute the d627 repairs within the final 1d081ac4 cohort's
  complete adapter target, all thirteen metadata
  cases and actual TLS/continuation consumers. Publish both lane outcomes and
  retained failures; this fixture excludes producer-generation latency.
- [x] Run 1d081ac4 full workspace/all-target check, strict Clippy and formatting
  after unchanged disk guards; do not inherit the frozen 478 check results.
  All three exit 0: 1,064.900s / 264.688s / 7.295s.
- [x] Diagnose scan-count-based residual escalation in the actual cleanup
  failures; repair the original 100ms wall-clock policy at 1d081ac4 without
  reducing complete observations or treating a signal as settlement.
- [x] Compile and execute its slow-real-census regression, both original process
  timing cases, native shutdown bound and the complete adapter target: 130/130.
- [x] Complete the daemon and worker consumer targets at the same repaired source.
  Daemon and all four TLS/continuation targets pass; worker retains 337/340 with
  the three original Cargo reuse failures. This is execution, not qualification.
- [x] Strengthen the new slow-census falsifier when integrating the reviewed
  upstream snapshot: a 250ms injected full-scan delay guarantees the old ten-scan
  policy misses the unchanged two-second bound even on a fast host. Keep real
  processes, complete scans, independent settlement and reaping assertions;
  compile and run the strengthened test. Do not claim the current 120ms fixture
  deterministically rejects the old policy on every host.
  The 250ms version compiles and passes within the complete e7 adapter target:
  130/130, zero ignored or filtered, 46.20s libtest / 97.358s command.
- [x] Apply the 250ms falsifier and explicit 0700 fixture parents in the isolated
  integration checkout while the frozen full run continues. Formatting passes;
  scoped UBS findings remain reviewed and unsuppressed.
- [x] Compile and execute the full fourteen-case process-tree target after the
  private-parent fixture repair. Preserve every original compiler, namespace,
  jobserver, output, cancellation and process-settlement assertion, and report
  explicit SKIP markers separately from executed native cases.
  At e7a94e7c it passes 14/14, zero ignored, filtered or SKIP markers, 833.63s;
  command exits 0 in 860.953s. Every original assertion remains unchanged.
- [x] After the 478 real-Cargo consumer and terminal acknowledgment, launch
  the complete 1d cohort with all 1,199 source files verified and three guards 0.
- [x] Finish all nineteen declared commands at 1d081ac4, including full
  workspace/all-target check, strict Clippy, formatting and every original red.
  The unsubmitted d627-only probe is superseded and must not be launched.
  CLI 101; supported recovery completed 101, terminal ACK true. Preserve the
  overall failure and all per-command receipts; no cancellation or inherited pass.
- [x] Audit every tracked source byte independently during the frozen run:
  1,679 match, zero differ; only the 46 declared metadata/example exclusions
  are absent. Preserve the source audit and full public Git archive.
- [x] After the current full run and terminal ACK, retain the matching current
  dev pair and rerun the original real-rabs-key canary: stock plus four fresh
  wrapped targets, earned verification, unchanged serving policy, all metadata
  byte comparisons and before/after binary hashes. Do not seed trust or infer
  performance qualification from one ladder.
  All five actual Cargo commands pass, all eleven metadata files match stock,
  and the final round serves eight dependencies without dependency execution.
- [x] Review and integrate the fixed upstream dceec4f3 snapshot before publishing;
  it adds admission/cancellation/reconnect/submodule work and RCH recovery fixes
  across 57 files (15,452 insertions, 1,590 deletions), with no file deletion or
  Beads graph delta. Preserve the active source and all peer work; requalify the
  merged source rather than inheriting this cohort's runtime/static results.
- [x] Freeze corrected merged e7a94e7c in a new private source capsule and prepare the
  complete 23-command successor, with the native fixture and stronger falsifier
  first and a pre-Cargo audit of every nonexcluded tracked file. Retain the
  unsubmitted fde preparation as superseded; do not launch it.
- [x] Complete the changed-source scanner after its aggregate analyzer-output
  failure by scanning all fifty original files individually with unchanged rules.
  Retain all sixteen finding exits and review their critical contexts; no
  acceptance flag, rule or exclusion changes and no scanner-green claim.
- [x] Complete the admitted merged-source 23-command run to a terminal result
  and supported owner acknowledgment. Keep every red gate and distinct native,
  static, shipping, performance, canonical and fleet boundary visible.
  Admitted at 00:42:32 UTC; both source gates and all three original disk guards
  pass before compilation. All 23 commands finish, CLI 101, supported terminal
  ACK true. The baseline failures remain individually recorded.
- [x] Record the new merged daemon result, 1,342/1,343, and exact StaleDeferred
  failure before changing anything. Preserve the original queue-cancellation
  test and existing stale-replacement refusal assertions.
- [x] Retain the exact e7 daemon harness and reproduce the original failing case
  alone, 0/1, exit 101 with identical StaleDeferred, before follow-up validation.
  Preserve its hash and deterministic baseline receipt without weakening a gate.
- [x] Implement a draft recognizing reaped, cancelled, unstarted demand only
  under its originating supervisor, retaining foreign/consumed/replacement
  refusal and adding a cross-supervisor shutdown/cancellation regression.
- [x] Repair the compiler-reported mutable-reference-to-constant warning with
  an ordinary counter initialized to the same full member limit; no allowance
  or assertion change.
- [x] Retain the merged RCH common failure and exact compiled-harness baseline:
  explicit inherited SIGINT=SIG_IGN reproduces original timeout, 0/1, exit 101.
- [x] Draft explicit setup ownership of INT alongside TERM/HUP, restoring the
  exact caller dispositions at Cargo exec. Preserve every existing gate.
- [x] Prove the two new real-process regressions reject the old adapter (one
  pass/one error), then run all three draft Python suites under ignored INT:
  9/9 bootstrap, 16/16 lifetime, 9/9 cleanup, no skipped cases. Keep fixture
  Cargo/preparation scope distinct from the pending compiled Rust embedding.
- [x] Retain the complete daemon result, 1,913/1,923, and independently preserve
  the exact selected harness before later Cargo graphs can replace it.
- [x] Reproduce all three original API journal cases with the unchanged harness
  under both umasks: 0/3 at 002, 3/3 at 077. Retain every failure and the exact
  permission-guard positive/negative split before changing the fixtures.
- [x] Draft private create_new/mode-0600 creation for canonical positive lease
  fixtures only; preserve malformed/alias evidence and every production guard.
- [x] Use the exact read-only production CWD helpers to identify the separate
  seven-failure host inspection boundary: same PID 1 yields unknown as the
  worker user and known idle as root. No cleanup, signal or census omission.
- [x] Rebuild the three original API cases under the normal 002 umask and retain
  the unchanged writable-journal negative. Preserve the seven unprivileged
  cleanup failures pending qualification with complete inspection; do not skip
  inaccessible processes or claim that the read-only root control passes them.
  All seven scan cases pass at b5, zero ignored; full RCHd remains pending.
- [x] Retain the complete CLI result (3,917 passed, 28 failed, two ignored) and
  exact Cargo-selected native harness. Reproduce portable-verifier and legacy
  cancellation failures independently, 0/1 each, before changing their scope.
- [x] Draft a concrete /bin/sh binding only in the portable fixture's restricted
  no-Python PATH; preserve both genuine hash-tool variants and all original
  positive/thirteen-mutant checks. Format and scoped UBS pass; native pending.
- [x] Run the exact portable case with the compiled repair and both unchanged
  finite-input modes; retain the old missing-Bash failure and source witnesses.
  At b5 it passes 1/1, zero ignored, 3.62s; all original mutation checks remain.
- [x] Execute both separately ignored CLI storage probes with the retained e7
  executable and physical-XFS preflight: real clone 1/1; 2,048 durable rustdoc
  publications 1/1. Preserve assertions, hashes and fixture-only remote-exit scope.
- [ ] Resolve the original broader CLI failure inventory without weakening
  source/identity/ownership gates; these are not cancelled or reclassified:
  - [ ] hook::ssh::tests::durable_source_registry_repairs_empty_legacy_cancellation_as_unowned
  - [ ] hook::ssh::tests::source_lock_scaling_cancelled_acquisition_releases_its_prefix
  - [ ] hook::ssh::tests::source_lock_lifecycle_supervised_claim_release_and_caller_loss
    Added by the b5 full-suite result; preserved e7 also fails independently,
    while preserved b5 passes independently. Cause remains unestablished.
  - [ ] hook::ssh::tests::source_pair_claim_does_not_mutate_source_before_full_grant
  - [ ] hook::ssh::tests::source_pair_execution_transport_loss_preserves_a_running_reader
  - [ ] hook::ssh::tests::source_pair_holder_loss_blocks_setup_capability_fallback
  - [ ] hook::ssh::tests::source_pair_holder_loss_never_authorizes_another_writer
  - [ ] hook::ssh::tests::source_pair_serializes_until_retirement_and_explicit_release
  - [ ] hook::ssh::tests::terminal_cancellation_command_preserves_quoted_evidence_and_exact_control_result
  - [ ] hook::tests::a_refused_retry_selection_keeps_the_previous_admission
  - [ ] hook::tests::clean_overlay_subdirectory_real_git_archive_and_cargo_preserve_selected_cwd
  - [ ] hook::tests::retry_custody_deduplicates_refusals_and_cannot_complete_a_new_attempt
  - [ ] hook::tests::retry_custody_preserves_direct_readmission_and_leaves_first_admission_unarchived
  - [ ] hook::tests::retry_custody_survives_uncertain_selection_and_writer_loss
  - [ ] hook::tests::retry_failover_socket_preserves_endpoint_and_admission_constraints
  - [ ] hook::tests::retry_selection_cancelled_response_requires_explicit_terminal_receipt
  - [ ] hook::tests::retry_selection_definitive_refusal_restores_previous_settled_evidence
  - [ ] hook::tests::retry_selection_dropped_query_leaves_durable_pending_without_old_receipt
  - [ ] hook::tests::retry_selection_late_refusal_cannot_restore_over_confirmed_cancellation
  - [ ] hook::tests::retry_selection_old_observed_completion_cannot_acknowledge_new_admission
  - [ ] hook::tests::retry_selection_selected_response_stays_pending_until_new_admission
  - [ ] hook::tests::retry_selection_unconfirmed_retains_new_intent_and_never_exhausts
  - [ ] hook::tests::test_layer0_pack_reaches_the_executed_remote_command
  - [ ] hook::transfer_orchestration::recovery::recovery_completion::tests::retired_recovery_resumes_at_daemon_handoff_without_contacting_worker
  - [ ] hook::transfer_orchestration::recovery::result_recovery::tests::other_results_publish_and_terminal_failure_resumes_without_recollection
  - [ ] hook::transfer_orchestration::recovery::tests::returned_outputs_do_not_authorize_terminal_ack_until_sources_release
  - [ ] hook::transfer_orchestration::recovery::tests::terminal_cargo_recovery_checks_original_local_producer_before_shortcuts
  - [ ] transfer::tests::durable_execution_missing_receipt_does_not_block_on_unread_stderr
- [x] After the complete e7 run and terminal ACK, freeze the combined follow-up,
  compile and run the original failing queue case, complete SharedWork tests,
  new foreign-owner regression, submodule closure/budget tests, complete daemon
  and actual TLS/continuation consumers. Run mandatory full workspace/all-target
  check, strict Clippy and formatting; retain e7's warning and failure receipts.
  Also rebuild and execute the original RCH common embedding test, its complete
  library, and RCH daemon/CLI consumers after the embedded Python byte change.
  The b5 17-command invocation completes with the explicit failing full-suite
  outcomes above; this checks execution, not overall acceptance or qualification.
  - [x] Freeze exact b5 source, before-Cargo full-source audit and three guards.
  - [x] Original cancellation control 1/1 and complete SharedWork target 19/19.
  - [x] Original compiled bootstrap embedding 1/1, including all 34 Python cases.
  - [x] Workspace/all-target check, strict Clippy and formatting, all exit 0.
  - [x] Complete daemon 1,344/1,344 and all 44 continuation/TLS cases.
  - [x] Complete actual Cargo worktrees and retain their selected binary pair.
    Actual worktrees 11/11, protocol 8/8 and wrapper 112/112 all pass. Matching
    pair/harness retained under preserved-worktrees-b5b43b3e/custody.json with
    verified before/after hashes; daemon SHA-256
    713fafb21f3f9d4586008a4eee289f3cc0a15c57e5d533624517a9a624dd6d78.
  - [x] Complete RCH common, daemon and CLI libraries; retain all residual reds.
    Common 2,497 passed / eight ignored; daemon 1,916 passed / seven failed;
    CLI 3,917 passed / 28 failed / two ignored. Overall 101, not qualification.
  - [x] Complete final full-source audit and exact owner terminal acknowledgment.
    Zero source/type/mode differences, exact prior exclusions; supported ACK true.
- [x] Execute the original optimized archive consumer through DSR after owner
  ACK. The supported DSR outer build bound is 10,800s, matching the earlier
  native orchestration envelope; original canonical per-command 300s remains.
  Preserve the full pinned SDK and keep run records outside the source root.
  DSR defaults its native outer bound to 3,600s. This private diagnostic bound
  was declared before dispatch; it does not qualify the routine one-hour CI
  envelope. The actual cold compile exceeds an hour while the pinned Git
  Asupersync compiler remains CPU-active. Preserve that build-cost gap, with no
  claim that runtime, shipping CI or the original archive consumer has passed.
  - [x] Prepare clean exact-tagged source and strict diagnostic-native dry-run,
    native TRJ only, concurrency one, nonpublishable, all storage floors intact.
  - [x] Confirm prior exact owner ACK, dispatch DSR, bind source/tag/run identity,
    synchronize exact source and pass actual target/tmp guards before compilation.
  - [x] Finish optimized tools/harness and verify actual Cargo-selected identities.
    Tools finish in 80m40s and daemon/harness preparation in 70m22s, both exit 0.
    Existing strict Cargo-JSON artifact collection identifies all five binaries;
    CoW copies match original bytes before/after capture. Local genuine custody
    receipt is rabs-dsr-diagnostic-20261101/canonical-custody.json, SHA-256
    de1b87edbcbafb8e443da8d63013453884f99ec1bcd088b872e4ffd8cab0641d.
    Optimized daemon SHA-256 is
    a4c23bd349648909d3a8d87f26a384cce4d3939b1090f7f86e9b6bc723b69c53;
    harness SHA-256 is
    058b6998f17c015007785092abb677558ff76c73aa5f12efd920f17b1912a063.
    At 06:12:18 UTC libtest reports running exactly one original archive case.
    Its runtime verdict and the post-execution custody check remain pending.
  - [x] Execute the unchanged original archive consumer and retain its raw verdict.
    0 passed / one failed / zero ignored / 30 filtered, 330.02s. First command
    times out at its original 300s bound; coordinator admission is logged, but
    the worker journal has no completed execution. No archive/replay pass.
  - [x] Verify source/toolchain/artifact custody after execution and terminal DSR
    status; distinguish runtime, collection, packaging and portable ABI outcomes.
    DSR exits 6 after rejecting its final artifact inventory. Its native target
    incorrectly says success despite Cargo's 101; preserve both receipts.
    Source audit: all 1,729 files match, zero differences. All ten original and
    retained binary hashes match; archive-passed.json is absent. Postrun receipt
    SHA-256 c1067008b3bc66a5fc4dc272a211527d5bcc6b4bc4d7c540df62c1e4d66ba980.
    Read-only process checks find no surviving test/compiler processes.
- [ ] Resolve the first canonical remote-execution timeout with the full SDK,
  unchanged refusal policy and original 300s bound before expanding this suite.
  - [x] Count the actual unchanged SDK: 70,324 regular files, 2,486 directories,
    no symlinks, 2,950,651,711 logical bytes. This is input size, not proof of
    the timeout's cause; no SDK component is removed or substituted.
  - [x] Prepare an original-case repeat using the same five retained optimized
    b5 binaries, full source/binary audits and read-only own-descendant process
    CPU/I/O/thread counters. No debugger, syscall tracer, kernel setting,
    threshold, source instrumentation or product code change is introduced.
    Immutable 5,344-byte TRJ driver SHA-256 is
    3a504edef857c5340616109a4994d0fcdf6a683df8481111cb0291fffd243a8e.
    Its exact result directory matches declared RCH collection. Dispatch awaits
    the active 8e terminal/owner ACK and precedes the broader DSR test job.
  - [x] Execute that bounded functional diagnostic, retain the raw 1-case
    verdict and missing-counter states, then use the observations to distinguish
    ongoing SDK transfer from a stall. A repeat pass would show intermittency,
    not a source repair or a statistical performance improvement.
    Actual repeat: 0 passed / one failed / zero ignored / 30 filtered, 192.38s,
    strict RCH raw 101 and owner ACK true. The first Cargo build completed in
    2m54s with three successful real TLS remote archive executions; its fresh
    workspace and delivered-program (42) assertions passed. The next original
    assertion failed: two parsed metadata-prefix ACKs, three required. Raw
    stderr shows Cargo text splitting the first JSON event. No assertion,
    parser, timeout or SDK input was weakened. All 1,729 source files and ten
    retained/original binary hashes still match. Genuine five-file evidence is
    retained in /Volumes/trj-data/rabs-archive-observe-b5-20261101; acceptance
    log SHA-256 7934b4977031a98f01de5391cf4e30b2ddf4f34ddd25c164336b4a3fb1fceea3.
  - [x] Repair the observed shared-stderr framing defect in private main
    7f2a3f6632984b4e6dbff057bb46d0253c97699a: render each bounded event with
    both newline delimiters before one write; route the metadata ACK through
    that same writer at its existing real acknowledgement boundary.
  - [x] Add a real OS-pipe regression with a separate foreign writer: the
    previous formatter loses 128/128 deliberately interleaved records; the new
    writer must preserve every record and escaped field. This is an executable
    negative control, not yet a native test result. Formatting/diff checks pass;
    targeted UBS reports zero critical, 220 warnings and 64 info across the two
    complete files. Existing contextual findings are not a clean scanner claim.
  - [x] Compile/run the new pipe regression and full daemon library suite on
    Linux, then mandatory workspace/all-target check, strict Clippy and fmt.
    New regression: one passed / zero failed / zero ignored / 1,344 filtered,
    actual test 0.01s after native compilation. Full daemon library: 1,344
    passed / zero failed / one ignored, 63.80s. The ignored case is the explicit
    real reflink toolchain-capture probe, requiring RABS_REFLINK_TEST_ROOT.
    Workspace/all-target check exits zero (267.21s); strict Clippy exits zero
    (291.91s, -D warnings); formatting exits zero (7.97s).
    Wrapper rchw-c0986833-275f-41c9-b8aa-2ed6ae7af0fc / build
    30080135327648001 is terminal zero with owner ACK true. Thirteen genuine
    result files are SHA-verified in rabs-framing-7f2a3f66-results-20261101;
    run.json SHA-256 d90472724a58199fd8840f5513b05626402615b4b8d57cfb169fd260010cd6c9.
    A follow-up with a fresh physical
    Scratch reflink root and --include-ignored must complete before calling
    this a complete daemon-library qualification.
    Follow-up is prepared, not dispatched: five commands, fresh physical XFS
    reflink root, complete --include-ignored daemon library and the strengthened
    actual diagnostic consumer. Its 4,493-byte driver SHA-256 is
    3b05c3920c7050906d8bb5ac362b51f2a9df552f508bd3adaf7bd98e74fbc90e.
    The exact DSR fixture manifest SHA-256 is
    dc105db54a997409d2fbf99cf2c5f771f94dd4fab70faf6ce3844862315c41ce;
    it verifies that only inode identity differs in the replacement negative,
    and keeps preserved files outside the artifact inventory. Earlier unbound
    inode-fixture preparation is preserved unused; it has no execution verdict.
    This follow-up then completes raw zero, full daemon library 1,345 passed /
    zero failed / zero ignored (66.57s libtest, 67.35s command), including the
    real reflink probe; strengthened DSR consumer also zero. Source audits
    retain all 1,683 transferred RABS files with exactly 46 declared exclusions
    and all 409 DSR files, zero differences. Wrapper
    rchw-dd968e02-67f4-4d3d-99fd-b0ec1aa12d99 / build 30080135327648003 is
    terminal zero, owner ACK true. Eight genuine result files are SHA-verified
    locally; run.json SHA-256
    431572d6ce6aee8c92eb0689a8bad21771d92ec92fc04d76a1931f634d27dfb7.
    Prepared strict RCH source 7f2a3f66: all 1,729 archive files, 1,199 Rust/
    manifest inputs; aggregate 0ef3f92b35099f32d3fb1e2a2b21ff9767d2c345ce204a6c15c66c3c39d1c3cd.
    Ten-command driver SHA-256
    3df19209dc35ee1fcd1ae26aaa52ae18be26eae4de1b57964261b1643b67eb11,
    5,073 bytes, exact result directory .rch-tmp/rabs-framing-7f2a3f66-20261101.
    The same batch first executes the corrected real DSR diagnostic fixture;
    its 409-file snapshot differs from the tested predecessor only in caller
    initialization. Test-file syntax and targeted UBS pass (zero findings).
    Dispatched at 08:17 UTC after the exact predecessor's terminal/owner ACK.
    All four original storage checks pass; corrected real DSR fixture is active.
  - [x] Build the exact repaired production-profile tools through DSR and rerun
    the unchanged original archive gate, retaining all three ACK assertions.
    The prior 300s timeout and subsequent receipt corruption remain failed
    evidence; first-build success alone does not qualify archive/replay.
    DSR run d844049b-b775-47f2-bdee-a9841cb14afd now terminates zero, one
    native Linux target successful, diagnostic-native/nonpublishable. The exact
    unchanged archive/replay consumer passes one / zero failed / zero ignored /
    30 filtered in 823.96s; each original 300s command bound remains intact.
    This current functional pass does not establish the cause of the older
    timeout or a comparative performance benefit. Genuine retained logs and
    final run.json are in rabs-dsr-diagnostic-20261101/system-7f2a3f66-retained-evidence.
- [ ] Repair DSR's two independently observed boundary errors before trusting
  subsequent target qualification. Keep the original run failed and unpublishable.
  - [x] Identify lost status: strict Unix reconstruction appends toolchain
    verification after the configured AND-list, masking a middle-command failure.
  - [x] Execute a four-case actual-shell/real-metadata baseline, retain failed
    setup separately, then verify preserved failure and no artifact collection.
    Final baseline is 3/4, with only early-AND falsely returning success and
    collecting an artifact. The fixed source is 4/4; the native supervisor's
    documented failure code is 6, while the controlled helper exits 101.
    Initial path/parser setup refusals and mistaken raw-code expectations are
    retained separately and are not product-gate or runtime passes.
  - [x] Capture configured build status explicitly before post-verification;
    preserve success and final/multiline failure. Broader toolchain negatives
    remain queued for the native unit and full-suite runs.
  - [x] Identify collection-purpose mismatch: cmd_build calls availability with
    its default release purpose for a diagnostic-native target.
  - [x] Pass the actual admitted purpose and explicit-contract requirement.
  - [x] Execute the new real locked Rust diagnostic-build consumer;
    verify same-purpose diagnostic collection while mismatched purpose and
    changed bytes/inodes still refuse. Do not weaken publication eligibility.
    Corrected caller executes successfully through strict RCH on the exact
    409-file snapshot: raw zero, 17.55s, actual Cargo build + real collector +
    nonpublishable manifest, same-purpose accepted, explicit release/default
    purposes refused and changed archive bytes refused. The original faulty
    fixture run remains failed; this result does not erase the broader 301/2.
    An explicit same-bytes/new-inode refusal assertion is now added to the
    existing fixture. It preserves both files, restores the original inode,
    requires original receipt availability again, then independently corrupts
    bytes. No inode-refusal result is inherited from the earlier byte-only run.
    Strengthened real consumer subsequently passes on Linux, raw zero, 19.62s:
    actual locked Cargo build/collection, nonpublication, same-purpose
    acceptance, explicit/default wrong-purpose refusal, identical-byte inode
    replacement refusal with no other receipt-field difference, original-inode
    restoration accepted, and independent byte-corruption refusal. Both files
    remain retained outside the tracked artifact inventory. Syntax/targeted UBS
    pass with zero findings. Production source is unchanged between these runs.
  - [ ] Run focused regressions, syntax/ShellCheck/UBS and appropriate broader
    DSR checks; preserve concurrent source/index changes and all failed receipts.
    Bash syntax checks pass; four-file targeted UBS passes with zero critical,
    zero warnings and 249 info. Full local ShellCheck terminates 143 without
    a verdict; no pass is claimed. The native successor repeats that exact
    whole-scope command and syntax checks. The two
    409-file frozen DSR snapshots differ only in dsr and src/act_runner.sh; same
    test inputs, all source bytes verified after capture. Immutable TRJ driver
    was 3,991 bytes; that unused preparation remains preserved. Current
    eleven-command driver is 4,302 bytes, SHA-256
    61544c692398f2ecf3dc895a2659b9a7fcd01d65db72e757e5d75ca86ede00b2.
    The first execution refused the original /var/tmp storage floor (13.3886%
    free versus 14% required), without executing tests. After its terminal ACK,
    a successor uses documented DSR_STRICT_BUILD_ROOT on physical Scratch for
    both strict diagnostic fixtures. All original 20G guards pass; no threshold,
    cleanup or global configuration changes. Its 4,713-byte driver SHA-256 is
    7d5bc30b7b06f88460171bf8255a80209745955fd99abae8892669e21ea5b175.
    Actual worker status regression: baseline 3/4, repaired 4/4. Baseline real
    diagnostic build exits 6 at the observed collection-purpose error; repaired
    cmd_build actually compiles/collects successfully, one successful target,
    nonpublishable diagnostic manifest. The test then fails its own uninitialized
    workspace lookup. Corrected caller initialization is pending a successor
    run; same-purpose/mismatched-purpose/corrupt-byte assertions remain UNRUN.
    Full native unit checks finish raw 1: 301 passed, two failed. Preserve both
    failures: the real ordinary Cargo isolation test finds an existing but empty
    git directory (no operator config or checkout copied); genuine observation
    is operator-isolation-observation.json in the DSR evidence directory. The
    other test demands a mocked Go stage-cleanup command while this driver's
    explicit DSR_KEEP_BUILD_STAGES=1 deliberately retains stages. Neither failure
    is waived or counted as a pass. Whole-scope ShellCheck was stopped after
    728.59s of active analysis and approximately 17GB resident memory: raw 143,
    incomplete, not a pass. Only the exact own scanner PID was signaled through
    a verified pidfd/parent/source-root binding. Syntax exits zero. The full
    runner remains UNRUN: its unchanged original /var/tmp guard refuses 13.4157%
    free against 14%, raw one. No floor, test assertion or release gate changed.
    Whole eleven-command job exits one; both 409-file source snapshots still
    match every byte/executable bit. Wrapper rchw-b4686e43-031d-44d0-aa4f-6415efd848f0,
    build 30080135327647998, terminal/owner ACK true. Fourteen genuine result
    files are copied and independently SHA-verified under the DSR evidence
    directory's native-boundary-results; the raw broader failures remain.
  - [x] Compare the empty-Git-directory refusal with the identical baseline,
    preserving actual compile/config-isolation evidence before any gate change.
    - [x] Reproduce with actual filesystem/cache selection: baseline one passed /
      one failed; the checkout-only source incorrectly creates an empty private
      git directory. A database appearing during the copy is already refused.
      Frozen builder source matches the baseline module SHA-256
      1d775d3ffee883f26e5c3e255ec2445f1f311c076f090c5468a07758859ee14d;
      that independent preserved baseline still reproduces the same one/two.
    - [x] Omit only the unscoped Git namespace with no selected database; retain
      every source-root/missing-database anchor and drift comparison. Existing
      native isolation assertion is unchanged. New focused tests pass two/two.
    - [x] Run all 92 real filesystem/Git cache tests except the two genuine Rust
      consumers: 92 passed, zero failed, 44.12s. Source hashes are unchanged
      during execution; syntax and targeted UBS pass with zero findings.
      Receipt SHA-256 17fb8642d665e48edbbd93eb48c2ba4ef73a26ed86747246deb4e2a371d5c6de.
      Changed module SHA-256 45a7a03d7667532c34446f19fba9aafcd429ede1b8ebc8504d30eaa064ef217b.
      DCG rejected a dynamic test-argument list before execution; explicit literal
      selectors were used, with no override or bypass. The rejected command
      contributes no test evidence.
    - [x] Execute the unchanged original native isolation probe in the full
      native unit suite, plus both genuine Rust cache consumers, through strict
      RCH after the active DSR production job retires. Current 92/94 selection
      is not a full cache-suite or repaired native-isolation qualification.
      The active DSR build keeps its original immutable builder snapshot.
      The separate relocated-root suite also passes 16/16 on the same captured
      cache module, 6.70s; log SHA-256
      8d27b14bb71ff7b53b4517652af3261107d302c53b817f291c325bb9e762f16f.
      Final native follow-up is prepared and admitted November 1 after source
      404's terminal ACK: 409 files based on
      the earlier frozen working cut with exactly four captured file updates,
      manifest SHA-256 b6e79bbed8423015cae6544471029d634db4bf5a4ae08a6c3cbd2817afe68eea.
      Nine-command driver is 4,048 bytes, SHA-256
      33a7ce3de7bfb02182add31f95f70a5ed062dcd99c0b0539141adc293af68723.
      Actual native follow-up completes: full native unit script 304 passed /
      zero failed, 343.50s; complete cache suite 94/94 including both genuine
      offline Rust consumers, 13.92s; actual diagnostic-purpose build zero,
      17.68s; relocated-root suite 16/16, 2.98s; syntax zero. All 409 source
      bytes/executable bits match before/after. The last original /var/tmp
      storage guard refuses 11.060784765625% free against 14%; default full
      suite is UNRUN, no timeout/floor changes or cleanup. Whole batch remains
      raw one, owner ACK true: rchw-15869902-bc91-4c7e-8f16-4f47fbef3952 /
      build 30080135327648017. Twelve genuine receipt/log files are copied and
      SHA-verified in rabs-dsr-final-native-results-20261101; run.json SHA
      ba6b8f08451b127b9c5153efce2e50f4a69c7565c712ebc8c86a4e345462e16e.
      This repairs the two original scoped failures, not full DSR qualification.
      It retains the original root storage guard and full-runner 120s defaults;
      no native or full-suite result exists yet. Prioritize the active RABS
      gate's diagnosis/next real consumer before this broader DSR follow-up.
  - [x] Repeat the Go staging/cleanup assertion with its intended fixture-local
    retention setting; preserve the original 301/2 broader result separately.
    Actual same-source Mac baseline: cleanup mode two passed / zero failed;
    caller retention mode one passed / one failed. The existing cleanup
    assertion was expecting removal after requesting retention. Revised the
    existing fixture to explicitly exercise both policies, keeping every old
    staging/collection/cleanup predicate and adding retention refusal of a
    cleanup command. New --output-stage-only selects this existing test without
    unrelated Cargo executions. Both caller settings now pass three/zero, in
    7.00s/7.38s. Transports remain the original unit mocks, not actual Go builds;
    no compiler executes. Before/after hashes cover all production modules and
    the test; only the test differs across baseline/fixed. Genuine receipts and
    a review patch are retained under the DSR evidence directory. Native full
    301/2 remains its original raw result; no full-suite green is inferred.
    The 54 watched files are byte-stable within both executions; receipts
    SHA-256 ae8971d3639c4ea8e511134fb4ee968bb0c4831e1dec1c0402f496e627f90b45 /
    99bc4f5d0b646706c2f357ee38089213974a71034b952733e53dad27ed802d0e.
    Bash syntax and targeted UBS pass: zero critical, zero warnings, 180 info.
    The source snapshot used by the active DSR build is unchanged.
- [x] Execute corrected C010 through DSR with the actual production
  wrapper-release/daemon-release pair after the active archive-probe run retires.
  - [x] Prepare private nonpublishable native recipe, explicit Cargo commands,
    production/test-graph/restore hash records and direct prepared-harness launch.
  - [x] Validate shell/Python syntax, DSR read-only target selection and strict
    dry-run, all exit 0. The five warmups, 60 samples and 10ms p95 limit remain.
    Recipe SHA-256: 9492ae6952f59e82a1a4f821247edfe75b980ad956bd1d300eebc13483ab8908.
    That b5 preparation is superseded, never dispatched. The queued recipe is
    rebound to clean owned source `/Users/jemanuel/projects/rabs_dsr_execution_8e_20261101`,
    exact private tag v2.1.34-rabsdiag.8e7815b0, strict dry-run 0 / nonpublishable /
    native TRJ / one job. Current recipe SHA-256:
    c19e8434d5f7d6d8cac6bed06fef2f018b42a0d3ead22c65d758b0cd45aa0c6f.
    The original timing inputs and graph-restoration checks are unchanged;
    actual dispatch waits for the b5 DSR terminal and 8e native validation.
    That 8e plan is now superseded, never dispatched. A combined original
    archive/C010 DSR consumer is prepared for clean private source 7f2a3f66,
    tag v2.1.34-rabsdiag.7f2a3f66, outside the managed projects directory at
    /Users/jemanuel/.local/state/rabs-dsr-source-7f2a3f66-20261101. Its exact
    recipe SHA-256 is 8d7445f8dfebd9930058c2b7b3c0ac5564ba39a56b1496789f889837b43fa131;
    shell and all three inline Python programs parse, strict native dry-run
    exits zero (one TRJ job, nonpublishable, no build executed). It records real
    production daemon/worker/root/wrapper bytes before building both harnesses,
    restores both original production build graphs and requires byte identity.
    Both original consumers then run directly, each raw verdict retained even
    if the other fails. This avoids another duplicate complete optimized build;
    original archive 300s and C010 five-warmup/60-sample/10ms gates remain exact.
    Dispatch is gated on the new native checks and real DSR refusal assertions.
    Those prerequisites pass. Actual DSR build begins 08:33:33 UTC, run
    d844049b-b775-47f2-bdee-a9841cb14afd, native linux/amd64 on TRJ, one job,
    diagnostic-native/nonpublishable. Before invocation, all 1,729 source files,
    all 409 frozen builder files and the exact recipe match their manifests;
    private source HEAD and tag both resolve to 7f2a3f66, clean working tree.
    Production daemon/worker/root-tool build finishes zero (38m23s), followed
    by production wrapper-release zero (10.60s). Actual production fingerprints
    are recorded; the canonical harness dependency graph is now compiling.
    Canonical harness build finishes zero (41m23s), overhead harness zero
    (17.82s), production graph restores zero (0.41s daemon / 0.14s wrapper).
    The restored four-tool production map exactly matches the original map.
    Both original runtime consumers finish zero: archive one passed (823.96s),
    overhead/support five passed (0.27s), zero failed or ignored. C010 p95 is
    4,562us against the unchanged 10,000us limit, five warmups / 60 samples.
    This is the absolute harness SLO, not a comparative acceleration claim.
    Final DSR exit zero, native target one / one, actual collected artifact one;
    diagnostic-native and publishable=false. No release or Actions invocation.
    Independent postrun verifies all 1,729 source inputs and all 12 original/
    retained binary hashes unchanged; receipt SHA-256
    aceec063d26fc9f8c2e59c02416e722bc6a010b8d3fe526d1d690f58357c3017.
  - [x] Build the production pair and harness, prove the restored wrapper equals
    its recorded production bytes, then run all original overhead/support cases.
  - [x] Preserve the raw latency verdict and before/after artifact hashes, with
    no win claim without a live incumbent comparison or gate weakening after loss.
  This diagnostic primary archive contains only the wrapper; matching daemon
  and harness are independently retained. It is not S7 packaging or ABI proof.
- [ ] Profile current real-repository cold/first-verification costs with a live
  stock comparator and original policy before claiming an acceleration benefit.
  Keep the actual 122.384s/110.082s costs visible; do not select only warm hits.
  The unchanged lockfile contains distinct registry and pinned-Git Asupersync
  0.5.0 packages. Eight fsqlite crates select the registry package; rabsd,
  rabs-wkr and rabs-asupersync select revision 78b64636. Audit the resulting
  cold-build cost and API/runtime implications before considering unification.
  This source observation is not a measured saving, and neither pin is changed.
- [ ] Run the newly merged original canonical workspace-queue consumer with
  matching optimized tools after the original archive canary. It must show
  distinct fresh same-key workspace executions and cancellation of one waiter
  without coalescing, replay, fallback or cancellation of the other. The e7
  library failure and draft fix do not establish this real Cargo/TLS behavior.
  - [x] Run the unchanged original workspace queue consumer against the exact
    six retained production tools/harnesses from DSR source 7f2a3f66. Raw 101,
    zero passed / one failed / zero ignored / 30 filtered, 95.92s. Three
    independent same-key queue identities and one real worker admission are
    observed before cancelling one caller. The test times out at its original
    30s drain assertion: service says "operation was cancelled", while the
    original assertion requires "operation was drained". Operation-directory
    removal at failure is not independently established by that OR condition.
    All source inputs and all 12 binary hashes still match. Genuine four-file
    evidence is in rabs-workspace-queue-7f2a3f66-results-20261101; run.json
    SHA-256 b8abfcf6dffa93e4b122f59aabe0ce278fe77d86d3a4601844f014540f224220.
    The RCH published inventory uses a different digest; its 2d161915 value
    must not be labelled SHA-256. The copied files were independently hashed
    with sha256sum remotely and hashlib locally, all four matching.
    Wrapper rchw-31b16795-f115-460e-b8c4-016d8bc8b232 / build
    30080135327648008 is terminal 101, supported owner ACK true.
  - [x] Trace ownership: OperationOwner::drop already cancels and joins; the
    wire emits its error before that join, and is also used before admission.
    Move the drained confirmation to the relay boundary after dropping/joining
    its owner; make wire EOF report disconnection without claiming ownership.
    Strengthen the existing real Unix-socket test with an output-readable
    half-close and exact post-drain error plus completed-writer assertions.
    Source edits are prepared; native validation is still pending. No original
    acceptance assertion, timeout, queue identity or worker policy is changed.
    Review narrows the confirmation to OperationOwner::check_client after
    explicit stop_and_join. Worker-side ConnectionAborted errors preserve their
    cause; a second component regression checks that distinction. The wire
    reports only disconnection and never claims an unadmitted operation drained.
    A superseded candidate's exact own RCH job was cooperatively cancelled:
    rchw-562b9cf0-3d4c-4df8-8cc6-411393f5d68d / build 30080135327648009.
    Original outer SSH exit 255, daemon completion 130, recovered delivery 143,
    supported terminal ACK true. Three storage guards passed; its compilation
    did not finish and provides no native qualification. Its inputs/logs remain.
    Final working source is 7f2a3f66 plus exactly service.rs and service/wire.rs;
    1,729-file manifest SHA-256
    75a6b5e380f89af0e97458487634b6f331c1ecd7eec97e4d97d4584496aef235,
    archive SHA-256 2420ca680bf599feec959b9d1f0779e5c96fa560bcb570856cc9de280269e5ec.
    The two-file repair is now private main commit
    d4bb2fbb9b4d65bd032710a1c39e66bfbf3fee3a. Its clean 1,729-file archive
    is byte/type/executable-identical to that admitted working cut; source
    manifest SHA-256 abc289110a086592d746b71fb94d4057ae77e0ce5bf483a310de43ca204b10fa.
    The original checkout at b26b8682 has 240 concurrent dirty entries and
    remains untouched. This private commit is not canonical-main qualification.
    Native eight-command check is active through strict RCH; immutable driver
    4,325 bytes, SHA-256
    5da29da2e7cafd2a835e16fcdecd4ad4133627a5d52a0696fb42256d57f6f8e7.
    Full-file UBS raw one: one critical / 229 warnings / 31 info. The critical
    is the unchanged wire.rs:67 kernel peer UID equality misclassified as a
    secret comparison. Same-source baseline also flags it. Public UID metadata
    is not a bearer secret; no equality, UID gate, scanner rule or threshold
    was changed to obtain a green result. This remains an adjudicated scanner
    false positive, not a claim that the raw scan passed.
  - [x] Compile/run the strengthened real-socket regression and complete daemon
    library, then mandatory workspace all-target check, strict Clippy and fmt.
    Cancellation-only d4 candidate: all 12 service tests passed (0.75s), then
    complete daemon library 1,346 passed / zero failed / zero ignored (64.84s),
    including the physical reflink probe. Its workspace-check batch was stopped
    through exact-own supported cancellation after the combined source below
    superseded it. Wrapper rchw-54a13165-9463-46a2-b586-54b4671ca6a7 / build
    30080135327648010: outer 255, daemon 130, recovered delivery 143, owner ACK
    true. Workspace check unfinished; Clippy/fmt unrun in that batch, no whole
    batch pass. Eight genuine files SHA-verified locally; partial run.json
    SHA-256 84ddc8f4296eac18b6644217ddc9be3c77cd14bc10e0a0dccca6209369097a42.
    Independent post-cancel audit still matches 1,683 / 1,729 inputs with the
    exact 46 exclusions, zero differences; receipt SHA-256
    f8091e00e27e22192c09f99f59c68c0cda40cd523ba5a98f46466fa8a299a212.
  - [x] Inspect the service's remaining receipt writers against the observed
    framing defect. Four still stream serde_json Display into the shared stderr
    descriptor. Wire them to the existing single-frame writer, retaining each
    caller's prior write-error policy and every event field/meaning. Private main
    commit 6a79d4539dd7567788c644ef82e916744b347224; exactly three code files
    differ from 7f. Local rustfmt/diff checks zero. Full three-file UBS remains
    raw one (one unchanged public-UID false-positive critical / 442 warnings /
    89 info); no rule or policy is disabled. This is not a clean scanner claim.
  - [x] Finish combined source 6a's native checks before production execution.
    Source manifest df4f1113568a5ae8ef9977ad9cf8117dd4502513e53709ecb4bd200dd30fbff9,
    archive 51adfb5b6953c7e25020c39a28eb905f1b9e85c251a5196b5ba2004563935972,
    1,729 files / three exact code changes. Nine-command strict RCH job is
    active, after the predecessor's terminal ACK; immutable 4,560-byte driver
    SHA-256 fc54966c2dfc2501fda1038baacaf81a694008e9227ffbada4722e810e7960ee.
    All three original storage guards pass. Actual pipe negative-control
    regression passes one / zero failed / zero ignored (0.03s). Service tests
    pass 12 / zero failed / zero ignored (0.75s); complete daemon library passes
    1,346 / zero failed / zero ignored (75.19s), including real reflink. Required
    workspace check exits zero (1,449.94s), strict Clippy exits zero (674.15s,
    -D warnings), formatting zero (9.02s). All nine commands finish zero;
    source before/after matches 1,683 / 1,729 with exactly 46 exclusions, zero
    differences. Wrapper rchw-01490d70-92d9-4da3-9b32-1b7b8cb6a95a / build
    30080135327648011 is terminal zero, supported owner ACK true. Twelve genuine
    files are SHA-verified locally in rabs-service-6a79d453-results-20261101;
    run.json SHA-256 b222dbf1e951f4bfd0e028c9c19d85c5e14e8f18eeed6cca559076a721161a8f.
    Source code leases are released; only report/Beads leases remain active.
  - [x] Rebuild matching production tools through DSR and rerun the original
    queue consumer; retain the original raw 101 and all later raw verdicts.
    A new private diagnostic build command is prepared, not dispatched: exact
    source/ref binding awaits the final native check and private commit. It
    builds/restores both production graphs, retains all six Cargo-selected
    executables, and launches seven original canonical cases plus the five
    original overhead/support tests. Every successful invocation must also
    report its exact expected test count. No original fixture was edited.
    Shell and three inline Python programs parse; script SHA-256
    5217b3548a40bbf391e92089aa693a838fcd3d6e3f62615f6d8658ec4f8400a0.
    Strict DSR dry-run exits zero for private tag v2.1.34-rabsdiag.d4bb2fbb,
    one native TRJ target / one job / diagnostic-native / publishable=false.
    Recipe SHA-256 bb56b8b373ce157a67dff13575458d836e8d94cfae398d8a3c62fe45f1cc31d2.
    Preflight independently verifies all 1,729 clean source files and all 409
    frozen builder files; preflight SHA-256
    d2bb8930e485cd7aaad99177dc06a5b3de863d76ca22124f19078940fca4ce6a.
    The d4 recipe is now superseded and was never dispatched. Its preparation
    is retained. The combined source 6a is bound to private clean tag
    v2.1.34-rabsdiag.6a79d453 in a separate source clone. New DSR dry-run zero,
    one native TRJ target / one job / diagnostic-native / publishable=false;
    recipe f807cd23aa86fe8e2ffa15ba3af18d3af58c5ce236c744550fa8a264bc8ec433.
    All 1,729 source and 409 frozen builder files match independently;
    preflight ad0277592a99e601f151a99fc7eec4cb1dbd0ba3e25d0c6054a4412248953f00.
    Those native prerequisites now pass. Immediately before launch, all 1,729
    source inputs, 409 builder inputs, recipe and script hashes are rechecked;
    the private source is clean and HEAD/tag both equal 6a79d453. Actual DSR
    build starts 11:30:41 UTC, native TRJ / one job / diagnostic-native, original
    seven canonical cases plus five overhead/support cases pending. All earlier
    source cuts and all losing receipts remain. No Actions or publication.
    Actual run ID 1fb5e0ec-e660-4f4f-8ca4-0cb2b91b1774. Source sync completes
    and native Cargo compilation starts. Controller log delivery can lag;
    read-only /proc observations restricted to this exact run root show live
    compiler CPU progress through Asupersync, protocol and database crates.
    These observations are liveness diagnostics, not acceptance/performance
    results. All production build/restore and runtime verdicts remain pending.
    Production daemon tools now finish zero (33m20s), followed by the thin
    production wrapper zero (10.39s). Four Cargo-selected production hashes
    are recorded; wrapper is 606,600 bytes, SHA-256
    6793db9484196533e0ae0b70bd965ced086c102f630f96ca8acf73626fdb217b.
    Final run: six canonical passed / one failed / zero ignored, plus all five
    overhead/support tests passed. Archive passes one / zero / zero, 834.56s;
    C010 p95 is 3,988us against the unchanged 10ms SLO (five warmups, 60 samples).
    This is an absolute wrapper overhead check, not real-compiler acceleration.
    Native raw 101 propagates to DSR frontend six; status failed and
    publishable=false. The failing overlap teardown remains a failed case.
    All 12 original/retained binary hashes remain unchanged. Independent fresh
    postrun audit verifies all 1,729 source files, zero differences, all 12
    binary hashes and original SDK metadata: 70,324 regular files,
    2,950,651,711 logical bytes, zero symlinks. SDK bytes are not rehashed.
    Eleven genuine retained receipts/logs are copied and SHA-verified locally
    in rabs-dsr-service-6a79d453-20261101/retained-evidence. Final run.json SHA
    6266cce9335deb2f57eee654a7f22e25a112091ba059e104c4efd5e7cfb72e6f;
    fresh postrun receipt SHA
    86713e360dbec9eec43c0f40e554c672e5e9abd8e11de5d30e1d675a87766ff6.
    These build times are receipts, not a comparative speed claim.
  - [x] Run other original shared-service cancellation/admission consumers with
    the same pair, retaining exact denominators and unchanged safety assertions.
    Six original canonical consumers pass; overlap fails only its final image
    cleanup assertion. This execution checkbox is not whole-batch acceptance.
  - [ ] After fixing and verifying overlap, execute all 31 original canonical
    cases plus the new shutdown-control test (32 total) in one process,
    including every ignored native case and
    the remaining generated/native-input/namespace classes. Keep the original
    assertions and timeouts. This adds coverage and tests cross-case resource
    cleanup; the targeted invocations alone do not establish that full-suite
    behavior. Reuse the Cargo-selected retained production pair/harness and
    audit both source trees plus all 12 original/retained binary hashes before
    and after. Clear RCH's automatic fixture debug overrides to retain original
    Cargo defaults; no debug level is lowered to obtain a result.
    Source-6a draft rabs-canonical-all-6a79d453-20261101.py parses, 4,750 bytes;
    SHA-256 242b59680419aa1a431350514a40581d4dcd77a1bd9d42cf48b28bb3175d0047.
    It is now custody-bound but remains undispatched because source 6a has a
    known overlap teardown failure. Rebind the corrected 32-case source and
    explicitly distinguish any dev diagnostic from production qualification.
    No known failing source is dispatched to manufacture qualification. The full
    DSR/cache/native QA follow-up remains queued after these RABS consumers.
  - [ ] Resolve the new original service-overlap shutdown failure before the
    full canonical suite. Current 6a DSR build/restore steps all exit zero:
    canonical harness 26m17s, overhead harness 20.39s, daemon restore 0.42s,
    wrapper restore 0.24s; four production records exactly restored and all six
    executables retained. Custody SHA-256
    3487968921d8ed95e7bda943553174d74de8b6706d2ea7bdf5c9d16efd864e53 is
    provenance before the tests, not a runtime pass receipt.
    - [x] Execute the previously failing original workspace queue consumer:
      libtest one passed / zero failed / zero ignored, 213.56s. Its fresh
      executions, one-waiter cancellation, exact output and nonpublication
      assertions all remain unchanged. Full DSR batch is raw 101/frontend six.
    - [x] Retain new losing overlap result: zero passed / one failed / zero
      ignored, 72.28s, original canonical_check_local.rs:2171. Earlier overlap,
      cancellation, private-target reuse, source invalidation and output
      assertions passed; after final service cancellation, a retained compiler
      image still exists. Do not relabel this whole case as a pass.
    - [x] Identify a possible supervision mismatch without changing a gate:
      SharedServiceChild::finish(cancel=true) uses ManagedProcessGroup's
      250ms TERM/KILL escalation, while the test passes a 15s service budget.
      ToolchainPool::shutdown synchronously drops full retained SDK ownership.
      The paired unchanged-source diagnostic below establishes interrupted
      cleanup. Production service and pool ownership code are unchanged.
    - [x] Run a paired unchanged-source diagnostic after the DSR batch:
      real canonical Cargo check, full original SDK, original 250ms TERM/KILL
      supervision versus ordinary TERM with the existing 15s service budget.
      Record actual exit/signal, elapsed shutdown, SDK image/file counts and
      signal masks, preserving both fixture trees and all 12 executable hashes.
      Immutable 6,332-byte driver SHA-256
      3103f6d16cdd7dca9f8719103b575a618677df895eed7548aa29085690fd9833,
      physical Scratch inode 6932359586, mode 0400 / UID 1000 / one link.
      Strict RCH terminal zero, owner ACK true, wrapper
      rchw-aa5f7905-ad9d-4150-b578-4a3dab658ae0 / build 30080135327648015.
      Original 250ms: forced SIGKILL, exit -9 after 0.25738s; 60,551 SDK
      files remain. Ordinary TERM with the existing 15s budget: no KILL,
      exit zero after 1.26685s, zero retained images. Each starts with the
      original 70,324-file SDK; all 12 binaries remain byte-identical.
      Genuine run.json SHA
      d5a9dae3b0d0b1c5e6a3bc5f38082c793c4ab9812566b333398ebd7f763f1cd9.
      Both diagnostic fixture trees are preserved. No concurrent compiler job.
    - [x] Fix the demonstrated supervision defect; retain the
      losing original receipt and the exact evidence for any legitimate test
      correction. Preserve the original safety assertions and named budgets,
      include a negative control, and publish what the correction admits/refuses.
      Private main 404f98a5c425f2ab887494f7e6dff3b975aabc79 changes only
      canonical_check_local.rs. Ordinary service teardown uses existing
      graceful_shutdown within the original 15s total budget. Foreground
      client cancellation remains at 250ms. Image-emptiness assertions stay;
      clean exit zero, no escalatory KILL and resolved ownership are now also
      required. This admits cooperative full-SDK cleanup after 250ms but
      within the original budget; refuses TERM-ignoring and nonzero exits.
      New real-process test also proves the original policy interrupts a
      400ms cleanup, then the corrected helper lets it complete. Controls
      compile and pass one / zero / zero, 2.69s. The dev-profile original
      overlap then fails earlier, before teardown: zero / one / zero, 121.45s,
      toolchain capture interrupted. Source inspection finds the existing
      independent 120s preparation deadline; no budget is raised. This is
      consistent with a full-SDK dev capture hitting that bound, not evidence
      of corrected teardown in this consumer. Mandatory workspace/all-target
      check zero (276.90s), strict Clippy -D warnings zero (248.61s), formatting
      zero (7.40s). The nine-command batch retains overall raw 101. Source
      before/after matches 1,683 of 1,729 files with the exact 46 transfer
      exclusions, zero differences; retained wrapper/worker hashes stable.
      Wrapper rchw-6cc7f8d4-e4f5-40ea-b2c1-735094825995 / build
      30080135327648016 is terminal 101, owner ACK true. Twelve genuine files
      copied and SHA-verified locally in rabs-shutdown-404f98a5-results-20261101;
      run.json SHA
      fffaa21ab0f4efd89b62be6feb6bd0af397ef172c11127dc58ab0354901e75b9.
      Test source lease is released. M6 remains in progress.
      Full-file UBS raw one: three unchanged command-executable findings /
      1,050 warnings / 256 info. These same three calls occur in the baseline
      at lines 841/3666/4101: real fixture binaries and the explicitly selected
      worker, not new untrusted executable paths. The external baseline copy
      additionally flags six test panics because its path lacks tests/.
      No scanner rule, path gate or threshold was disabled; raw scan is not green.
    - [ ] Rerun the original overlap consumer and required source checks; only
      then resume the full original canonical suite.
      A production-profile DSR recipe is prepared for source 404f98a5: execute
      original overlap first, run all 32 canonical cases together only if that
      prerequisite passes, then all five overhead/support cases. Full suite is
      explicitly UNRUN if overlap fails; every raw failure propagates. The new
      batch limit is 21,600s, declared before its first invocation for the
      expanded 32-case scope; all original per-case/per-command bounds stay.
      Both production graphs and both harness graphs are built and restored;
      all 12 executable hashes remain checked. Clean 1,729-file source clone
      and private tag are verified; no public push or publication. Script
      6,420 bytes / SHA
      f46a8bac07bd8dab179517e36e61b7ba2f8d6ee265abc7ec7ea75a15681f3128;
      recipe SHA
      617d3c868061740cec57784f8c4234bf588ad9aadb4f609bc2bc828804ee6724.
      Native optimized execution remains gated on mandatory checks and the
      current own job's terminal ACK. That ACK is now true. The separately
      prepared DSR/cache nine-command native QA is admitted afterward as the
      only own compiler job; it now completes with the native/cache/diagnostic
      passes and original full-suite storage refusal recorded above. After its
      terminal ACK, all 409 corrected builder files are frozen in the separate
      rabs-dsr-tool-cache-fixed-20261101 directory (working cut, not a clean
      canonical commit). All 1,729 source inputs, 409 builder inputs, private
      HEAD/tag/clean status, script and recipe are verified before launch;
      preflight SHA
      32d9d502cd7b0d2d244d254d46f1c5edfd30346cfd3ad564a13515676894e158.
      Final dry-run zero, one native target, diagnostic-native, publishable=false.
      Actual DSR build starts 13:42:52 UTC, one job, corrected builder snapshot;
      this first attempt exits frontend one before compilation: its new private
      config directory omitted the inherited host configuration, so native
      source admission refuses. CLI run 9EF79CD8-3EA8-4C39-8212-A242AA429312;
      no product test result. Restore the exact preceding config/hosts/repos
      bytes, with the same Scratch build root, root free-space policy and one
      worker. Config/hosts/repos SHA respectively
      b0bfd430be33256f176e0bca5f9ab95f6b168dde4f35af1d615932940b24213c,
      c12f8e4ebfabd2d208dfd338a7f64a44b5c61addd8f2cb1096643ce8ea90b5a9,
      a3a0ceb96849dd8f4b1ca6d85244f32d6c9935fffb2dd2d7dd82888491ab1dec.
      Actual Scratch-host health is healthy=true / status ok, 481.51GiB free;
      no policy is lowered or global host configuration changed. Fresh source,
      builder, config and recipe preflight SHA
      2a2da6738e8c3141b624f068852c8e9723774471b38ecadcc3e1660517382b64.
      New DSR attempt starts 13:45:49 UTC, retaining the first logs. It ends
      19:47:49 UTC at the unchanged six-hour deadline: native status timeout /
      exit five, frontend six, 21,628s including supervision. Production graph
      finishes zero in 209m54s; wrapper graph zero in 2m26s. Canonical harness
      compilation stops without build-finished; overlap/full32/overhead runtime
      are all UNRUN. Preserve this loss rather than raising the bound.
      Fresh source audit verifies all 1,729 files; the four production outputs
      still match their pre-harness map and are retained under
      dsr-timeout404-production-20261101. Custody SHA
      bf0eb98b8cbd2def59abdbb7b286ab2a82645dc07c47653816723eceb42ba324;
      four genuine JSON/JSONL receipts are copied and SHA-verified locally in
      rabs-dsr-all-404f98a5-20261101/timeout-evidence. No old-run compiler remains.
      Both earlier builder cuts, all raw failures and peer work remain preserved.
    - [x] Execute the retained DSR-built production404 daemon directly for a
      short native CLI smoke while the independent compiler remains active.
      Check-config, socket status and doctor on each of two boots all exit zero
      (five CLI commands). Each doctor reports all five checks OK, including
      actual canonical-namespace support. Both original 5s timed runs exit zero
      without forced cleanup, in 5.217s and 5.102s; all four subsystem obligations
      are clean and both sockets retire. Same-state authority advances term
      1 to 2 with a different incarnation; build identity binds exact source404.
      Status remains advisory/release-standing unknown/live_dependency false;
      this is bootstrap, doctor and local durable restart proof, not Cargo,
      serving, stale-offer/manual fencing, distinct-host, soak or release proof.
      Fresh before/after audits verify all eight original/retained DSR tools.
      The first smoke runner fails one after its three actual CLI commands pass:
      it wrongly parses doctor's six NDJSON frames as one object. Preserve that
      parser failure and explicitly terminated partial cycle; correct only the
      runner's framing parse and rerun both complete cycles on fresh state.
      Original 10s startup / 5s run / 15s total bounds and all product assertions
      stay unchanged. Thirty-one genuine receipt/state/source files are copied
      and hashed under rabs-retained404-cli-smoke-results-20261101. Archive SHA
      1ceb7617c8f4c76feb0d08e7d557155352edd87cdd9000137277edd47dd03445;
      successful report SHA
      ce41c4347ddc54d1515240adbb007e03d89e15da7d3a6ff254c7eb0a629a2c55.
      This does not turn the old six-hour compile timeout or pending original
      canonical consumer into a pass. No global service, source or fleet setting
      changes. Private fixture workspace checking is still active.
    - [x] Prepare a minimal fixture-only daemon selector on the private cut.
      Canonical tests hard-code Cargo's companion daemon while already allowing
      explicit wrapper/worker selections. RABS_CANONICAL_TEST_DAEMON now selects
      an explicit absolute executable, or retains Cargo's original default;
      both ordinary and shared-service calls use it. Add one default/explicit/
      unusable-path control. No original acceptance assertion, namespace, SDK,
      timing bound or cancellation policy changes. Rustfmt/diff checks zero.
      Production code is unchanged from 404; this is an uncompiled test enabler,
      not a new product capability or a passing consumer. It is not yet applied
      to the evolving shared test file. The one-file fixture source capsule has
      all 1,729 inputs, overlay
      19d46b2692735f0d4ce6675f02640b4bacf9e8f354c243707d5de513f6caeb21,
      manifest SHA
      3d2525148a0e4be8f4285b2ffe7372b2e12c001de1d5bc75c2bea32c10d4420e,
      archive SHA
      3871363a1f0de8d292478bb5d20c583b0b1a5060d1359f341f37d9680c2eb472.
      This derives from the verified 404 archive plus the documented test file;
      it is not a clean Git commit or RCH-generated stamp. Extraction verifies
      every dispatcher file. A first archive attempt assumed directory entries
      were files and stopped before population; its empty artifact is retained.
    - [ ] After the queued shared-source job's terminal ACK, compile and test
      this fixture, then run required workspace check/strict Clippy/fmt. Bind
      its actual harness path/hash and profile separately from the four
      DSR-built production runtime tools. Execute the original overlap consumer
      before the full original suite with the new control (33 total), through
      DSR only, preserving all original product assertions and per-case bounds.
      A dev harness driving optimized production tools is explicitly that;
      never relabel the timed-out optimized-harness invocation as passing.
      November 1, 21:40 UTC: the preceding shared attempt is now terminal and
      acknowledged (137), so submit the fixture-only native batch through RCH.
      Correct the runner's accidental removal of RCH's ordinary
      line-tables-only compilation settings; only executed fixture environments
      discard those settings. Dev optimization/assertions and every test bound
      are unchanged. The replacement immutable runner is 7,734 bytes, SHA
      607f14fac240fdd0a5676bc1ced912d99609ecb4cea9f785b7b697eab83fd402;
      the original prepared runner remains retained. Same one slot, same
      storage guards, same source capsule. Native controls/checks remain pending.
      At 21:49 UTC, its Cargo build finishes zero (497.84s); selector control
      1/1 passes in 0.02s and shutdown control 1/1 in 4.54s. Actual artifact
      profile is opt-level zero, line-tables-only, debug assertions and
      overflow checks enabled. Retained harness is 249,855,296 bytes, SHA
      829ecb1c7fe5cb0be614b827d9c8f3ca006d171c4084bfd2d5df44afffbcda92.
      Workspace check/Clippy/fmt and source-after/terminal ACK remain pending;
      no production overlap has run yet. RCH wrapper
      rchw-c4c3b4ff-e3b7-4efe-a190-2cded3f363f5, build 30080135327648050.
      Manually port the exact passing helper/control and two spawn substitutions
      into the expanded shared test file. Source changes from 356,217 bytes /
      SHA f800b6bf5bf8aff767748979aa6b8cfe462bda87089b6b6f47f006b3c7540253
      to 357,599 bytes /
      SHA 4cb8b0ee7e9fe06d2c1de0f97993072b257a87d6864c5804ce307d619ac61ea3.
      Exact inverse restores every byte of that peer preimage; no existing
      case, assertion or timing bound changes. Formatting/diff zero, lease
      released. Fresh combined-source native qualification remains required.
  - [ ] Complete shared-checkout integration and qualify its captured source;
    private-cut evidence alone does not qualify evolving canonical main.
    - [x] Inspect the live checkout at observed HEAD
      2f8992fb164ab5254e2c9d68d857c498e7cd3939. Four runtime file contents are
      byte-identical to their exact pre-fix private bases; concurrent new tests
      and other changes remain distinct. Fresh advisory lease checks find no
      conflicts; reserve only these four files.
    - [x] Manually apply the already tested 7f/d4/6a runtime changes in the
      original checkout: server framing, delivery-ACK framing, four service
      receipts and owner-confirmed client drain. Each resulting file is
      byte-identical to the tested private runtime source; rustfmt check zero.
      Original HEAD/index/peer staging are not changed by this work. The
      original checkout is now modified by these four owned runtime repairs,
      superseding earlier historical statements that it remained untouched.
      All four source leases are released after this integration; report and
      Beads leases remain active. No shared index entries are staged or committed.
    - [x] Manually reconcile the independently proven orderly-service helper
      and its real-process controls into the original canonical test file.
      The unchanged full-SDK diagnostic and private native controls establish
      the correction independently; optimized original-consumer qualification
      remains pending. Only seven normal service teardown calls change; fast
      client cancellation and both peer-added 30s service cases stay unchanged.
      Helper/control bodies are byte-identical to tested 404. Inverting only
      these owned edits in memory reproduces the complete 319,349-byte peer
      preimage exactly; no leaf/selection case is lost. Source SHA before
      22cb8f8672023bb5a8d4f94d5bedc10c2ca836a032aad2e385fbadb997e10269,
      after 4633bc5f328661896c2cffc1f6a28d4f2c8ac5d04c922c68af02ed53fb9aaacb;
      322,565 bytes. Rustfmt/diff checks zero; source lease released.
    - [ ] Complete optimized overlap and combined-source native qualification
      of this shared helper; code integration is not a passing consumer receipt.
    - [x] Capture the merged shared source with two stable full-file passes,
      fixed HEAD/membership and held-file byte/mode/hash checks. Observed base
      94be863e1415888eddacc0eb618808efc88fc80b; 1,755 files. This is a shared
      working tree containing peer changes, not a clean Git revision or an
      RCH-generated overlay. Its explicit content-map SHA256 overlay is
      a38a908eeaecc9e47e4b44c4bc38f343674fb53016e6eaae896bf3dd9548369f.
      Archive SHA
      95696add71109f430dfe97596ec303873f12aae70dcf529384932db97e086f28;
      manifest SHA
      337e1dfa089591b8501dc6ea59aabd8bbb00d0b795418d7a534d29be43ddbc0c.
      All 1,755 extracted dispatcher files match. Cargo.toml/toolchain match
      the private source; Cargo.lock differs. Original checkout/index untouched
      by capture. Ordinary transfer configuration is copied verbatim from the
      preceding acknowledged run; exact 46 existing exclusions remain declared.
    - [ ] Execute the prepared native batch after the sole active DSR job
      retires: storage guards, preservation of the old dev harness/daemon,
      Cargo-built combined-source daemon/canonical harnesses, real OS shutdown
      controls, pipe and Unix socket checks, complete daemon library including
      physical reflink, workspace/all-target check, strict Clippy and fmt.
      Enumerate each selected test set before executing it and require the
      complete count with zero ignored; preserve every raw failure. Driver
      SHA 4705e5b7bf2424cc7b65924ea44f00615962a02b088d3edc5d3de0b6c46860d9,
      7,844 bytes, held-file identity and read-only source manifest prepared
      on TRJ. Submitted at 20:05:34 UTC after the DSR timeout and observed old
      compiler exit; strict one-slot RCH job is first in queue behind a peer.
      First request 9253452172182422125 is admitted, then refuses before
      compilation at its source audit: the old-cut exclusion list omitted 15
      additional .beads recovery paths covered by the unchanged .beads/ policy.
      All transferred source contents match. Raw one / build 30080135327648039,
      wrapper rchw-7e76de93-912d-43b1-a44b-6791b4277c13, terminal ACK true;
      no compiler or runtime verdict. Retain the original manifest/driver.
      Derive the complete exclusion list from the unchanged configuration and
      captured paths: 61 metadata/ntm/env-example exclusions; all other 1,694
      files still require exact size, mode and hash. No production source is
      exempted and the audit predicate is unchanged. Read-only mirror check
      matches all 1,694 with zero differences and exactly those 61 omissions.
      Refusal/policy explanation SHA
      cd79cf9e7752cfbc67030f97f38ecc69b9da0a146f22898ef56b98d96c9dcef4;
      corrected manifest SHA
      918261f0c8d0aa88acaed39167e8b7a735565ed2d47f85dc2e9a1a4af854e8a7.
      New driver saves source-before even on audit failure, SHA
      52bd694590cfba261dea7cc194a4dc799fc9ad5d6bbbcaa0b8b41cb70af73bb6,
      7,917 bytes. New request 9253452172182422126 submitted 20:24:58 UTC,
      first queued behind a peer, same source bytes and one-slot policy.
      It is admitted 20:48:49 UTC as build 30080135327648045. Exact source
      audit verifies 1,694/1,755 with the declared 61 exclusions, zero differences;
      all three storage guards zero. Old dev executables are preserved before
      cache reuse. Daemon library/canonical-harness compilation is active;
      runtime tests and remaining checks have no terminal verdict yet.
      At 21:38 UTC, identify an avoidable runner error: it removed RCH's normal
      line-tables-only overrides before compilation, forcing a full-debug
      Asupersync rebuild. Stop only this owned job through supported RCH
      cancellation. The first request reports cancellation unconfirmed; retain
      that failure. Supported recovery then returns zero, terminal exit 137,
      ACK true, sources released/retired true. Exact wrapper
      rchw-137b973f-df07-4e5c-bfde-1156d8b30b5c, command fingerprint
      blake3:64d68936f105b532ed19f8e6d2564d7b34ffddb295af2ae8e218d85e46aaaea3.
      No new harness, compiler pass or runtime result was produced. Preserve
      partial logs and old binaries; no peer job, slot or storage floor changes.
      This captured cut also predates the CAS manifest port, so it cannot
      qualify the latest combined checkout. First execute the small private
      fixture and retained DSR production consumer; then capture/qualify the
      combined source including CAS and the validated selector. Normal Cargo
      owns cache reuse; this is runner maintenance, with no speedup claim.
    - [ ] On the latest integrated cut below, preserve its actual Cargo-produced
      shared-cut daemon by hash, then run its real private startup, doctor,
      Unix-socket status, clean shutdown and same-state restart. Bind the
      reported build identity to the captured working cut. A dev daemon
      lifecycle probe is not optimized Cargo, serving or fleet qualification.
      The cancelled A38 attempt produced no executable; its original proposed
      lifecycle probe is UNRUN. The latest driver retains its daemon before
      further cache reuse and runs the complete existing doctor-live suite;
      explicit status and same-state restart remain separate pending checks.
    - [x] Capture the latest combined shared working tree after the dependency
      guard and daemon-selector ports, at observed HEAD
      5ab9bd16901c144b57e3ae194bca01a400132878. Two complete held-file passes
      match with HEAD, Git-visible membership and the full index unchanged;
      1,755 files, no absent members. Explicit content-map overlay
      306203c1d60ed3ed1d41572fff724f3f9364e407bff796e15c730e0855dfe567;
      archive SHA
      70093778384bd76e92bfc1508f885e5f9294b08433721d5022c50f4f69502095;
      manifest SHA
      59f5a0175cb700e444d3f453c88d108fc30e0b30c5d314d21380d1d0dd6320db.
      All 1,755 dispatcher inputs verify; the same configured 61 exclusions
      remain explicit and no build input is waived. Transfer config is copied
      verbatim. This is a captured working tree, not clean Git or an
      RCH-generated overlay. The first capture command is blocked before any
      execution because its dynamic Git helper obscures subprocess arguments;
      replacing that helper with explicit read-only argument arrays passes.
      A later read-only bridge verifies all seven installer/launcher/support
      input sizes and hashes against the genuine 100/100 native run (report
      SHA 4e1d32230d9c75b7495c8ae3c5eb79648b75d2577e04044a2619b419140e71eb).
      This carries that component evidence to identical Python/shell inputs
      with the same controlled 6a bundle; it is not a new test run, fresh Rust
      qualification, actual SSH fleet, portable package or release proof.
    - [x] Prepare the corrected latest-cut native driver, 12,033 bytes, SHA
      4b22e18af7ba81802c0b12ead95bf2cee4f886f32d344cd1fe44c2a306fa12ab.
      Preserve the preceding fixture outside the target cache; retain the new
      Cargo-produced dev daemon with its actual artifact/profile/hash. Original
      runners and cancelled/failed logs remain unchanged. The new batch is
      prepared, not submitted; first finish the private fixture and DSR consumer.
    - [ ] Execute that latest-cut batch with the existing one-slot policy and
      all three unchanged storage guards. Keep normal compile debug settings;
      clear them only for executed fixtures. Do not overlap our DSR runtime.
      - [ ] Compile daemon library, canonical and doctor-live harnesses; retain
        the actual source-bound dev daemon before later cache reuse.
      - [ ] List then run shutdown, selector, framing, service socket, complete
        daemon library and complete doctor-live sets; require full counts and
        zero ignored, preserving every raw exit.
      - [ ] Compile/list/run the complete CAS library with actual physical CoW;
        verify all enumerated cases with zero ignored.
      - [ ] Compile/list/run both dependency guards; preserve the expected
        budget failure and all actual violations, with every budget unchanged.
      - [ ] Run actual offline locked Cargo metadata; assert CAS seven normal
        edges, filetime dev-only, protocol zero runtime edges.
      - [ ] Finish workspace/all-target check, strict Clippy and formatting;
        audit source and executable hashes after all commands; retain genuine
        results and exact RCH terminal acknowledgement even on nonzero exit.
    - [x] Reconcile the execution history into the shared Beads tracker. Its
      JSONL/DB had remained at the initial reopened snapshot; private comments
      alone did not mark the shared task in progress. Supported import then
      additive reconciliation applies nine newer rows, zero creates/deletes.
      Two three-way note conflicts retain complete newer notes, each verified
      to include its old note verbatim. All 2,218 IDs, every old note/comment
      author/text/time, labels and dependency sets are preserved; br adds two
      merge audit comments and may normalize local comment IDs. Fresh sync
      status healthy, zero coverage drift; dependency cycles empty. M6 is
      in_progress and not closed. Original JSONL backup SHA
      b07fbc67c54cd0e9f76aae50ea6b0f47c7081c7e315a20629fbcd2a6c3b12166;
      immediately reconciled shared JSONL SHA
      4d1717b99d03a03993112900804f89969bfce70a80397ccc0d2d7fcd89f51356.
      Future Beads mutations target the original shared root; the private
      tracker history through comment 2195 remains preserved.
    Other current DSR libtest reports are one / zero failed / zero ignored
    apiece: admission queue 59.84s, origin cancellation 316.47s, queued shared
    cancellation 328.68s, failover 350.08s. Archive and overhead now pass as
    recorded above; one original teardown failure prevents batch qualification.
- [x] Retain the merged-source Cargo-selected dev pair, worktree harness and
  sandbox harness with before/after hashes before later targets can replace
  their build-graph artifacts. Preserve the e7 component evidence and its known
  cancellation failure, without a shipping or whole-program qualification claim.
- [x] After the combined repair's terminal ACK, repeat the original five-command
  repository canary with its exact final pair, unchanged verification policy and
  fresh stock/wrapped targets. Keep the 1d canary's successful but earlier-source
  scope explicit; do not run a known superseded pair to manufacture qualification.
  At b5 all five Cargo exits are 0, every wrapped metadata set equals stock,
  and the final round serves eight without dependency execution. Preserve the
  separate original RCH collection failure 102, supported terminal ACK and
  byte-verified genuine output archive; do not relabel that wrapper invocation.
- [x] Execute the separate private-mount probe with the retained merged-source
  sandbox harness and original real-bind-mount assertion; preserve the parent
  namespace and independent binary hashes.
  At e7 it passes 1/1, zero ignored, 0.03s; hash and parent namespace unchanged.
- [x] Execute CAS's separately ignored physical reflink case
  `materialization::tests::h017_real_reflink_backend_is_required_and_mutation_independent`
  using its retained current Cargo-selected harness and the existing private XFS
  root after that library compiles. The default library run must report this
  ignored case honestly; verified-copy fallback cannot satisfy its assertion.
  Exact retained e7 harness passes 1/1, zero ignored, 407 filtered, 0.04s;
  original physical-XFS disk guard 0 and before/after hashes unchanged. The
  ordinary library run and crash matrix remain separate pending results.
- [x] Re-execute the separate privileged mount case with the independently
  preserved current Cargo-selected sandbox harness and verify its binary hash
  before and after: 1/1, real private namespace, parent namespace unchanged.
  The retained executable permits this without reusing the active target.
- [ ] Execute the real socket-option case, all adapter/wrapper/daemon units,
  TLS/continuation cases, feature/direction/budget probes and complete real-Cargo
  worktrees. The 58f32a6a launch has no result directory and recovers terminal
  acknowledged 102; no native pass there. Its combined successor is frozen at
  4ea997bb, retaining all results including expected red budget acceptance.
- [x] Retain 58f32a6a's actual full check failure: 101, 2,369.779s. Clippy
  interrupted by owned cancellation, recovered terminal 143; fmt unrun.
- [x] Correct the PID conversion at 725bbfd2; scoped all-target wrapper check
  passes 41.76s. Full workspace/all-target check exits 0 in 5,773.280s;
  strict Clippy exits 0 in 2,899.601s and formatting exits 0 in 47.663s.
  Outer exit 0 and supported terminal acknowledgment precede source reuse.
- [x] Integrate upstream runtime reuse, workspace metadata delivery and private
  prefetch in the isolated checkout at 4ea997bb, keeping active sources frozen.
- [ ] After terminal acknowledgment frees an execution clone, compile and run
  4ea997bb's full adapter, daemon, sandbox and worker libraries plus TLS,
  continuation, metadata protocol and real-Cargo worktrees. Retain the original
  worker reuse and dependency-budget reds and distinguish peer component proof.
  The 4ea launch has no result directory and recovers acknowledged 102. Its
  725 successor is cancelled before start, recovered acknowledged 130. The
  combined native successor is frozen at 177acee0, including the buffer bound.
  That successor is now terminal, with adapter 125/128, wrapper 110/112, daemon
  1,326/1,328, worker 337/340, sandbox 458/458 and four TLS/continuation targets
  passing. Metadata is interrupted after six passes/six failures; retain that
  incomplete denominator. The 478 successor must qualify its own changes.
- [x] Finish strict Clippy and formatting at 725 after its passing full check.
- [ ] Qualify the later 177 buffer source explicitly, without inheriting a pass.
  Its separate native preflight passes and protocol execution is 499/499;
  full static is cancelled before admission after the real wrapper failure.
  The bound regression passes, but wrapper qualification is 110/112, red.
- [x] Execute the separate 177 privileged mount case after terminal ACK: 1/1
  passes against its exact Cargo-selected harness, preserving real bind-mount
  rejection and parent namespace assertions. This does not qualify 478.
- [ ] Re-run the original optimized archive consumer with TCP_NODELAY after the
  current shipping-profile target owner completes; preserve all 300s limits and
  the exact full toolchain. Do not overlap writers of that optimized target.
- [x] Wire C010 to actual shipping profiles using Cargo-selected byte identities.
- [x] Run all 32 runner regressions on Linux; preserve explicit Cargo-double scope.
- [x] Run the unchanged native overhead gate on the actual source-8d shipping
  profiles. Its wrapper has the confirmed dev graph; preserve its size and
  p95 116.913ms failure, four support passes, and withdraw shipping-pair proof.
- [x] Preserve the exact shipping binaries, raw failure, recovery acknowledgment
  and bounded pass-through syscall trace. No original bound is increased.
- [x] Implement bounded read-buffer reservation and exact byte/PID-limit regression.
- [x] Diagnose the overhead wrapper's dev-feature replacement from original
  Cargo records; implement production restoration and direct selected-harness
  execution without changing the Rust gate or any bound.
- [x] Execute all 36 runner regressions (80.265s), including failed restoration, changed
  wrapper/daemon/harness, inherited jobserver capacity, arguments, exits and
  signals. Explicit Cargo doubles establish orchestration only.
- [ ] Rerun the corrected harness against matching repaired production binaries.
  Bind the runner source separately from the frozen binary source, keep both
  hashes. The old 177 target owner recovers 255 ACK true after owned cancellation;
  its overhead body never runs. The 614 selection remains uncertain and its
  clone/target remain frozen. Use a separate source/target for new qualification.
- [ ] Compile and execute that candidate's full wrapper and Cargo consumers;
  rerun the unchanged shipping gate. A timing/control trace is not a gate pass.
  A separate one-slot wrapper-unit probe never admits, then is cancelled and
  recovered terminal acknowledged 130 with zero slots released. It cannot
  bypass the older multi-slot queue hold and adds no source receipt or test
  denominator. The combined native run retains the complete wrapper target.
- [ ] Close the codegen-input ownership/freshness gap behind the original three
  worker target-reuse failures; do not relax metadata_seed or its refusal tests.
- [ ] Retain source-bound receipts, update original M6/M8/M9 owners and rerun
  graph cycles; preserve the original dirty checkout and unacknowledged S7 job.

### Canonical e8083f9d case ledger

The preserved 9ffe42d8 Cargo-selected harness lists these 30 cases; the source
diff through e8083f9d adds a metadata-assertion helper, not a test function.
Membership is source inventory, not execution proof. Tick each only from the
new full-suite transcript, retaining any failure and the final denominator.
Its completed transcript supplies ten passes and nine failures. The twentieth
case was interrupted by the outer deadline; the last ten never ran.
Passes below are scoped to e8083f9d and do not qualify later merged changes.

- [x] `canonical_cargo_bench_delivers_no_run_then_executes_each_current_custom_harness`
- [x] `canonical_cargo_build_bundles_generated_native_archives_replays_and_invalidates_them`
- [ ] `canonical_cargo_build_executes_own_native_workspace_archives_fresh_while_dependencies_replay`
- [ ] `canonical_cargo_build_offloads_archives_replays_and_delivers_a_working_binary`
- [ ] `canonical_cargo_build_offloads_generated_archives_and_delivers_changed_output`
- [ ] `canonical_cargo_build_offloads_generated_archives_and_delivers_current_generated_code`
- [ ] `canonical_cargo_build_offloads_propagated_native_archives_and_invalidates_transitive_consumers`
- [x] `canonical_cargo_check_executes_own_native_workspace_metadata_fresh_while_dependencies_replay`
- [ ] `canonical_cargo_check_offloads_binary_example_and_test_harness_metadata_without_running_them`
- [x] `canonical_cargo_check_offloads_native_dependency_metadata_replays_and_invalidates_archives`
- [ ] `canonical_cargo_check_offloads_propagated_native_roots_and_invalidates_transitive_consumers`
- [x] `canonical_cargo_doctests_execute_with_captured_rustdoc_and_preserve_failures`
- [x] `canonical_cargo_earns_cross_worktree_dependency_hits_and_invalidates_changed_source`
- [ ] `canonical_cargo_offloads_generated_dependency_metadata_and_invalidates_generated_bytes`
- [ ] `canonical_cargo_offloads_generated_metadata_replays_and_invalidates_changed_out_dir`
- [x] `canonical_cargo_offloads_real_dependency_samples_then_replays_across_worktrees`
- [x] `canonical_cargo_run_preserves_default_target_input_arguments_and_every_current_exit`
- [x] `canonical_cargo_tests_deliver_no_run_artifacts_and_execute_each_current_run`
- [x] `canonical_clippy_preserves_current_lints_and_separates_private_target_families`
- [ ] `canonical_explicit_environment_rebuilds_private_targets_and_reaches_cargo_descendants`
- [ ] `canonical_private_targets_reuse_relocated_builds_and_preserve_current_outputs`
- [ ] `canonical_shared_client_refuses_missing_service_before_namespace_or_state_acquisition`
- [ ] `canonical_shared_environment_rebuilds_private_targets_without_ambient_service_inputs`
- [ ] `canonical_shared_remote_failover_preserves_generation_and_surviving_subscriber`
- [ ] `canonical_shared_remote_flight_survives_origin_cancellation`
- [ ] `canonical_shared_remote_queue_coalesces_and_survives_origin_cancellation`
- [ ] `canonical_shared_service_overlaps_builds_scopes_cancellation_and_reuses_private_targets`
- [ ] `canonical_shared_service_queues_before_capture_and_cancels_only_waiting_interest`
- [ ] `cli_refuses_executing_run_and_bench_terminal_input_before_touching_profile_roots`
- [ ] `cli_rejects_profile_environment_that_replaces_driver_control`

### Remaining distribution and roadmap checklist

- [ ] Repair and qualify distribution, then opt-in canary (S7/S8).
  - [x] Add complete receipts to the three failing assertions without changing deadlines
    or acceptance; preserve the original red 78-case run. Exact old failure cause remains unknown.
  - [x] Run all 78 installer regressions, including corrupt/mixed bundles and lost
    acknowledgments: exit 0, 121.445s on trj, transcript
    `/Volumes/trj-data/rabs-execute-20261030-installer-complete-inputs.log`, SHA-256
    `0f5819cfcf1a79a0a96a2c5669c2ff6785be71b19114e3ce92b149bcb4aeaabe`.
    A preceding copied test bundle omitted the launcher and exited 1 with 14
    setup errors; its transcript is retained as `rabs-execute-20261030-installer.log`.
  - [x] Exercise a fresh private bundle install with actual preserved native ELF
    tools from 2432bae3. The current installer/launcher bytes are identical to
    that source. All seven declared commands exit 0: install, actual Cargo plugin
    help, wrapper-to-true execution, daemon/worker/root versions and daemon config.
    Installation takes 2.033s; all five installed hashes match the retained
    inputs. Config binds the full source identity, live dependency stays false,
    and no socket/service is created. The retained private generation is
    `install-native-2432bae3-20261031/bin/.rabs-versions/gen-hj74rspd` on XFS;
    its `run.jsonl` and seven stdout/stderr pairs remain. This is from-bundle
    component proof only: all four binaries use daemon-release, including the
    3,137,168-byte wrapper. It does not satisfy shipping-profile/size acceptance,
    the archive CLI, managed upgrade, current-177 qualification or fleet rollout.
  - [x] Start that installed native daemon in fresh private state, send its real
    Unix-socket hello/status exchange, and let --run-for-ms 5000 shut it down.
    Status reports available, authority held, CAS/lease registry/destination
    arbiter mounted and prepared jobs accepting. Automatic exit is 0 in
    5.367s; the owned socket is retired and the binary hash is unchanged.
    Serving remains off. `lifecycle.jsonl` and daemon/status streams remain
    under the same private install root. This is a short 2432 component probe,
    not current-shipping qualification, elapsed soak or fleet deployment.
  - [ ] Build correct wrapper/daemon release profiles; validate actual complete archives.
    - [x] Assemble a private native diagnostic archive from the four genuine
      6a DSR production tools: wrapper-release rabs-wrap, daemon-release rabsd,
      rabs-wkr and rabs-cargo-root, plus the matching cargo-rabs and installer.
      Archive SHA
      6efe560a28ea7e9a376c84424afa3e18e3f40568e680653ea1dbef839f66adff.
      Actual install, all five entry points and upgrade pass. Initial raw two
      is retained: I incorrectly requested the newer --verify option from
      the old installer. The captured current verifier then independently
      refuses its group-writable manifest. An unchanged-current installer
      reproducer with explicit umask 0002 confirms install zero / verification
      one, manifest 0664. This is a writer defect, not a defective refusal gate.
    - [x] Fix the original shared installer in place: fchmod the newly written
      manifest to 0600 before fsync/activation. Leave the verifier unchanged.
      Add one native filesystem regression: collaborative-umask install must
      verify without mutation/execution, then a deliberately group-writable
      manifest must still refuse. Fixed script SHA
      64ad8fda43c946cf8419fed8821eb1ba0e48886485408a6a006df46168fa4949;
      test SHA
      13e0f9f6638cc8513e8c8d7909c296a24defd28dbbe2f837685ac70a29f13875.
      The same genuine archive now installs/verifies/upgrades/verifies at
      explicit umask 0002: all four commands zero, manifest 0600, old generation
      retained. Do not repair or relabel the old losing generations.
    - [x] Run the complete native Linux installer selection: 36 + 22 + 21 + 21
      tests, all 100 pass / zero skipped, all four module commands zero,
      174.00s total command time at explicit umask 0002. The initial copied
      capsule omitted launcher/main-installer support files and retained raw
      one with 14 setup errors; all seven complete inputs are then frozen and
      checked before the full rerun. Existing SSH/platform/tool doubles remain
      labeled as such; these are installation/process tests, not fleet proof.
    - [x] Boot the installed production daemon with new private state, perform
      real Unix-socket hello/status, and auto-shutdown after five seconds:
      exit zero / 5.18s, socket retired, all four subsystem obligations clean.
      Boot it again against the same state: zero / 5.10s, term 1 to 2, different
      incarnation, socket retired, obligations clean. Serving stays off;
      release standing is honestly unknown/advisory. This does not exercise
      stale offers, manual fencing, cross-edge sharing, Cargo or elapsed soak.
      Fresh post-run audit confirms all 12 preceding DSR executables unchanged.
      Forty genuine indexed receipts plus index are copied and SHA-verified
      under /Volumes/trj-data/rabs-installer-mode-results-20261101;
      receipt tar SHA
      6b11f9ecb9e51ce69102c53a1a5ba02b16c6a5e16a28d008965ab62cf1590d3d,
      full unit run SHA
      4e1d32230d9c75b7495c8ae3c5eb79648b75d2577e04044a2619b419140e71eb,
      post-run SHA
      e10dea3644fca441dd786a0902def90ede0efce149501450effc245d7a6861d3.
      S7 remains in progress: the archive is a private native diagnostic,
      not the signed published portable package or two-host deployment.
      All 1,755 shared captured paths are reread afterward: only this Python
      installer/test and the requested plan/Beads changed; no missing/unstable
      file, no Rust/Cargo input drift. The queued Rust qualification still
      targets the earlier explicit working cut; this Python repair has the
      separate complete native proof above.
  - [ ] Clean private install/upgrade on capable Linux hosts; version/hash/doctor checks.
  - [ ] Real-repository Cargo canary compared with stock/current RCH in the same invocation.
    Initial actual `rabs-key` canary is red: stock plus four wrapped checks exit
    0 with identical eleven-file metadata inventories, but each wrapped check
    records twelve shadow decisions and zero serves. Eight registry dependencies
    refuse `toolchain-refused: compiler path is not absolute`; ordinary Cargo
    passes bare `rustc`, while the successful fixtures force an absolute `RUSTC`.
  - [x] Implement caller-PATH compiler binding in the wrapper, without weakening
    the daemon's native-compiler/proxy checks, then rerun that real consumer.
    Safe effective-ID executable access uses the already-locked rustix; direct
    wrapper dependencies remain within the unchanged budget (two of three).
    Include missing/nonexecutable/directory/relative/symlink cases, a no-`RUSTC`
    real Cargo ladder, fresh binary pins, byte parity and the existing overhead
    and footprint gates. Rustup proxies remain refused until separately modeled.
  - [x] Compile the repair at 7c9c1828 and run all wrapper units on ts1:
    104/104 passed, exit 0, 4.88s, including the three new path/access cases.
  - [x] Finish the 11-case Cargo suite and wrapper socket/protocol tests at that source.
    The unchanged 11/11 Cargo suite (seven real Cargo cases, four support cases)
    passed in 305.28s; all 8/8 socket/protocol cases passed in 1.09s. Build,
    test-graph preparation and execution ended 0; full runner 555.315s.
  - [ ] Execute all thirteen current `metadata_protocol` wrapper cases on
    their actual Cargo-selected wrapper subprocess and Unix sockets. Keep
    every prefix/tail deadline, exact-identity, closed/blocked stderr and
    no-second-compiler assertion. Their daemon/artifact/compiler markers are
    explicit protocol fixtures; they are not real Cargo compilation proof.
    The 177 attempt records six passes/six failures and one unfinished case,
    then exact owned cancellation acknowledges terminal 255. Its unbounded
    fixture accept is fixed in 3e491a34; 478 verification is pending.
  - [ ] Requalify the matching real Cargo pair after the new metadata path.
  - [x] Rerun the real `rabs-key` stock/four-fresh-target canary with the newly
    fingerprinted pair; preserve the original zero-serving red result.
  - [x] Retain the updated NAS canary's refusal: eight executions committed,
    two rounds independently verified all eight, then eight hits all refused
    `private-stage-dir: staging directory is not private`. All five Cargo
    checks still exited 0 with eleven-file metadata inventories identical to
    stock; the canary correctly ended 1 for zero served outputs. This NAS
    cannot satisfy the current private-output contract. Do not relax it.
  - [x] Finish the same-pair canary on trj's capable local XFS, with fresh stock
    and four targets, unchanged serving budget and before/after binary hashes.
    Passed exit 0: eight committed executions, two rounds verifying all eight,
    then eight hits/eight served results and no dependency execution on the
    fourth fresh target. All eleven metadata files match the same-invocation
    stock inventory; all five Cargo checks exit 0. Stock 31.284s, cold 52.703s,
    verification 34.807s/33.882s, served 7.793s. This single dev canary has no
    A/A or repetition denominator and does not qualify the performance gates.
  - [x] Build the shipping `wrapper-release` artifact at 7c9c1828: compiler
    exit 0, 38.42s, 585,464 bytes (<2 MiB), SHA-256
    `58ff8f5b2111cb988e041c7744f1b3f08c4201361a91eb319b3dd71d56e11d3b`.
    RCH delivery to the controller's NAS refused private-copy ownership
    (exit 102); supported recovery repeats that refusal and leaves the journal
    retained. This is not a successful artifact delivery or an acknowledged job.
    Preserve build 30087403704156456 / rchw-a2490d4e-03ac-456b-a60a-93ed72139e37.
  - [ ] Qualify the shipping pair's wrapper overhead and clean private install
    using a filesystem that preserves its required Unix ownership/permissions.
  - [ ] Add an early operator-visible target-filesystem capability diagnosis
    for private-directory/ownership failures; preserve conservative materialization.
  - [ ] Source/env/toolchain/dependency/negative-input invalidation and output/diagnostic parity.
  - [x] Bound CI Cargo concurrency, add workspace/check/strict-Clippy prerequisites,
    retain manually requested source runs across main updates, validate with actionlint,
    re-enable the workflow and dispatch source `a11a6788`.
  - [ ] Obtain terminal DSR CI/build results against the frozen candidate and
    exact profiles. The user explicitly prohibits GitHub Actions; the earlier
    enablement question is closed. Preserve the historical zero-job dispatch
    as unqualified history, keep Actions disabled and use DSR for CI/releases.
    Strict RCH native component/consumer qualification remains distinct.
  - [ ] Publish tested matching tools; verify downloaded archive and fresh installed execution.
  - [ ] Sustained shadow/soak, incident-free cleanup and explicit rollback per original gates.
    - [x] Identify and gracefully retire our old interrupted 6d9b174e fixture
      worker (PID 2786204, start ticks 114850697). Its live executable SHA-256
      `f0b106596b3d97489b3ddeb23ab8e5caa0e8f9e5f3736d0f020ee2112d041fc2`
      exactly matches the retained binary manifest. PIDfd-bound SIGTERM proves
      exit; the journal remains. This exposes a cancellation cleanup gap.
    - [x] After stopping the red c4e1b570 run, bind its two fixture children to
      their manifest hashes and birth ticks, then retire them through PIDfd
      SIGTERM; both exit and their journals remain. No fleet daemon is stopped.
    - [ ] Qualify automatic cancellation/child retirement under the original S8
      fault probe. Manual verified cleanup does not satisfy the no-orphans gate.
      The current NativeWorker fixture starts before its coordinator listens;
      reconnect::run documents that --once also disables initial connect retries.
      Adding that flag alone would break startup. A fixture-ownership repair
      must preserve those retries while draining after actual owner loss.
- [ ] Deliver native/header/final-link serving (M5), not just retained archive execution.
  - [ ] Wire CC/CXX/AR interception and exact ordered inputs/toolchain/environment.
  - [ ] Close header, script, response-file, native search and negative-input dependencies.
  - [ ] Earn publication/replay; stock differential outputs, changed-input misses and failures.
- [ ] Deliver workspace action serving with canonical minimal closure and lineage (M10).
  - [ ] Publish selected workspace results through existing actors and trust gates.
  - [ ] Preserve Cargo events/pipelining, provisional ancestor gating and private destinations.
  - [ ] Large shadow corpus and source/env/toolchain/dependency/negative-input twins.
- [ ] Deliver governed build-script post-state replay (M11).
  - [ ] Preserve exact Cargo directives, environment, jobserver, pre-state and post-state.
  - [ ] Stage complete generated trees including deletions; prove channel/toolchain compatibility.
  - [ ] Corpus coverage, side-effect/network/secret refusals and stock differential acceptance.
- [ ] Deliver admitted test-result serving (M12).
  - [ ] Wire actual runner, exact binary/data/environment identity and isolated effects.
  - [ ] Stable-pass/failure evidence; flaky/time/network/side-effect classifications.
  - [ ] Real skipped test bodies with replay parity and changed-input reruns; release bypass.
- [ ] Deliver incremental ancestry and private state reuse (M13).
  - [ ] Exact/nearest-compatible state selection and toolchain/platform fencing.
  - [ ] Quiescent immutable capture, private writable clones, retention and crash safety.
  - [ ] Branch ping-pong comparison and transfer/storage ROI; keep losses visible.
- [ ] Connect edit/git/CI prewarming to existing actors (M14).
  - [ ] Coherent snapshots, supersession, foreground promotion and bounded optional resources.
  - [ ] Actual event-source integration and saved latency minus wasted-work measurement.
- [ ] Deliver receipt-backed explanation and advice (M15).
  - [ ] Live action/build identity queries for why, fragmentation and worker decisions.
  - [ ] Actual `rch advise` command with compiler-second attribution and evidence limits.
  - [ ] Real repeated Cargo workload with planted splits; stable JSON and no automatic edits.
- [ ] Qualify native ATP control/data and every original quantitative gate (M7/M8/W2).
  - [ ] Cancellation/control under bulk congestion, partition/resume and corruption.
  - [ ] Paired ATP/current SSH-rsync correctness and cost on distinct hosts.
  - [ ] <50ms hit and <1-2% admitted miss overhead with declared floors and denominators.
  - [ ] Agent median >=3x/p90 >=2x; 15-agent useful-throughput/tail >=3x.
  - [ ] Branch >=3x, cold workspace >=1.5x and warm converged served fraction >90%.
  - [ ] Retain A/A controls, queue/transfer/setup/storage costs and zero-divergence evidence.
- [ ] Perform the original frontier proceed/kill review (M16); defer only with evidence.
- [ ] Finish with exact source/test denominators, retained failures, graph validation,
  Beads sync, scoped commits and non-force synchronization of both required branches.
  - [x] Integrate concurrent warm-input-import and same-generation retry changes
    (0c48e223/672d39a2) without crediting them with earlier frozen-source results.

The two native compiler fixes are committed at `3ddd07170c35df57c90e543dc549dc6448b4380e`.
The first matching build request refused with queue timeout before compiling.
The installed CLI forbids both clean-overlay/job and source-receipt/job
combinations. The separate frozen checkout's off-root attempt ultimately refused
namespace initialization before compilation; its transcript is
`/Volumes/trj-data/rabs-execute-20261030-native-canonical-root-job.log`.
A later source-bound standard checkout on ts1 reached compilation but its outer
`CARGO_TARGET_DIR` was rewritten onto the pressured root volume. Only that owned
invocation (`rchw-311d56b6-e1ab-4e08-8775-d19b33c034a5`, build
`30087403704156396`) was cooperatively cancelled with `rch jobs cancel`; it
terminated 143 and its result receipt was retrieved. No other build was stopped.
The next trj attempt refused on unfinished overlapping source ownership, before
compilation; its existing claims were left intact. At 22:56 UTC, source
`a11a6788` began the native runner on ts1 with its explicit `--target-dir`
`/mnt/je_nas/rch-rabs-execution-20261030/native-a11a6788-target`, two Cargo jobs,
dev profile, debug information/incremental disabled, and a new result directory.
Worker process argv confirms real Cargo/rustc use that healthy volume. The
transcript is `/Volumes/trj-data/rabs-execute-20261030-native-nas-explicit-target.log`.
That build subsequently passed the 10-case suite, as recorded below. Its RCH job
does not inject a compile-time source stamp; qualify source identity separately
with explicit `RCH_BUILD_SOURCE`, keeping these initial dev results distinct.

The existing native-runner contract suite independently passed **21/21, exit 0,
21.563s** on trj; transcript
`/Volumes/trj-data/rabs-execute-20261030-runner-contract.log`. Its Cargo executable
is an explicit double; it proves artifact/process/jobserver orchestration, not
compiled RABS behavior. The production base bubblewrap argv ended 0 on both
trj and ts1, using `/usr/bin/true`; full Cargo isolation remains a separate test.

The new canonical runner contract subsequently passed **25/25** as described in
the checklist. Scoped UBS remains exit 1 with seven reviewed critical flags:
four identify the intended operator-selected Cargo/argv subprocess boundaries
(no shell evaluation), and three mistake public filesystem stat tuples named
`signature` for authentication secrets. File descriptors close in `finally` or
file contexts; test JSON parsing intentionally propagates malformed receipts.
No suppression or scanner change was applied. Ruff findings were corrected
manually, including executable modes, import spacing and explicit test
`check=False`; actionlint and `git diff --check` pass. Retained scan:
`/Volumes/trj-data/rabs-execute-20261030-runner-ubs-reviewed.log`.

The native `rabs-protocol` release-authorization selection then compiled and ran
**12/12, exit 0**, with 486 other tests filtered out. RCH explicitly injected
`RCH_BUILD_SOURCE=78abd733d6ebc58be078521a615e15d5af2fe3d5`; the derived-identity
test therefore exercised the validated compiled-stamp branch, and the different
overlay verdict was rejected. The source-content receipt covers 1,652 files,
46,322,110 bytes; receipt root
`ee90272387519345e7311f696ae54a105ffca9e7f228b45be38c548ba0fae9f3`.
Transcript `/Volumes/trj-data/rabs-execute-20261030-stamped-release-identity-owned.log`.
An earlier isolated off-root attempt ended with unconfirmed SSH completion;
supported `rch jobs recover` subsequently acknowledged 255. It supplies no
Rust test verdict. The a11a6788 workspace check subsequently ended with an
unconfirmed SSH/deadline completion; supported recovery acknowledged 255.
It supplies no compiler verdict. The fresh 7c9c1828 workspace/all-target check
uses the corrected private source filter and a bounded 10,800-second outer
deadline, retaining the original acceptance checks and timeout receipt.

**Real Cargo serving result (23:31 UTC):** the ts1 wrapper/daemon dev build
finished 0 after 1,843.070s, and the unchanged `live_cargo_worktrees` suite
finished **10/10, exit 0**, 212.75s in libtest (252.802s including its harness
build). Six cases invoke real Cargo/rustc and a real daemon/CAS; four are
artifact-resolver/helper checks. The registry-layout and vendor fixtures earn
their results through cold execution and two comparisons, then serve without
admitting dependency compiler work. Stock bytes, Cargo Fresh behavior,
workspace-only edits, changed and unlisted vendor inputs, large source/output
preparation, restricted build-script reuse and tracked `OUT_DIR` refusal pass.
This is narrow fixture correctness, not a production-repository canary,
authenticated worker proof, release-profile qualification or M4 closure.

The build source is `a11a6788179e4d5732880400f07d6a52053c6abe`, toolchain
nightly-2026-08-31 (`rustc 90850177249efe0321573c569aec5d12b257f8d6`), dev
profile, two Cargo jobs with dev/test debug information and incremental disabled.
Prepared and consumer-verified binaries:
`rabs-wrap` 1,463,840 bytes, SHA-256
`48f7b2ee3c1037c1ab2726d54df8d4062d6c1b1d3e3314fbd49e68a32768caac`;
`rabsd` 58,597,352 bytes, SHA-256
`9b55f29cc1c31c09097b37c6a2fa5baaa4f40ee1ad79e6d3cc20cb339eb7729e`.
The RCH job lacks the explicit compile-time source stamp as disclosed above;
this does not authorize a release. Build `30087403704156398` acknowledged 0 and
retrieved all three result files: `binaries.json`, `run.json`, `cargo-build.jsonl`
under `/Users/jemanuel/projects/rabs_native_execution_20261030/.rch-tmp/rabs-native-nas-live/`.
The complete transcript is
`/Volumes/trj-data/rabs-execute-20261030-native-nas-explicit-target.log`, SHA-256
`bb7ce2b4445b5e94571310ecdcac2adbce53a74f8e9ac81d4be8299e1e3af11d`.
Both non-gating tiny-fixture timing observations remain visible: stock/served
1.305108005s/579.522201ms and 524.727451ms/547.2483ms. The latter served run was
slower; neither pair qualifies the original performance targets.

The canonical runner subsequently gained a test-graph preparation phase because
`rabsd`'s dev dependencies enable `asupersync/test-internals`, CAS test support
and additional rustix features. Build wrapper/worker/supervisor normally, prepare
the exact canonical integration target with `cargo test --no-run`, then bind the
actual daemon and test executable from Cargo JSON before the unchanged test
invocation. Check retained binaries again after preparation and execution.
The expanded contract selection passed **28/28, exit 0, 42.341s**; it uses Cargo
doubles and is not native acceptance. An earlier 27-case attempt had one
ordering failure in the nonsibling-supervisor case; moving that refusal before
test preparation preserved its fail-before-any-extra-work contract, and all
28 were rerun. Transcript:
`/Volumes/trj-data/rabs-execute-20261030-runner-test-graph-contract-fixed.log`.

### Capability assessment

| # | Original testable goal | Current evidence and boundary | Status / owner |
|---|---|---|---|
| 1 | Conventional RCH offloads actual jobs and preserves ownership | Installed client and daemon are 2.1.34; the live Mac daemon reports 17 configured workers, 15 healthy, 43 effective slots and 35 available at observation. Three workers have critical disk pressure. A source-ownership refusal is an infrastructure refusal, not a RABS test result. | Operational, degraded fleet; existing conventional RCH issues remain |
| 2 | Boot real wrapper, edge/coordinator and worker processes | `rabsd/src/main.rs`, the Asupersync runtime adapter and worker binaries are real. Ordinary daemon dependency serving defaults off. No RABS executables resolved on the Mac or the checked `trj` login PATH, and no RABS process was observed on that worker. This does not inventory every fleet host. | Implemented; deployed serving unestablished / S7 |
| 3 | Earn automatic dependency hits from real compiler results | At 7c9c1828, the matching worktrees suite passes 11/11 (seven real Cargo and four support cases). The actual-repository `rabs-key` canary now works with bare `rustc`: eight registry dependencies execute/commit, two rounds verify all eight, then the fourth fresh target serves 8/8 with zero dependency executions. All five Cargo checks exit 0 and all eleven metadata outputs match stock bytes. The local metadata lane is opt-in, unsandboxed and separately keyed; this is not canonical or cross-host qualification. | Actual opt-in local serving demonstrated; wider acceptance open / M4 |
| 4 | Execute canonical Cargo on an authenticated worker | `cargo-rabs --rabs-canonical`, prepared jobs, `secure_worker_delivery` and `rabs-wkr` implement capture, mTLS/ATP, execution and verified delivery. This whole-Cargo profile is explicitly execution-only. | Implemented; full acceptance unqualified / M9 |
| 5 | Distribute dependency units to workers and replay their results | `coord/live_dependency/remote.rs` and `remote_dependency_transport.rs` bind pinned workers, closed inputs, execution and result installation. Real ignored fixtures cover a Cargo dependency DAG and a two-worker pool. A loopback authenticated worker process is real execution, but is not multi-host fleet proof. | Implemented; live qualification needed / M4, M6 |
| 6 | Serve workspace rustc results across worktrees | `coord/canonical_local.rs` emits `workspace_cache:false`; supported workspace requests execute afresh. Private Cargo target restoration may make Cargo report Fresh, but does not publish a workspace action-cache result. | Partial: execution and private freshness / M10 |
| 7 | Cache native subcompiles and final links | Native input/key modules and captured static-archive support exist. The documented per-unit lane excludes final linking; final linking through Cargo is not an exact-link cache. M5's close reason instead cites dependency offload. | Product integration gap / M5 |
| 8 | Cache build-script runs with complete effects | Config-only reuse and generated-input capture have fixtures. They do not establish general BuildScriptRun interception, complete post-state replay, stable/beta/nightly parity or the observed-registry >80% target. `docs/rabs-n001-feasibility-matrix.md` retains adverse shim observations. | Restricted capability / M11 |
| 9 | Serve admitted test results safely | The canonical driver explicitly reports `test_result_cache:false`, and Test/Run/Bench bodies execute on every request. Eligibility/runner libraries and compiling test binaries are not test-result serving. | Product integration gap / M12 |
| 10 | Restore nearest compatible incremental ancestry with positive ROI | Private target seed capture/restoration is real. `edge/snapshot_lineage.rs` models requested/resolved source lineage; that is not the full portable incremental snapshot/ancestry program or its 3x branch gate. | Partial / M13 |
| 11 | Watch edits/git events, prewarm and promote real actions | `CoordLive` exposes speculation/prewarm methods, but the searched call sites for `handle_git_prewarm_event`, `submit_default_on_speculation` and `publish_ci_canonical_prewarm` are definitions and tests. No production event source was found in the audited executable paths. | Library capabilities; wiring/ROI gap / M14 |
| 12 | Explain live decisions and deliver `rch advise` | `rch why` accepts explicit prior/current JSON, recorded action keys or a refusal code. Since 2026-11-07 `rch advise` prices duplicate versions, feature-set splits, rebuild tails and reported link time from `cargo metadata` plus real Cargo `--timings` reports, lists every unmeasured kind under `evidence_limits`, and never edits files; its E2E builds a real workspace three times with planted feature and version splits. Live why lookup by build/action ID, toolchain-split attribution, proc-macro/test-time inputs and paired validation of claimed savings remain. | Partial / M15 |
| 13 | Fleet authority, cross-edge singleflight and root permits | Current source adds a persistent canonical service owning one coordinator, independent Cargo clients and shared remote dependency flights with per-subscriber cancellation. Real concurrent Cargo/TLS fixtures exist, including origin cancellation. They are not yet qualified here, and do not establish two distinct edge hosts sharing authoritative lineage. | New implementation awaiting native acceptance; cross-host proof gap / M6 |
| 14 | Native transport cutover with control isolation and data advantage | `worker_transport.rs` uses real ATP frames over native Asupersync mutual TLS. QUIC reactor/batcher types cited by the M7-M9 closure occur in `rabs-protocol/object_transfer.rs` definitions/tests, not the audited worker transport. Full control-under-bulk, WAN recovery and rsync comparison acceptance remain necessary. | Partial / M7, M8 |
| 15 | Meet the original quantitative performance gates | `benchmarks/GATE_LEDGER.md` still marks eight of eleven rows PENDING, including hit latency, miss overhead, agent loops, storm, branch ping-pong, cold workspace and served fraction. Layer-0/sccache numbers are baselines, not RABS wins. Its in-process metadata claim is not a substitute for a timed production lookup measurement. | Unproven / `bd-yb4ib`, `bd-hjhe3`, `bd-3wscg` |
| 16 | Ship the tested RABS tools together | Main's release workflow and `install.sh --with-rabs` contain packaging support. The actual latest published v2.1.34 x86_64 GNU tarball lists only `rch`, `rchd`, `rch-wkr`. Its revision is `ff152a046086f26845cbd4e9b0541a7b782fc64f`, 415 commits behind the assessed source. Source packaging is not shipped packaging. | Release gap / S7 (`bd-n8qt3`) |
| 17 | Qualify safety and rollout with production soak | S8's close reason cites seven chaos tests and component/Cargo suites, not its 24-hour shadow soak or the bridge's continuous shadow-week acceptance. No such new soak was performed by this audit. | Proof gap / S8 (`bd-rb754`) |
| 18 | Pursue frontier features only after positive evidence | M16's closure cites an optional C/C++ compile plane, rather than its hypothesis/benchmark/proceed/kill review. Frontier candidates remain optional and must not block or replace core delivery. | Decision/evidence gap / M16 |

At intake the live GitHub API reported the **RABS Binaries workflow was
`disabled_manually`**, last changed August 20. Its most recent listed successful
run is August 12 at `42b50f317010c1715c0425cb5cadc06c5a2e73c0`
([run 31627022560](https://github.com/Dicklesworthstone/remote_compilation_helper/actions/runs/31627022560)).
The workflow has now been re-enabled and explicitly dispatched for `a11a6788`:
[run 41140223977](https://github.com/Dicklesworthstone/remote_compilation_helper/actions/runs/41140223977).
At 22:57 UTC it remained queued with zero jobs started. All original acceptance
tests and thresholds remain; Cargo concurrency is bounded at two, formatting,
workspace checks and strict Clippy precede the release build, and manual source
qualifications survive unrelated main pushes. Actionlint passes. A workflow
dispatch is not a CI pass, a published release or rollout authorization. A
subsequent `GET /repos/Dicklesworthstone/remote_compilation_helper/actions/permissions`
returned `enabled:false`: repository-level Actions remains disabled. The
workflow enable alone therefore supplies no execution route. The broader
repository setting has been preserved; direct native fleet execution continues.
The user subsequently explicitly prohibited GitHub Actions and required DSR
only for CI/release builds. This historical dispatch supplies no qualification
and must not be retried or used as an enablement route. DSR is available on both
dispatchers; the Mac registry's tool key is remote_compilation_helper (the CSS
registry has no matching entry). Its existing local_path names the original
dirty checkout, so source/profile binding must be corrected in a private DSR
configuration before a candidate build; do not build unrelated dirty work.

The executable paths inspected are substantial implementations, not a collection
of `todo!()` bodies. The central failure mode is **proof-class inflation**:
component arithmetic, fixture outcomes, existing private Cargo freshness and
closed descendants are repeatedly credited as full live product acceptance.
For example, M12's close reason labels governed build scripts as M12, while
the original bead is explicitly test-result caching. Preserve its original
description and reopen its unmet acceptance rather than rename the vision.

### Fresh execution and retained evidence

The complete project AGENTS and README were read. The referenced local
`/data/projects/AGENTS.md` is absent; the actual Mac parent guidance and the
checked Linux worker's suite guidance were read. The Mac Data-volume
`sbh check --need 20G` refused on its percentage threshold; the external
`/Volumes/trj-data` and worker `/data` checks both passed. No heavy local
compilation, deletion, daemon restart or installation was performed.

The first strict-remote attempt to run `scripts/test_rabs_live.py` on `trj`
ended with exit 103 before compilation because an existing durable source
owner overlaps the ordinary mirror. Its claim was left intact. A second
attempt combined `--clean-overlay` and `--job`; the CLI refused that combination
with exit 2. Neither is a test pass or a product-test failure.

The supported alternative uses the exact committed tree and an external local
target destination:

```sh
CARGO_TARGET_DIR=/Volumes/trj-data/rabs-reality-20261030-target \
RCH_REQUIRE_REMOTE=1 RCH_WORKER=trj RCH_BUILD_SLOTS=4 \
  rch exec --base 7ae3f5fe0cf4a4ca533c235e9e1d89dbfd413ff3 \
  --clean-overlay --no-overlay -- cargo test --locked \
  -p rabs-wrap --test live_cargo_worktrees -- --nocapture --test-threads=2
```

Its transcript is retained at
`/Volumes/trj-data/rabs-reality-20261030-cargo-worktrees.log`.
Execution results will be recorded here after the terminal outcome; a running
compiler is not a passed suite. The companion daemon is built by the suite's
existing Cargo-artifact resolver at the same source/profile/target, rather
than selected from PATH or a guessed installed binary.

The independent launcher-contract selection was also executed against that
frozen worker source:
`python3 -I -S scripts/tests/test_cargo_rabs_canonical.py -v` completed
**88/88 tests, exit 0, 323.675 seconds** on `trj`. This suite uses an explicit
native-driver double: it proves exec/filesystem/argv/signal/recovery handoff,
not Cargo compilation, TLS, namespace isolation or a cache hit. Transcript:
`/Volumes/trj-data/rabs-reality-20261030-launcher-linux.log`, SHA-256
`9edd77209e82beed3e6847f473d18fab471db9c9519d49ffe1f1bef88d7bcff6`.
The earlier Mac run executed 88 tests and exited 1 (95 failing subcases and
32 errors); its positive canonical cases hit the documented Linux-only
preparation/recovery refusal. It is retained as
`/Volumes/trj-data/rabs-reality-20261030-launcher.log`, not relabeled a Linux
product regression or silently discarded.

The Linux installer selection (`python3 -m unittest discover -s tests -p
'test_install_rabs*.py' -v`) ran **78 tests, exit 1: two failures and one
error, 360.703 seconds** on the frozen `trj` source. One mixed-fleet result was
`unconfirmed` instead of `installed`; a parallel case lacked a `target` field;
the lost-ACK case had not reached installation at its assertion. These tests
exercise real local receiver/archive/generation processes with explicit SSH,
platform and compiler-tool doubles, not actual fleet deployment or Rust.
All three unchanged failing cases passed on `vmi1152480` (two fleet cases in
2.096 seconds; the lost-ACK case in 0.380 seconds). Their installer/test source
is identical between `7ae3f5fe` and `7f5901d4`. This host contrast supports a
contention/deadline hypothesis, but does not identify the first run's exact
refusal cause: its assertions omit the full deployment receipt. Keep the
original 78-case run red and require captured refusal receipts for attribution;
do not lengthen its deadlines or claim a 78/78 pass from three selected reruns.
Transcripts: `/Volumes/trj-data/rabs-reality-20261030-install-linux.log`
(SHA-256 `fb835890c62e558cfdf179ceebe56d5c9b8041f0ff1f53d69f5ba72850e40a56`),
`rabs-reality-20261030-installer-failure-twins.log` and
`rabs-reality-20261030-installer-lost-ack-twin.log` in the same directory.

A matching three-binary build requested while the first lane held worker
capacity refused with exit 103 / `queue_timeout`; it compiled nothing. A
capacity refusal is not a failed RABS test. The test host reports substantial
CPU contention, so elapsed times from this window cannot qualify performance.
The same native suite was requested on `vmi1149989`: the first request refused
before admission because its four-core estimate exceeded two slots; an explicit
`-j 2` request then queued and timed out with exit 103. Neither ran tests. The
original `trj` run remains owned as build `30087403704156295`; it was still
compiling its pinned daemon dependencies at this observation. Observe that
original job rather than submit another request to infer its outcome.

During the audit, origin advanced to `665b3fe33de65c3d120678ca91a561285553389a`.
Its native-input modeling adds retained foreign build-script roots and key/view
validation, explicitly preserving execution-only workspace actions. Its commit
reports library tests and says full namespace tests still require a capable
host. That delta does not close exact-link, workspace/test-result serving,
cross-edge, rollout or performance gaps above. The native test already running
remains frozen to `7ae3f5fe`; it cannot qualify the added native-root feature.
Origin subsequently advanced through `38d6d198` (complete retained directory
admission) to `10407d76e1550ae7f119c2b2c7234278ebb6dc5c` (native-input
propagation through capture, admission, transfer and worker execution). Those
changes explicitly keep workspace execution fresh-only and require the new
worker capability. Their reported isolated native-archive tests are narrower
than full canonical Cargo tests; the latter remain host-dependent and were not
reported passing in that commit. The assessment was rebased onto this source;
the original native test remains pinned to its original revision. A fresh
workspace/all-target check is running separately against assessment commit
`7f5901d4725428f29b18095b55ee42654019a9c4`. Local `cargo fmt --check` passes.

### Bridge order and original bead acceptance

**Completing the 11 issues open at intake would not close the RABS vision.**
They concern conventional RCH publication fixtures, native portability, Darwin
placement and storage retention. Most RABS gaps have historical beads, but no
open owner. Reopen the original milestones and probes with these observations;
retain completed implementation children and every original acceptance clause.

1. **Qualify the narrow dependency product first (M4, S7, S8).** Run unchanged
   real Cargo cross-worktree checks, then the canonical metadata/archive worker
   fixtures, source/env/toolchain/dependency invalidation and installed-output
   parity. Bind matching binaries and source. A stock comparison must be in the
   same invocation. Publish the complete tested toolset as an opt-in canary;
   validate the actual downloaded archive, then fresh installed doctor and
   execution, followed by the original soak. Preserve old active generations.
2. **Connect edge hosts to one authority (M6), then qualify transport (M7/M8).**
   Reuse `CoordLive` actors and the existing worker protocol; do not build a
   second scheduler. Two independently launched edge hosts must join one key
   and primary lineage, cancel independently, retain root/jobserver permits,
   survive coordinator restart and reject stale offers. Then test bounded
   control latency under congested source/artifact transfer, partition/resume,
   corruption and ATP-versus-rsync equality/cost on actual distinct hosts.
3. **Make each original W2 target an actual gate.** `bd-yb4ib` owns <50ms hit
   and <2% admitted-action miss overhead; `bd-hjhe3` owns the 15-agent >=3x
   storm; `bd-3wscg` owns >=3x median and >=2x p90 agent loops. Retain raw
   A/A and paired incumbent/candidate results, equal outputs and diagnostics,
   cold/warm placement, queue/transfer costs and a declared workload denominator.
   An observed loss stays a loss. Do not weaken targets, change corpus after
   seeing outcomes, or count self-speedup/Layer-0 data as a RABS win.
4. **Expand served classes through their existing owners (M5, M10-M12).** Wire
   native/header/link closure and complete result replay; then canonical
   workspace minimal-closure publication and provisional lineage; then governed
   build-script post-state and admitted test-result serving. Each class needs
   earned compiler/runner evidence, source/data/negative-input miss twins,
   cancellation/failure/partial-delivery tests and stock differential outputs.
   A restricted execution-only lane remains useful, but does not close serving.
5. **Earn state/intelligence/frontier authority (M13-M16).** Connect real
   ancestry selection and immutable private snapshot clones to branch traces;
   connect watcher/git/CI events to existing actors and measure saved latency
   minus wasted work; expose receipt-backed `rch why`/`rch advise` with actual
   compiler-second attribution. Use each frontier item's original proceed/kill
   criteria. Explicit evidence-based deferral is valid; substituting an unrelated
   implemented feature is not. These optional features never preempt core gates.

Every implementation change includes its unit, negative and real E2E proof in
the same original work item. Existing tests should be extended rather than
adding another status framework. Logs must distinguish action identity,
attempt, worker, publication, subscriber delivery and terminal exit; credentials
and raw private environments stay out of public evidence.

### Ambition and refinement decisions

Two ambition passes strengthened the bridge without changing the vision:
first, require one delivered vertical dependency slice rather than a green
library graph; second, require two edge hosts and a live paired incumbent so
local cache reuse cannot be mistaken for fleet acceleration. Five refinement
passes cover (1) original milestone-to-evidence mismatches, (2) shipped versus
main and host eligibility, (3) input invalidation and delivery/recovery twins,
(4) earned sampling/soak and equal-work performance denominators, and (5)
dependency cycles and redundant work. Keep existing original owners; no new
parallel milestone hierarchy is needed. Final graph validation and fresh test
outcomes belong to this section's execution update, not to a waived gate.

Nineteen original issues were reopened with self-contained implementation and
unit/negative/E2E acceptance notes; no new issue hierarchy was created. M4 also
depends explicitly on its existing hit/miss-performance probe `bd-yb4ib`.
`br dep cycles --json` reports zero active cycles. Validation with the current
`~/.local/bin/bv`, explicitly selecting `.beads/issues.jsonl`, loaded all
2,218 records with zero errors/skips and found 2,550 edges with no cycles.
The older Homebrew `bv` silently omits the five `docs` records, so its 2,213-row
view is not the authoritative denominator. The validated graph has 25 open,
five in-progress and 2,188 closed issues; S7 is its top actionable RABS pick.
`git diff --check` passes. Scoped UBS on the two changed Markdown/JSONL files
returns 3 because it supports neither language and ran no scanner; this is
not a code-scan pass. No Rust or other executable source was changed by the
assessment. Concurrent RABS native-input changes are distinguished above from
the original source selected for the live test.

## Previous assessment — October 14, 2026

This dated assessment updates the September 26 one against `main` @ `a6df23de`
and shipped `v2.1.22` (`96a144b50904`, October 13, 2026). It is written for the
operator and implementing agents choosing the next delivered capability. The
original goals and acceptance below still stand. Revise this section in place
when new execution evidence changes it. It waives no product acceptance.

**Assessment revision:** `a6df23de` (568 non-merge commits / 622 total commits
since the September 26 `fb0344cf` baseline: ~379 touching conventional `rch*`,
~44 touching `rabs*`).
**Released revision:** `v2.1.22` (`96a144b5`, October 13, 2026) — **23 releases
(`v2.1.0` through `v2.1.22`) shipped in 15 days**, closing the 490-commit
release gap noted on September 26 (`bd-iiyvx` closed). The installed operator
binaries on `hetzner2` are `rch 2.1.22` and `rchd 2.1.22`, only 20 commits
behind `HEAD`.

**Conclusion:**
1. **Conventional RCH has shipped major user-visible capabilities into
   production (`v2.1.0`–`v2.1.22`)**, including mandatory minisign/Sigstore
   verification in `rch update` (`bd-oxxnk`), Go (`go build -o`, `go test`,
   `go vet`, `bd-ow7t6`), Nix (`nix build`/`nix-build`/`nix flake check`/`nix
   develop -c`/`nix shell -c`), `cargo xwin`, `cargo package`/`publish
   --dry-run`, named Cargo JSON (`RCH_CARGO_JSON_STDOUT=1` + `rch jobs recover
   <id> --cargo-json`), `--require-tool` verified tool probes, Darwin
   `xcodebuild`/`xcrun` OS-fenced routing (`bd-nknnm`), owned
   `--source-content-receipt` pairs, `--clean-overlay`, learned build disk
   footprints (`history.footprints.json`, `bd-wv746`), opt-in dispatcher speed
   gate (`bd-2spi4`), SpeedScore v2 (`bd-uerk9`), stuck-detector exponential
   backoff + lease wakeup (`bd-r1kcc`), and source-registry writability probes
   (`bd-5ojmb`).
2. **However, three concrete production bottlenecks still degrade live fleet
   capacity and reliability today**:
   - **Hardcoded 5% `critical_free_ratio` (`bd-xxck3`, open P1)** in
     `rchd/src/disk_pressure.rs:381,400` zeroes 774–1,900 GiB workers even when
     they have 30–70 GiB free (4 workers in `CRITICAL` with 0 slots and 5 in
     `WARNING` on `hetzner2` right now; caused 466 queue timeouts/hr on `css`).
   - **Selection ignores per-worker overlapping source claims (`bd-jqhno`, open
     P1)**, repeatedly dispatching parallel builds of the same project to a
     worker that already holds a canonical-mirror claim (298 `unfinished
     overlapping source owner` failures/24h on `css`).
   - **Dual-role live-checkout clobber risk (`bd-fbtws`, in_progress P1)** and
     dispatcher PATH ordering (`rch shim status` on `hetzner2` warns `PATH does
     NOT resolve the shim first` with 2 unmanaged local `rustc` processes).
3. **RABS built a real opt-in local dependency cache lane (`bd-14t4j`,
   `bd-k52xe` partial), but still serves ZERO production traffic and has 50.2%
   unwired library modules**:
   - Unlike September 26 (when `rabs-wrap` unconditionally exec'd `rustc`),
     `rabs-wrap/src/main.rs:1210-1218` + `rabsd/src/edge/server/rustc_request.rs`
     + `rabsd/src/coord/live_dependency.rs` now implement `rustc-request` →
     `hit` → `rustc-accept` → `served` (`compiler_skip_authorized: true`) and
     two-phase miss capture (`execute` → `rustc-complete` → `rustc-captured` →
     `rustc-capture-ack` → `CoordLive::commit_offer`).
   - **Why it is still not real production serving:** (a) `live_dependency`
     defaults to `false` (`rabsd/src/main.rs:39,47`); (b) when enabled, it is
     100% **local and unsandboxed** on the edge host (`edge-local:<host>`,
     never touching `rabs-wkr` or `/__rabs/...` bwrap namespaces); (c)
     `LIVE_SAMPLING_POLICY = SamplingPolicy::sample_all(2, 10_000)` requires 3
     local compiles before the 4th short-circuits `rustc`, and refuses any
     invocation whose `-L dependency=` directory contains a proc-macro `.so`
     (`rabs-key/src/live_dependency.rs`); (d) `rabsd`, `rabs-wrap`, and
     `rabs-wkr` are still omitted from `release.yml` tarballs and `rch fleet
     deploy` (`bd-n8qt3`), and are not installed on `hetzner2`; and (e) **124
     of 247 non-test modules (50.2%) across the 8 `rabs-*` library crates have
     zero production callers**.

### Evidence gathered for this revision (2026-10-14 @ `a6df23de`)

- `RCH_REQUIRE_REMOTE=1 rch exec -- cargo clippy --workspace --all-targets -- -D warnings`
  (worker `hz4`): **exit 0** in 13m38s (`bd-kuy6y` fixed and closed).
- `cargo fmt --check -- -l`: **FAILS on 5 files** (`rabs-wrap/src/singleflight.rs`,
  `rabs-wrap/tests/live_cargo_worktrees.rs`,
  `rabsd/src/edge/server/rustc_request.rs`,
  `rch-common/src/tool_requirement.rs`,
  `rch-common/tests/exact_runtime_admission.rs`).
- `RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p rabs-wrap --test live_cargo_worktrees -- --nocapture`
  (worker `hz3`): **exit 137 (killed at 30m timeout)** after spending 26m19s
  compiling an inner `rabsd` from scratch inside the test harness, and
  `real_cargo_warms_large_packages_and_prebuilt_dependencies_before_execution`
  **panicked** at `rabs-wrap/tests/live_cargo_worktrees.rs:320:5`:
  `no package-facts-pending observation in real Cargo build: {"preparing": 183, "toolchain-warming": 183}`
  (because `rabs-wrap` exhausted `MAX_RETRIES = 60` waiting on cold
  `toolchain-warming` before `rustc_request::decide` ever reached package-facts
  warming).
- RABS workspace test suite (`bd-sopct`, `bd-h3fu2`, `bd-8hhef`, `bd-xo7x0`):
  still fails on `serve_frame_live::the_running_daemon_serves_a_committed_hit_over_the_socket`
  (`Sampling(ElevatedClassRisk)` because `commit_one_action` bypasses
  `submit_action` and verification samples), `k007_failure_ttl_lifecycle_*` in
  `rabs-cas/src/serving_state.rs:1337-1345` (`QuarantineRequiresRepair` after
  the `bd-rhdef` fix), `nested_runtime_prohibition` in `rabs-asupersync` (11
  non-allowlisted `.block_on(` files), `h015` crash-matrix divergence at
  `commit-0`, and ~180 `umask 002`-sensitive `private_directory()` test
  failures in `rabs-sandbox`.
- Live fleet on `hetzner2` (`rch status --workers --jobs`, `rch doctor`,
  `rch shim status`, `rch hook status`): daemon `v2.1.22` running (`uptime 1d
  2h`), posture `degraded`, 11/12 workers healthy, 16/24 slots available;
  `ovh-a` disabled (`/tmp` tmpfs usrquota exhausted, `bd-5ojmb`), 4 workers in
  `CRITICAL` disk pressure with 0 slots (`vmi1156319` 10.6G free, `vmi1152480`
  36.9G free, `hz1` 10.2G free, `vmi1149989` 28.5G free), 5 in `WARNING`
  (`vmi1227854`, `vmi1167313`, `vmi1153651`, `vmi1293453`, `hz4`). `rch shim
  status` reports 5 wrapped toolchains (`v7`) but `PATH does NOT resolve the
  shim first` and `2 local rustc running`.
- Authoritative Beads tracker (`.beads/issues.jsonl` truth): **2,185 total
  beads — 1,979 closed (90.6%), 171 open, 33 in_progress, 2 deferred**, zero
  dependency cycles (`has_cycles: false`). Note: `.beads/beads.db` has an open
  `rusqlite` vs `fsqlite` WAL format conflict (`bd-zvam5`); always query
  `.beads/issues.jsonl` or pass `--db .beads/issues.jsonl` to `bv`.

### Vision checklist against current evidence (October 14, 2026)

| # | Goal | Status | Reality at `a6df23de` (`v2.1.22`) | Blocking / Remaining Beads |
|---|---|---|---|---|
| 1 | Classify safe commands & preserve hook semantics | **WORKING** | 5-tier classifier handles Rust (`build/test/check/clippy/doc/bench/run/nextest/zigbuild/xwin/package/publish --dry-run`), Bun, `tsc --noEmit`, Go (`build -o`, `test`, `vet`), C/C++, Make/CMake/Ninja/Meson, Nix, `&&` chains, `bash -c`, and benign pager pipes. | Cargo shim (`rch/src/commands/shim.rs:347`) omits `package`/`publish`; `README.md:47-55,1192` & `AGENTS.md:360` stale (`NO_BEAD`). |
| 2 | Execute remotely & return exact outputs/artifacts | **WORKING** | Linux rsync + Windows bounded tar, `--bin`/`--example` narrowing + payload-aware timeouts (`bd-3tkcz`), Named Cargo JSON (`RCH_CARGO_JSON_STDOUT=1`), Go `-o` delivery (`bd-ow7t6`), `--job --result-dir`. | Final fleet verification & close on `bd-3tkcz`, `bd-ow7t6`. |
| 3 | Job mode (`--job`, `--require-tool`, Darwin `xcodebuild`/`xcrun`, `rch admit`) | **PARTIAL** | `rch exec --job --result-dir --require-tool` and Darwin OS-fenced routing (`bd-nknnm`) work. **However, `rch admit` (`rch/src/commands/status.rs:1031-1135`) never queries `rchd`** (`refine_recommendation` has 0 callers, so `Queue`/`Defer` are unreachable), ignores `.rch/config.toml` `[jobs] required_tools`, and omits 4 human fields. | `bd-nknnm` (live verify); **`NO_BEAD` gap** for `rch admit` daemon query & config wiring. |
| 4 | Protect dispatcher CPU across harnesses | **PARTIAL** | Unmanaged local build detector (`rch/src/local_builds.rs`), remote `RCH_CARGO_WRAPPER_BYPASS=1` stripping, and opt-in speed gate (`bd-2spi4`) landed. Still 2 unmanaged local `rustc` on `hetzner2` because `~/.local/share/rch/shims` is not first on `PATH`. | `bd-g2ppt`, `bd-2spi4`, `bd-raobv`, `bd-qawj7`. |
| 5 | Coherent source snapshots, receipts, & live-checkout safety | **PARTIAL** | `--source-content-receipt` (with owned source/target pairs and macOS 12-char rsync itemize fix `bd-3fudt`) and `--clean-overlay` work. Dual-role worker sync can still overwrite live checkouts unless `/etc/rch/live-checkouts` is configured (`bd-fbtws`). | `bd-fbtws`, `bd-3fudt`, `bd-n41ig`, `bd-p2m5h`, `…qe8dk`. |
| 6 | Schedule within real fleet capacity & source ownership | **PARTIAL (DEGRADED)** | Learned footprints (`history.footprints.json`), `disk_headroom_gib`, SpeedScore v2 (`bd-uerk9`), and registry writability probe (`bd-5ojmb`) landed. **Still broken:** hardcoded 5% `critical_free_ratio` zeroes big disks with 30–70 GiB free (`bd-xxck3`), and selection ignores overlapping per-worker source claims (`bd-jqhno`). | `bd-xxck3` (P1), `bd-jqhno` (P1), `bd-81htz` (P0), `bd-5ojmb`, `bd-uerk9`. |
| 7 | Recover surviving jobs after daemon/client loss | **PARTIAL** | Startup restores active slots from `history.jsonl` even for removed workers and reaps dead queue owners (`bd-w2qrp`); stuck detector has exponential backoff + lease wakeup (`bd-r1kcc`). **Still broken:** aged-out (`not_found`) leases with dangling target symlinks cannot be retired by `rch jobs cancel`/`recover` (`bd-ey7fr`), and startup does not actively SSH-probe workers (`ocv9i.10.3`). | `bd-ey7fr`, `bd-w2qrp`, `bd-r1kcc`, `bd-s528w`, `…ocv9i.10.3`. |
| 8 | Truthful outcome & OTLP observability | **PARTIAL** | `exit_code == 0` build outcome (`bd-88fpl`), `rchd` OTLP export (`rch-telemetry/src/otlp.rs`), and `rch doctor` OTLP export work. Short-lived `rch` hook invocations still skip OTLP init (`rch/src/main.rs:2220`). | `bd-88fpl` (verify/close), `…62u24.17`, `bd-bddpd`. |
| 9 | Meet hook (<1ms), selection (<10ms), & pipeline (<15%) budgets | **UNPROVEN** | Only in-process classifier latency is asserted; process-level hook spawn (~6–8ms) and 15% pipeline overhead remain unasserted. | `bd-1nhd`, `bd-1t3v`. |
| 10 | Release cadence & update/install integrity | **WORKING (with `install.sh` gap)** | 23 releases shipped (`v2.1.0`→`v2.1.22`, `bd-iiyvx` closed). `rch update` enforces minisign/Sigstore verification (`bd-oxxnk` closed). **Gap:** `install.sh:837-855` still verifies only SHA-256 checksums on downloaded tarballs. | **`NO_BEAD` gap** for `install.sh` minisign verification (or explicit non-claim enforcement). |
| 11 | Boot Asupersync RABS spine & green workspace tests | **PARTIAL (TESTS RED)** | `rabsd`, `rabs-wrap`, and `rabs-wkr` compile and pass `clippy -D warnings`, but `cargo fmt --check` fails on 5 files and the RABS test suite has 5 failing/hanging clusters (`serve_frame_live`, `k007`, `nested_runtime_prohibition`, `h015`, `umask 002`, plus 26m nested `cargo build -p rabsd` in E2E tests). | `bd-sopct`, `bd-h3fu2`, `bd-8hhef`, `bd-xo7x0`. |
| 12 | Authenticated, resumable `rabs-wkr` sessions & canonical exec | **PARTIAL** | `rabs-wkr` runs bwrap canonical sandboxes over mTLS + newline JSON (`rabs-asupersync/src/worker_transport.rs`), driven only by operator CLI flags (`rabsd --worker-exec-tls` / `--job-submit`) with `publication_authorized: false`. Disconnected from `rabs-wrap`. | `bd-085cm` (S5). |
| 13 | Serve automatic Cargo dependency hits (`bd-14t4j`, `bd-k52xe`) | **PARTIAL (OPT-IN LOCAL ONLY)** | `rabs-wrap` short-circuits `rustc` (`compiler_skip_authorized: true`) when `live_dependency = true`, after 3 local runs. **Limits:** off by default; runs locally unsandboxed on edge host; requires 3 compiles before 1st hit; refuses any crate whose `-L dependency=` dir has a proc-macro `.so` (`rabs-key/src/live_dependency.rs`); cold `toolchain-warming` times out `live_cargo_worktrees` (`NO_BEAD`). | `bd-k52xe` (P0), `bd-14t4j` (close/verify), plus proc-macro `.so` dir refusal & cold toolchain-warming timeout. |
| 14 | Trust, SPRT sampling ladder, & CAS/GC correctness | **PARTIAL** | `bd-rhdef` (quarantine preservation) and `bd-2y15k` (`plan_swap` SHA-256) fixed in library code. **Still open:** `bd-okthi` is a fixed 16-install cap (not SPRT); `bd-2d0j0` (`gc_snapshot` ignores `expires_at_seq`); `bd-i7zop` (124/247 library modules have 0 production callers); `bd-9xawm` ($O(n\cdot m)$ `leak_scanner`). | `bd-okthi`, `bd-2d0j0`, `bd-i7zop`, `bd-9xawm` (close `bd-rhdef`, `bd-2y15k` after fixing `k007`). |
| 15 | Ship & sustain RABS on the fleet + Phase 2–5 classes | **NOT_STARTED in prod** | `release.yml`, prebuilt `install.sh`, and `rch fleet deploy` still omit `rabsd`, `rabs-wrap`, and `rabs-wkr` (`bd-n8qt3`). 24h soak (`bd-rb754`) not run. Workspace/build-script/test/link/snapshot/speculation serving (M5–M16) exist only as unwired library modules. | `bd-n8qt3` (S7), `bd-rb754` (S8), W2 gates, M5–M16 epics. |

### Bridge: prioritized order of work from `a6df23de`

1. **Immediate Hygiene & Unblocking Fleet Capacity (Conventional RCH P0/P1)**
   - Format the 5 unformatted files (`cargo fmt`) so `cargo fmt --check` is green alongside `cargo clippy`.
   - Fix **`bd-xxck3`** (`rchd/src/disk_pressure.rs:381,400`, `main.rs:1504`, `workers.rs:1128`): cap the 5% ratio rule on multi-hundred-GB disks (e.g., `min(ratio * total, cap_gb)` + wire `[remediation.disk_pressure]`) and rely on learned footprints (`FootprintBook`) so workers with 30–70 GiB free are not zeroed out into `CRITICAL` pressure.
   - Fix **`bd-jqhno`** (`rchd/src/selection.rs`): track active per-worker canonical source roots in `rchd` (and feed back `unfinished overlapping source owner` / `RCH_SYNC_LIVE_CHECKOUT_REFUSED` refusals) so selection never routes a build to a worker already holding an overlapping source claim.
   - Complete **`bd-fbtws`** (dual-role live-checkout protection), **`bd-ey7fr`** (retiring aged-out `not_found` leases with dangling target symlinks via `rch jobs cancel`/`abandon`), and wire **`rch admit`** (`rch/src/commands/status.rs:1031-1135`) to query `rchd` (`refine_recommendation`) and load `.rch/config.toml` `[jobs] required_tools`.
2. **Make the RABS Test Suite Deterministic & Green (`bd-sopct`, `bd-h3fu2`, `bd-8hhef`, `bd-xo7x0`)**
   - Fix `rabsd/tests/serve_frame_live.rs` (`bd-8hhef`) to submit the action and satisfy or explicitly configure the sampling/replay gate.
   - Fix `k007_failure_ttl_lifecycle_*` in `rabs-cas/src/serving_state.rs:1337-1345` to use the explicit quarantine-repair path introduced by `bd-rhdef`, then close `bd-rhdef` and `bd-2y15k`.
   - Fix `nested_runtime_prohibition.rs` in `rabs-asupersync` by removing/refactoring the 11 unauthorized `.block_on(` sites and updating the stale `rabs-wkr/src/main.rs` allowlist entry.
   - Fix `private_directory()` test helpers in `rabs-sandbox` to `chmod 0o700` explicitly under `umask 002`, fix `h015` `commit-0` migration/checkpoint parity in `rabs-cas/src/crash_matrix.rs`, and stop E2E tests (`live_cargo_worktrees.rs`, `chaos_faultinjection.rs`) from compiling `rabsd` from scratch into a cold temp target dir (use `CARGO_BIN_EXE_rabsd` or shared prebuilt binary) + fix cold `toolchain-warming` retry budget so `live_cargo_worktrees` passes in <60s instead of timing out at 30m.
3. **Make RABS Phase 1 Dependency Serving Real Across Real Workspaces (`bd-k52xe`, `bd-okthi`, `bd-2d0j0`)**
   - Fix `rabs-key/src/live_dependency.rs` so dependency directories containing unrelated proc-macro `.so` files do not cause every downstream crate in a real Cargo workspace to be refused (`dependency-dir-unsupported-entry`).
   - Replace the hardcoded 3-compile warmup + 16-install fixed cap with the real SPRT-governed sampling ladder (`bd-okthi`) and fix `SqlMetadataStore::gc_snapshot` to honor `expires_at_seq` (`bd-2d0j0`).
4. **Package, Deploy, and Soak RABS on the Fleet (`bd-n8qt3` S7, `bd-085cm` S5, `bd-rb754` S8)**
   - Add `rabsd`, `rabs-wrap`, and `rabs-wkr` to `.github/workflows/release.yml`, `install.sh` prebuilt download + minisign verification, and `rch fleet deploy` (`bd-n8qt3`).
   - Connect `rabsd`'s live dependency lane to `rabs-wkr` canonical sandbox execution (`bd-085cm`) and run the real 24h shadow/canary soak (`bd-rb754`) before expanding to Phase 2–5 action classes (`bd-i7zop`).

---

## Previous assessment — September 26, 2026 (superseded where the October 14 section above differs)

This dated assessment replaces the September 15 one. It is written for the
operator and the implementing agents who choose the next delivered
capability. The original goals and acceptance below still stand. Revise this
section in place when new execution evidence changes it. It waives no product
acceptance.

**Assessment revision:** `fb0344cf` (plus one other agent's uncommitted edit to
`rchd/src/benchmark_scheduler.rs`), with bead IDs as of `64fa4105`.
**Released revision:** still `v2.0.0` (`3289f5e4`, September 13). Main is
about 490 commits past it, and about 540 commits landed after the
September 15 assessment. The installed operator binaries are the
September 15 diag build (`b4775837`). Linux dispatchers reinstall the latest
*release* every night, so nothing merged after September 13 is running in
production.

**Conclusion:** conventional RCH is doing real work in production right now.
A snapshot of the operator daemon's recent builds showed 20 offloaded
clippy/test jobs across four repositories, lasting 27 seconds to 49 minutes:
17 exit 0, two exit 101 (lint/test failures), and one exit 127 (a
bypass-wrapped command). HEAD compiles, but it
fails the mandatory workspace clippy gate. The dispatcher it exists to protect
was at load average 78, with about 580% CPU of *local* rustc. RABS still
serves zero automatic Cargo hits: the wrapper execs rustc unconditionally.
Most RABS effort since September 15 built a second, operator-driven
remote-build system instead of the first served class this plan sequences
next.

### Evidence gathered for this revision

- `rch exec -- cargo check --workspace --all-targets` (remote,
  `RCH_REQUIRE_REMOTE=1`): **exit 0**, 16m22s.
- `rch exec -- cargo clippy --workspace --all-targets -- -D warnings`:
  **exit 101**. Four lints in `rabs-wkr` (`request_journal.rs:87`,
  `source_transfer.rs:32,37`). → `bd-kuy6y`.
- `rch exec -- cargo test --workspace --no-fail-fast` **cannot produce a
  verdict.** The cold attempt was still compiling test targets when its
  90-minute deadline killed it (exit 137, reported correctly; no local
  fallback). The warm attempt reached the RABS binaries, then hung for more
  than 30 minutes in `rabs-cas` `h015_frankensqlite_matrix_matches_reference_at_every_kill_point`.
  Because binaries run in package order, that hang prevents every core crate
  from running. Before the hang it logged 6 failures, including a nested
  `block_on` regression in the new `worker_transport.rs`. → `bd-h3fu2`.
- Core crates only (`cargo test -j 7 -p rch -p rchd -p rch-common -p rch-wkr
  -p rch-telemetry --no-fail-fast`, hz3, 34m55s): **5,463 passed, 39 failed,
  20 ignored**, and the `rch` bin unit tests aborted with SIGABRT (`bd-dl3qs`).
  Thirty failures share one signature: a harness-spawned rchd answers with an
  empty response or EAGAIN. That cluster is not on the environment-bound list
  recorded before v1.0.60. Cause undetermined (regression vs environment),
  and the fix gates the release. → `bd-5rbv4`.
- Live fleet (`rch status --workers --jobs --json`, operator Mac): 16/18
  workers healthy, 42/66 slots free. wsurf's circuit is open after 2,613
  consecutive failures. hz4 is disabled. hz1 and mminiold are at critical
  disk. Five workers have zero effective slots. Posture is permanently
  `degraded`. → `bd-81htz`.
- Hook process cost (`hyperfine -N`, non-compilation input, load average
  ~78): about 8.3 ms user+sys per Bash call, against about 1.9 ms for
  `/usr/bin/true` and about 22 ms for the dcg hook. The AGENTS.md budget is
  under 1 ms (panic threshold 5 ms). Only the in-process classifier is
  asserted against it. → comment on `bd-1nhd`.
- Local rustc on the dispatcher traced to the cargo shim passing through
  (a) a project outside the canonical root, for which `rch diagnose`
  nevertheless answers "WOULD INTERCEPT" (→ `bd-raobv`), and (b) a
  `cargo ltest` alias with a `local_*` target directory (possibly a deliberate
  escape hatch; ask the operator).
- On hz3 during the test run (load average ~35 on 64 cores), the operator
  daemon saw only its own 8-slot job. The rest of the load came from other
  dispatchers' builds, which this daemon cannot see (each rchd accounts slots
  independently). `asupersync` and `fsqlite_core` were being compiled
  concurrently in separate per-project caches. This is live evidence of the
  cross-dispatcher duplication that RABS M6/Epic I (fleet singleflight and
  resource scheduler) and the served classes exist to remove, and none of it
  is live.
- Production call sites were read for every RABS claim below. Test-only and
  library-only code is not credited as delivered.

### Vision checklist against current evidence

| Goal | Reality now | Remaining work / proof |
|---|---|---|
| Classify safe commands, preserve hook semantics | **Working.** It is in production use across repositories. The classifier covers more than the README lists (go, tsc, zigbuild/xwin, `cargo run`). | `rch diagnose` can contradict execution for off-root projects (`bd-raobv`). The hook process costs about 6 ms of CPU above spawn baseline, against a budget under 1 ms (`bd-1nhd`). |
| Execute remotely, return correct output/artifacts | **Working** on Linux Rust paths. Named `--bin`/`--example` narrowing landed on main (unreleased; the README still says it doesn't exist). | `bd-3tkcz`, `bd-dl3qs`. Ship it: `bd-iiyvx`. |
| Protect dispatcher CPU across harnesses | **Partial, and failing at the time of observation.** The shim is installed and wraps 14/14 toolchains. Even so, about 580% of dispatcher CPU was local rustc. | `bd-raobv` (off-root silent local builds), `bd-g2ppt`/`bd-ousos`, `bd-qawj7` (its part 1, the ledger, is on main via `64fa4105` but unreleased; `rch status` has no summary yet). |
| Coherent source/dependency snapshots | Unchanged since September 15: implemented, with the closure tasks still open. | `bd-n41ig`, `bd-p2m5h`, `…materialization-closure-qe8dk`. |
| Schedule within real fleet capacity | Works, but the fleet is degraded. Five of 18 workers contribute zero slots, one has been dead for thousands of probes, and the largest worker is disabled. | `bd-81htz`. |
| Recover surviving jobs after daemon loss | **Partial.** Active builds are restored. Queued jobs are dropped. Reattach cannot work on macOS because process identity is read from `/proc`. Startup fails hard if a recorded worker was removed from config. | `bd-w2qrp` (new), `…ocv9i.10.3`. |
| Truthful outcome and observability | **Fixed on main, unreleased.** Build success is now `exit_code == 0` (`rchd/src/history.rs:82`), and the daemon OTLP exporter is real. Hook/watch/doctor OTel is still unfinished, and the README says so. | Independently verify and close `bd-88fpl`. Continue `62u24.17`. Operator commands that fake success: `bd-bddpd` (new). |
| Meet hook/selection/pipeline budgets | **Unproven.** Only the in-process classifier is asserted. Selection latency is measured but never asserted. The 15% pipeline overhead is not enforced. | `bd-1nhd` (see its measurement comment). |
| Ship what main contains | **Not happening.** There has been no release in 13 days and about 490 commits, and the nightly job reverts hand deploys. | `bd-iiyvx` ← `bd-kuy6y`. |
| Update integrity | **Overclaimed.** Updates are checksum-only. `.minisig` files are never verified, and sigstore is skipped when absent (it is absent in v2.0.0). | `bd-oxxnk` (new). |
| Boot the Asupersync RABS spine | **Working.** A real current-thread asupersync runtime runs, with edge, coord and janitor regions, plus a prepared-job driver. | S8 soak `bd-rb754` has not started. |
| Authenticated, resumable worker sessions | **Substantially improved.** Native mutual TLS plus ATP control framing, with SPKI peer identity (`rabs-asupersync/src/worker_transport.rs`). Only the operator lane uses it. | S5 `bd-085cm`: orchestrated D003/D005 proof, flap/restart resume, and coordinator-only publication authority. |
| Serve automatic Cargo dependency hits | **No change: zero.** `rabs-wrap/src/main.rs:377` execs rustc unconditionally. Every edge consult reply is pass-through. `commit_offer` and the `serve` frame have only `#[cfg(test)]` callers, so production never commits an entry. | `bd-14t4j` → `bd-k52xe` (untouched since mid-August and September 15). `bd-1vf05`'s title ("a wrapper that acts on the answer") overstates what shipped; its close reason discloses the split. |
| Trust and zero-divergence serving | Sampling and quarantine are wired into the serve code, but that code has no production traffic. The T011 release gate is Advisory and never refuses. | `bd-okthi`, `bd-rhdef`, H012. |
| Multi-agent speedup, advanced cached classes | None measured. There is still no supported 3× or >90%-served claim. | W2 gates and the K–Q/T milestones. |
| Ship and sustain RABS on the fleet | Unchanged. Prebuilt install and release omit the RABS binaries, and the launchd plist has no installer. | S7 `bd-n8qt3`, S8 `bd-rb754`. |

### What happened since September 15 (steering signal)

- There were 542 commits: 116k lines inserted and 7k deleted outside
  `.beads/`. **389 cite no bead.** 93 say tests or compilation were not run.
  One (`8dd4b378`) had to restore daemon/worker compilation. Only 55 beads
  closed in the window.
- About 225 of the commits touched RABS. The biggest theme (roughly 50–95
  commits, mostly untracked) is an **operator prepared-build job system**:
  `rabsd --worker-build-tls`, `--job-submit/status/wait/follow/cancel/resume/
  acknowledge/recover-local`, vendored/alternate registry preparation,
  durable job history, and diagnostics replay. Its operator doc,
  `docs/rabs-worker-delivery.md`, is now 70 KB. It is real remote execution
  over authenticated ATP, but it is **Phase 3 (M9) scope** built ahead of
  Phase 1. Nothing in `rch` calls it and nothing packages it. It also
  duplicates what conventional RCH already does in production.
- Everything on this plan's critical path to a served hit is unchanged:
  `bd-14t4j`, `bd-k52xe`, `bd-okthi`, `bd-rhdef`, S7 and S8.
- `bv --robot-triage` ranks deep RABS graph nodes highest, such as D013, a
  macOS VM helper idle for 50 days. Graph centrality will keep pulling
  agents away from shipping and dispatcher protection unless priorities
  override it.

### Bridge: order of work from here

0. **Ship what exists (new, first).** Make HEAD pass every mandatory gate:
   clippy (`bd-kuy6y`), and core-crate tests green or explained
   (`bd-5rbv4`). Then cut a release from that exact revision (`bd-iiyvx`).
   Make the workspace test suite able to produce a verdict (`bd-h3fu2`), but
   do not let RABS test debt hold the core release hostage. Until a release
   ships, every fix below is invisible to users.
1. **Dispatcher protection is the product.** Silent off-root local builds and
   a lying `diagnose` (`bd-raobv`), shim durability (`bd-g2ppt`/`bd-ousos`),
   and the fallback ledger (`bd-qawj7`). Measure success by local rustc CPU
   on dispatchers during agent storms, not by bead closure.
2. **Truthful operator surfaces.** Remove or implement the commands that
   fake success (`bd-bddpd`). Make update authenticity real (`bd-oxxnk`).
   Close the recovery gaps (`bd-w2qrp`, `ocv9i.10.3`). Restore fleet
   capacity and make posture meaningful (`bd-81htz`).
3. **Measure the budgets for real** (`bd-1nhd`): process-level hook latency,
   asserted selection latency, and paired worker-direct vs RCH pipeline
   overhead on a quiet host. Do not weaken the 15% requirement.
4. **RABS: freeze the prepared-build lane at its current scope** until the
   operator decides whether it is sanctioned. Put RABS effort into the one
   path that turns the program into user value: a production commit path
   (`commit_offer` with a real caller), live materialization (`bd-14t4j`),
   sampling/quarantine integrity (`bd-okthi`, `bd-rhdef`), then a wrapper
   that actually skips rustc on a verified hit (`bd-k52xe`). Follow with the
   two-worktree M4 demo. The September 15 Phase 1 acceptance stands
   unchanged.
5. **Then** S7 packaging and the S8 soak, and only after that the later
   phases, each through the same shadow → sampled → ratcheted serving ladder.

### Verification limits

This revision re-ran check, clippy and tests remotely, observed the live
fleet and processes, benchmarked the installed hook, and read production
call sites for every RABS claim (with two independent read-only audits,
spot-checked by direct reads). It did not run a quiet-host performance
benchmark, crash the shared daemon, run any RABS binary, perform macOS
qualification, or execute a soak. The hook timing was taken on a heavily
loaded machine with the installed (September 15) binary.

## Previous assessment — September 15, 2026 (superseded where the September 26 section above differs; its detailed recovery, measurement and serving rules still bind)

This update is for the operator and implementing agents choosing the next
delivered capability. It corrects observed library-only closures, missing live
wiring, and the historical claim below that no RABS process boots. Keep the
original goals and acceptance below; revise this dated assessment when new
execution evidence changes it. No product acceptance is waived here.

**Assessment revision:** `32927446` (before these tracking/document edits).
**Released revision:** `v2.0.0`, `3289f5e4`, September 13. The installed client
reports that release. Main is 50 commits ahead, including source/overlay,
deadline, artifact-transfer and dependency changes. A passing main candidate
is not an installed upgrade. The downloaded Linux release archive contains
`rch`, `rchd`, and `rch-wkr`; it does not contain the RABS binaries.

**Conclusion:** conventional RCH delivers useful real remote compilation.
RABS has a running runtime, daemon, coordinator/CAS and shadow path, plus a
separate operator serve endpoint. It does not yet deliver automatic Cargo
action-cache hits. Completing only the previously open beads would have left
several promised capabilities unfinished because their original beads were
closed at component or prototype fidelity.

### Vision checklist against current evidence

| Goal | Reality | Remaining work / proof |
|---|---|---|
| Classify safe commands and preserve hook semantics | Implemented; real Rust CLI offload demonstrated. Five-tier classifier and hook command replacement exist. | Performance proof remains separate; non-Rust recognition is not full ecosystem qualification. `bd-1nhd`. |
| Execute remotely and return correct output/artifacts | Working for exercised Linux Rust paths. Same binary hash returned over actual SSH. | Exact selected Cargo outputs and true stalled-peer/caller-cancellation tests: `bd-3tkcz`; teardown abort investigation: `bd-dl3qs`. |
| Protect dispatcher CPU across harnesses | Hook, dispatcher role and Cargo shims exist. | Current shim status reports installed/up-to-date and five wrapped toolchains but no effective PATH interception. This does not prove every toolchain route bypasses. Finish `bd-g2ppt` / `bd-ousos`. |
| Preserve coherent source/dependency snapshots | Ordinary closure locks, explicit receipts and clean overlays exist; pinned sibling overlay has live evidence. | Finish original closure/materialization and native validation acceptance: `bd-n41ig`, `bd-p2m5h`, `remote_compilation_helper-cargo-materialization-closure-qe8dk`; correct source-version stamping: `bd-xho6o`. |
| Schedule within real fleet capacity | Live daemon selection, queue, slots and pressure state work. | At the captured observation 7/13 configured workers were critical, 6 warning; zero normal. Availability cannot be inferred from CPU slots alone. Existing pressure/staging/benchmark tasks remain operationally important. |
| Recover surviving jobs after daemon loss | Planned-restart barrier and durable client identity exist; live recovery is incomplete. | History reload forgets active/queued jobs; unknown heartbeats are ignored. Reopened `bd-session-history-remediation-ocv9i.10.3`. |
| Report truthful outcome and observability | Status, Prometheus and diagnostics have production consumers. | Test/signal exits are incorrectly inferred to prove successful compilation (`bd-88fpl`). Daemon OTel initializer remains a stub; library exporter/layer not installed (`remote_compilation_helper-62u24.17`). Both reopened. |
| Meet original hook/selection/pipeline budgets | Classifier microbenchmarks and partial tests exist. | SSH connect timing without assertions is not selection timing; full pipeline budget coverage missing. Reopened `bd-1nhd`; retain full-pipeline child `bd-1t3v` scope. |
| Support native platform lifecycle | Linux path is strongest; macOS release exists and startup fixes are present on main. | Native launchd and baseline-red tests remain open (`bd-mhv3x`, `remote_compilation_helper-qqa0y`). RABS D013/D021 macOS isolation and Windows transport tasks remain incomplete. |
| Boot the Asupersync RABS spine | Real runtime and edge/coord/janitor mounting exist. Historical no-process claim is obsolete. | Running processes alone do not prove the entire Phase S contract. |
| Run authenticated, resumable worker sessions | A canonical-execution TCP prototype works against a test coordinator. | Fixed token and raw newline TCP are not authenticated ATP. Reopened S5 `bd-085cm`; retain J/K transport and execution scope. |
| Serve automatic Cargo dependency hits | Operator `serve` reaches materialization; wrapper consult remains shadow and then always execs rustc. | `bd-14t4j` then `bd-k52xe`, with real action identity, completion/publication and full output coverage. Shadow keys are intentionally incomplete and must never authorize reuse. |
| Enforce trust and zero-divergence serving | Serving gates and sampling/quarantine libraries exist. | Sampling/demotion not wired into live serving; unresolved quarantine can be lifted by reevaluation. `bd-okthi`, `bd-rhdef`, H012 and trust/authority tasks. |
| Deliver multi-agent speedup and advanced cached classes | Scheduler, CAS, materialization and action libraries are substantial. | B009, W2 gates and open K–Q/T milestones cover actual throughput, workspace/build-script/test/link reuse, snapshots and speculation. No supported 3x or >90% served claim yet. |
| Ship and sustain RABS on the fleet | Service/doctor/source-build/prototype deployment pieces exist. | Reopened S7 `bd-n8qt3` for released install path and S8 `bd-rb754` for actual 24-hour soak/continuous-week exit evidence. Compressed stress is not elapsed production soak. |

### Bridge: close the user-visible paths first

1. **Conventional correctness and capacity.** Finish existing coherent-source,
   dispatcher interception and artifact tasks; implement daemon crash recovery
   before trusting restart-resumed admission. Recovery must preserve uncertain
   ownership and never rerun a possibly completed command. Use durable
   wrapper/build/worker identities, not PID-only reconstruction. Test overlapping
   builds, crash during execution and retrieval, duplicate heartbeats/releases,
   stale identities, exact artifacts and no leaked or double-admitted slots.
2. **Truthful decisions and measurement.** Fix build outcome classification;
   keep raw exit, known compile/test phase and unknown state distinct. Complete
   the original performance suite using actual hook processes, actual selection
   and paired worker-direct/RCH workloads. Include failures, cold/warm caches,
   artifact parity, network cost and streaming latency. Do not weaken the 15%
   requirement to make small-build results green. Wire the existing metrics
   layer/exporter into the actual daemon and verify a real collector receives
   the promised metrics/traces/logs with bounded failure and shutdown flush.
3. **Repair the actual RABS worker/coordinator path.** Complete S5 authenticated
   ATP control/output transport, real enrollment/incarnation fencing and
   coordinator-only publication authority, still refusing commits until Phase
   1 as S5 requires. Run sandbox acceptance through the actual
   daemon and worker, including reconnect, restart and malformed-peer cases.
   Finish S7 provisioning and the real S8 shadow/chaos/soak acceptance.
4. **Deliver one sound automatic served class.** Use immutable registry/git
   dependency actions first. Connect real input descriptors and completed
   compiler outputs to coordinator scheduling/publication and the existing
   materializer. Never promote the shadow upper-bound projection into an
   authoritative key. Integrate sampling/quarantine and complete output/path/
   freshness checks before permitting the wrapper to skip rustc. Demonstrate
   two worktrees: first execution publishes, second hit actually avoids compiler
   execution, outputs match, and input changes miss. Revoked or partial results
   cannot be counted as successful hits. Fallback is allowed only before the
   delivery frontier with remote write rights revoked; partial installation or
   a lost acknowledgment requires safe recovery or refusal, never a compiler
   racing late remote writes. `bd-k52xe` now also depends on `bd-okthi` and
   `bd-rhdef`, retaining its materialization prerequisite.
5. **Expand only on measured delivery.** Apply the same live integration and
   differential proof to fleet singleflight/jobserver, workspace actions,
   build scripts, tests, links and snapshots. Keep original feature scope;
   defer default-on speculation/frontier work behind demonstrated correctness
   and positive value. Use the existing B/W2/T corpus and gates, not another
   reporting framework. Qualify native platforms and publish artifacts from
   their exact tested revisions before treating main-only fixes as shipped.

### Coverage corrections and verification limits

Initial authoritative tracker count: 2,067 total; 1,860 closed, 185 open,
20 in progress, two deferred. This is bookkeeping, not percent vision
delivery. Seven original beads were reopened above; no duplicate gap epics
were needed. Existing open work covers the other identified gaps, provided
closure means full original live acceptance rather than another library slice.

The assessment used complete primary README/AGENTS reads, full original and
RABS plan reads across independent reviewers, production call-site inspection,
current read-only CLI/status/installation observations, release archive listing,
Beads history and explicit `bv --db .beads/issues.jsonl` graph validation.
Do not confuse archived plans, fixtures, component tests or agreement between
reviewers with independent runtime proof.

Retained same-source verification from the preceding work includes remote
workspace check/strict Clippy and 14 focused retrieval tests; actual SSH quiet
and streaming artifact returns took 39.351s and 39.249s where the installed
baseline failed at 30s. No-op retrieval returned zero files successfully and
remote/local executable hashes matched. Those are correctness results under
deliberate throttling, not general speedup benchmarks. This assessment did not
rerun the entire workspace, crash the shared daemon, complete native macOS
qualification, or execute a production-duration RABS soak.

The detailed implementation and negative-test TODOs are embedded in each
reopened original bead. Review passes checked vision coverage, production
wiring, counterexamples, original acceptance, dependencies and shipped/main
separation. The historical plan follows as the retained target, not a current
completion report.

## Historical bridge baseline — August 10, 2026

> Companion to `COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md`.
> That document is the vision; THIS one is the gap-closure execution plan
> from the 2026-08-10 reality check. Finding: 261/513 beads closed, the
> M1 keystone live-proven on the fleet, ~92K LOC of tested domain logic —
> and zero end-to-end capability, because no process boots RABS. The
> dominant gap is the SPINE. This plan closes every identified gap, spine
> first, then converts each library into delivered capability one served
> class at a time, with §6 targets wired as enforcing gates the moment
> each becomes measurable. Revised in place; never forked.

## Governing principles

1. **Spine before flesh.** No new pure-library modules whose consumer
   process doesn't exist. The walking skeleton lands first; everything
   after lands INSIDE it.
2. **Shadow before authority.** Every serving class runs in shadow
   (observe + would-have-hit + divergence-compare against real local
   execution) on real production traffic before serving a byte. The
   0-divergence sentinel is live from the first shadow day.
3. **Refuse, never fake.** Skeleton stubs are typed refusals with reason
   codes, not mocks that pretend success.
4. **Pay the re-integration tax explicitly.** Every epic closed at
   library fidelity gets a named live-integration bead re-verifying its
   original acceptance UNDER THE RUNNING SPINE. Library-done + live-done
   together are the only real "done".
5. **Gates land with capabilities.** Each §6 target gets an enforcing
   gate in the same phase that makes it measurable. A gate that cannot
   yet run is listed PENDING with its unlock phase — never silently
   absent.
6. **T-epic runs vertical.** Every phase exits only with its own
   fuzz/chaos/soak slice green; the proof program is a lane, not a
   finale.
7. **One mechanism, no drift.** Wherever a live path exists (D003 argv
   builder, D024 leases, D031 arbiter, B001 recorder), the spine mounts
   THAT module — a spine that reimplements a proven library is a defect.

---

## Phase S — The Walking Skeleton

Everything else in this plan is blocked behind S. Internal order:
S1‖S2‖S5 in parallel → S3 → S4 → S6 → S7 → S8. Estimated grain: 8 beads,
each 0.5–2 sessions.

### S1. `rabsd` binary + real Asupersync runtime island (THE M2 keystone)

`rabsd/src/main.rs`. Work items, in order:

1. **Runtime boot**: instantiate the actual `asupersync` runtime (the
   pinned rev is already a dependency with a curated feature profile —
   bead A004 — and ZERO call sites today). Root region = daemon
   lifetime; child regions per plan §12: `edge`, `coord`, `telemetry`,
   `janitor`. Map the existing `rabs_asupersync::region_tree` MODEL onto
   real regions: the model becomes the introspection/assertion layer
   over the live tree (the model is the spec; the runtime is the
   implementation; a divergence between them is a boot-time panic).
2. **Obligation-clean shutdown**: SIGTERM → region-cancel cascade →
   every obligation in `rabs_asupersync::obligations` either fulfilled
   or explicitly abandoned-with-reason in the shutdown receipt. Kill -9
   recovery: next boot replays the crashpack (existing module) and
   reports orphaned state.
3. **Config**: reuse RCH's config precedence chain; `[rabs]` section in
   the existing config.toml; `RABS_*` env overrides; refuse-on-unknown-
   key (config drift = typed error, not silent ignore).
4. **T053 logging from process birth**: every region gets a trace ID at
   spawn; the daemon's own lifecycle emits the standard's records.

Acceptance: (a) `rabsd --version/--help/--check-config` under 10ms;
(b) boot-to-ready and SIGTERM-to-exit each under 100ms on csd and hz2;
(c) shutdown receipt shows zero unaccounted obligations across 100
boot/kill cycles (scripted); (d) kill -9 mid-work → next boot crashpack
names the orphaned region; (e) model-vs-runtime region-tree assertion
active in debug builds.

### S2. Tiny wrapper binary `rabs-wrap` (real RUSTC_WRAPPER)

New minimal crate (A021's split-profile work applies: `opt-level="z"`,
LTO, panic=abort, stripped). Decision path per invocation:

1. argv[1..] classification (rustc vs probe — reuse the D019/C009
   parser knowledge: `-vV`/`___` probes always pass through instantly);
2. breaker-state file read → `wrapper_breaker::decide` (existing);
3. Closed-breaker path: UDS connect with the C-epic connect budget →
   C001 handshake (existing schema) → send B001-shaped invocation
   summary → receive decision (shadow mode: always `PassThrough`);
4. exec the real rustc, preserving EVERYTHING (exit code, signals,
   stdio streaming — no buffering, C007);
5. breaker-state update via `on_outcome` (existing).

Acceptance: (a) C010 overhead gate RE-RUN measuring THIS binary
end-to-end against a live rabsd — replaces the noop proxy; p95 < 10ms
enforced release-profile on csd and hz2, recorded beside the existing
numbers; (b) C009 contract matrix re-run with `rabs-wrap` interposed on
stable/beta/nightly — byte-identical build results, fixtures unchanged;
(c) daemon-dead test: rabsd stopped → wrapper passes through within the
breaker budget, breaker opens after the configured failures, probe
cadence honored (existing state machine, now live); (d) `#![forbid
(unsafe_code)]`, release binary < 2 MiB.

### S3. UDS server in the edge region

Inside S1's `edge` region: listener at the configured socket path,
`socket_admission` (existing module) enforced per connection,
`version_negotiation` (existing) on every handshake, per-connection
child region so a hung connection cancels cleanly, T053 trace per
consult.

Acceptance: (a) 64-way concurrent wrapper storm: zero drops, zero
wedges, admission refusals typed; (b) malformed-frame fuzz (reuse
protocol fuzz corpus) against the LIVE socket — no panic, typed
refusals; (c) socket file permissions 0600; stale-socket takeover safe
(flock + liveness probe, not blind unlink).

### S4. Shadow decision plane (M0's "shadow-only" promise, delivered)

For every wrapper consult, in the edge region:

1. Reconstruct the invocation via the B001 recorder schema (same code
   path as the production corpus recorder — one schema, two consumers);
2. Compute the REAL action key through the Epic F pipeline;
3. Look up would-have-hit against the shadow index (starts empty;
   populated by shadow-observed completions — the F-epic discovery
   cycle live);
4. Emit a decision receipt (R-epic schema) with outcome
   `ShadowPassThrough{would_have_hit, reason}`;
5. Nightly (or on-demand) shadow report: hit-rate by action class,
   would-have-saved estimates against B015/B009 baselines, divergence
   candidates queued for B005 replay comparison.

Acceptance: (a) 24h of real multi-agent traffic on csd with the wrapper
installed for at least one project: zero build breakage, zero artifact
divergence on a 50-build checksum sample (built with vs without wrapper
interposed); (b) shadow report generated with per-class hit rates;
(c) added latency accounted: consult p95 within the C010 budget under
real load; (d) receipts complete: every consult has exactly one receipt
(count reconciliation vs the corpus recorder's NDJSON).

### S5. `rabs-wkr` skeleton: real ATP session + orchestrated canonical exec

1. Worker main: boot runtime (same S1 machinery, worker region layout);
   establish authenticated ATP session to the coordinator (integrate the
   real `asupersync`/ATP transport — first wire use of the J-epic
   schemas); heartbeat with capability + pressure report (reuse
   HostIsolationSupport probe + disk/load sampling);
2. Execution service: accept a `CanonicalExecRequest` (namespace spec +
   argv, J-epic schema), run it through the PROVEN rabs-sandbox
   launcher, stream stdout/stderr/exit back, offer outputs as
   prepared-result metadata (H-epic pin schema) — coordinator refuses
   commits until Phase 1 (typed refusal, exercised in tests).

Acceptance: (a) session csd↔hz2 over ATP with capability visible in
`rabsd` status output; (b) THE ORCHESTRATION PROOF: the D003/D005
acceptance suite executed remotely via the session — same assertions
that were hand-SSH'd during Epic D, now flowing through the real
control plane; (c) session survives network flap (ATP resume) and
worker restart (session re-establish + capability re-report);
(d) worker never sees a commit API (compile-time: the worker crate
imports no commit types — R50 structurally).

### S6. Coordinator role boots in-process

The `coord` region gets its loop: mount D024 `TargetLeaseRegistry`,
D031 `DestinationArbiter`, and a singleflight table keyed by action key.
Edge consults route through coord in-process (plan §10: one binary,
authority split structural).

Acceptance: (a) two concurrent shadow consults for one action key →
receipts show one leader + one follower; (b) lease/arbiter state
inspectable via `rabsd status --coord`; (c) coord region restart (fault
injection) does not take down edge consults (typed degraded mode,
breaker semantics per C-epic).

### S7. Packaging + fleet provisioning (the NO_BEAD gap, closed)

Release builds of `rabs-wrap`/`rabsd`/`rabs-wkr` in CI; install.sh
`--with-rabs` flag; `rch fleet deploy`-pattern rollout for rabs-wkr to
bwrap-capable workers (capability-gated: refuses non-bwrap hosts with
the reason); launchd (csd) / systemd (workers) units; `rabsd doctor`
covering socket, breaker file, worker sessions, CAS dir.

Acceptance: one-command deploy to hz2 + one vmi from clean state;
doctor green; uninstall leaves no live hooks (breaker file quiesced so
wrappers pass through permanently).

### S8. Spine chaos slice (T-lane for Phase S)

Fault-injection suite: kill each process at randomized points mid-
consult/mid-exec (seeded, T053-logged); assert fail-open invariants —
no wedged wrapper > budget, no lost receipt without a crashpack entry,
breaker state machine transitions exactly per the C-epic model under
real faults. Soak: 24h shadow mode under production agent load with
zero unexplained receipt gaps.

---

## Phase 1 — First served class: registry/git dep compiles (M4)

Smallest real value, largest denominator, lowest risk: registry/git dep
compiles are immutable-input, path-canonical (PROVEN), and dominate
cold/branch-switch builds. Ladder within the phase:

1. **Live CAS**: mount rabs-cas as the on-disk store under rabsd
   (re-integration bead: the library's atomic-publication acceptance
   re-run through daemon crash-kill cycles); quota + janitor region.
2. **Worker dep-compile execution**: coordinator plans the canonical
   namespace for a registry unit (D005 mounts + D006 mappings — proven),
   worker executes, harvests via K-epic beads, offers; coordinator
   commits under H-epic pins (the library machinery's first live
   commits).
3. **Edge materialization**: D009 dep-info derivation + D010 mtime
   choreography + D028 byte-correct derivation + D031 arbiter + D025
   replacement — every one library-proven, every one getting its live
   bead here.
4. **Serving ladder per class, with PRINCIPLED ratcheting**: shadow →
   serve-with-100%-divergence-sampling → staged reduction governed by a
   sequential probability ratio test (SPRT), not vibes: treat each
   sampled serve as a Bernoulli trial with H0 "divergence rate ≤ 1e-6"
   vs H1 "≥ 1e-4"; the sampling rate may step down (100% → 25% → 5% →
   1% floor) only when the accumulated log-likelihood ratio crosses the
   accept-H0 boundary at α=β=1e-3, and ANY observed divergence resets
   the class to 100% + quarantine review. This gives every ratchet step
   an explicit, auditable risk bound recorded in its receipt — the
   decision to trust is itself evidence-bearing. The floor never
   reaches 0.
5. **Divergence sentinel**: served result vs real local execution;
   ANY divergence = class-wide automatic demotion to shadow + incident
   receipt (H-epic quarantine machinery live) + the divergent pair
   preserved whole as a minimization corpus entry (T012 feedstock).

Gates landing in this phase (§6): local small-artifact hit < 50ms +
unavoidable fs cost; miss overhead < 2% on admitted actions; served-
result divergence = 0. All measured on the replay corpus + live sample,
stored beside B015/B009 baselines.

Milestone acceptance (M4): the two-worktree demo — worktree B's real
`cargo build` receives its registry deps SERVED from worktree A's
execution, wall-clock delta recorded honestly (including all overhead),
divergence 0 over ≥1000 served units, `rch why` explains every serve
from real receipts.

## Phase 2 — Authority, fleet, data plane (M6–M8)

- Coordinator authoritative commit machinery live (I5/I10; workers
  offer, never commit — R50 now enforced on the wire, tested by a
  malicious-worker fixture attempting a commit frame → typed protocol
  violation + session termination).
- ATP object data plane: chunked, resumable, digest-verified CAS
  transfer (J/K); cross-worker singleflight on ≥3 workers; hedged
  fetches for tail control.
- Scheduler + jobserver (Epic I) live: root-permit broker under real
  15-agent storms; the storm harness (T) built and baselined against
  current-RCH (completing B009's remaining arm as a side effect).
- Continuous convergence probe: D019's cross-machine digest equality as
  a scheduled fleet health check (a failing host is evidence of drift —
  auto-quarantine from serving, H-epic).

## Phase 3 — Whole-command + workspace plane (M9–M10)

- Whole-command canonical remote execution over ATP replaces the
  current-RCH SSH path for RABS-enrolled projects; D024 leases and D018
  snapshots live per command; D032 lineage sealing per resolution.
- Workspace-member rustc actions served (Epic M): M002 canonical
  snapshots + observed-input recipes; pipelined rmeta (early-metadata
  streaming from workers).
- Gate: median agent edit/check/test loop ≥3× and p90 ≥2× on the replay
  corpus — the headline numbers, measured honestly with the corpus
  flywheel.

## Phase 4 — The long tail (M11–M14)

Build-script run cache (Epic N — 0% today; D025 semantics live +
E-epic hermeticity classes), test-result cache (O live beads), link
acceleration (L), incremental snapshots/time travel (P, evidence-gated
per plan), speculation/prewarm (Q) fed by the edit-watcher. Each class
climbs the same serving ladder with its own T-lane slice.

## Phase 5 — Ops, advise, frontier (M15–M16)

`rch advise` + fragmentation analyzer, Epic N diagnostics surface,
R-epic ops polish, S-epic macOS lanes (D013/D021 land here where VM
infrastructure exists), and the evidence-gated frontier review: every
§6 gate green or explicitly waived with evidence.

---

## Cross-cutting workstreams

- **W1 Re-integration ledger.** Auto-rule: when a phase mounts a
  library-closed module, a live bead re-runs its ORIGINAL acceptance
  under the spine. Initial ledger: rabs-cas atomic publication (Ph1),
  H-epic pins/quarantine (Ph1/2), F-epic key pipeline (S4), C-epic
  breaker/handshake (S2/S3), I-epic broker (Ph2), D024/D031 (S6),
  D009/D010/D025/D028 (Ph1), R-epic receipts (S4).
- **W2 Gate ledger.** §6 table → enforcing gates: wrapper p95 (LIVE
  since C010, re-scoped in S2); hit latency + miss overhead + divergence
  (Ph1); storm throughput (Ph2); agent-loop ratios + branch ping-pong
  (Ph3); cold wide workspace (Ph2/3); served-fraction telemetry (Ph3+).
  Ledger doc lists status: ENFORCING / PENDING(phase) — never absent.
- **W3 T-epic verticalization.** The 44 open T-beads get phase labels;
  each phase's exit criteria include its T-slice. E023/T018 (Epic D fuzz
  debt) lands in Phase S/1 since its subject is already live.
- **W4 Honesty instrumentation.** T053 records + decision receipts wired
  through every process from birth; `rch why` answers from real receipts
  starting in shadow mode; refusal reason codes stable and documented.
- **W5 Corpus flywheel.** B001 production recorder keeps feeding replay;
  every phase's claims measured against the corpus next to B015/B009
  baselines (sccache cached cold build: 54.5s workspace / 32.9s
  asupersync — the numbers to beat are on record).

## The asupersync integration contract (S1/S5 exactness)

The runtime island is not "use a runtime somewhere" — it is a specific
contract, and naming it now prevents S1 from drifting into a Tokio-shaped
port:

- **Regions own lifetimes**: every daemon subsystem is a region whose
  drop cancels its children; there are no detached tasks anywhere (the
  no-orphans claim R90 rests on this + cgroup containment on workers).
- **Cx is the only capability channel**: spawn/timer/IO capabilities
  flow through the context parameter; a module that wants IO declares it
  in its signature. This is what makes S8's fault injection tractable —
  a lab Cx swaps in deterministic time and faulty IO without cfg tricks.
- **Obligations are typed completions**: the `rabs_asupersync::
  obligations` model maps 1:1 onto reserve/commit/abort of real
  completion tokens; the shutdown receipt is generated FROM the
  runtime's own accounting, and the model layer asserts equivalence in
  debug builds (spec-vs-implementation, mechanically held).
- **Upstream gap protocol**: any missing asupersync API discovered
  during S1/S5 becomes an issue in the asupersync repo + a pinned-rev
  bump bead here (A010's upgrade bot lane) — never a local fork, never
  a vendored patch.

## Risk register with kill-criteria

| Risk | Phase | Tripwire | Response |
|---|---|---|---|
| Asupersync integration reveals blocking upstream gaps | S1/S5 | any S1 acceptance unreachable without upstream change | pause S-work on that item only; file upstream; continue parallel S items (S is deliberately parallel) |
| Wrapper overhead regresses with a real daemon behind it | S2 | re-scoped C010 gate > 10ms p95 | breaker default flips to pass-through-always until fixed; shadow data still collected out-of-band via B001 recorder |
| Shadow mode perturbs production builds at all | S4 | any checksum mismatch in the 50-build sample | wrapper uninstalled by default; S4 acceptance blocks S6+ |
| Divergence > 0 in Phase 1 | Ph1 | sentinel fires | class demoted automatically; M4 gate blocked; divergent pair minimized (T012) before any re-promotion |
| Fleet too saturated for honest gates | any | gate variance > 30% run-to-run | gates run on a reserved quiet window (worker drained via existing rch drain), never on contended hosts; contended numbers recorded but marked non-gating |
| Re-integration tax exceeds estimates | Ph1+ | live bead reopens > 20% of a "closed" epic | reality-check re-run for that epic; its remaining closed beads get audit beads before further phases consume them |

## Definition of spine-complete (Phase S exit)

All eight S-acceptances green, PLUS: one continuous week of shadow mode
on csd with zero build perturbation and complete receipts; the
orchestrated D003/D005 proof green via ATP; `rabsd doctor` green on csd
+ hz2 + one vmi; C010/C009 gates re-scoped to the real binaries and
enforcing in CI. Only then does Phase 1 open.

## Sequencing and bead delta

S first (S1‖S2‖S5 → S3 → S4 → S6 → S7 → S8); Phase 1 after S; 2–5 follow
the existing milestone DAG. The 250 open beads map onto Phases 1–5 and
gain only sequencing. NET-NEW beads: 8 spine (S1–S8), ~8 W1 ledger,
~6 W2 gate ledger, 1 T-labeling task, plus milestone rewires (M2 ←
S1, M0-edge ← S3/S4). Everything else already exists in the graph.
