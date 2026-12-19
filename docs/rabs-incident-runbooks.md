# RABS Incident Runbooks (bead R008)

Machine-readable twin: `rabs-protocol/src/incident_bundle.rs` — both
`rabs-protocol` unit checks and the executable packaged-binary suite in
`rch/tests/r013_handbook_verification.rs` pin every incident class, required
Section 173 document, dispatched CLI entry point, and copy-parity invariant
against the compiled Rust binaries, so these runbooks cannot drift from live
dispatch. Each incident class has six facets: detection signal, automatic
containment, operator commands, evidence bundle, recovery path, and a
regression-test requirement (an incident is not closed until its regression
test exists).

## Installed Command Prerequisites & Dispatch Contract

Every operator command advertised in this handbook maps to a packaged Rust
entry point that is executed and verified in isolation (distinguishing
**read-only inspection**, **recommendations**, **offline maintenance requiring
daemon drain**, **state-mutating rollout/rollback controls**, **absent
evidence**, and **unsupported legacy commands**):

- **Packaged `rch` binary (`rch/src/main.rs`):**
  - `rch why action <KEY> [--cas-root <DIR>]` — read-only single-snapshot inspection of recorded action state (`--json` envelope + human output; never migrates, repairs, or authorizes serving).
  - `rch rabs action show <KEY> [--cas-root <DIR>]` — the same recorded action view under the RABS inspection commands.
  - `rch rabs operation show <OPERATION_ID> [--cas-root <DIR>] [--limit <1..=256>]` — read-only durable history for one daemon compiler or native-tool request, with exact action/object references and explicit unknowns.
  - `rch why miss --prior-key <PRIOR> --current-key <CURRENT> [--cas-root <DIR>]` and `rch why miss --prior <FILE> --current <FILE>` — read-only verified key-input diff (`--json` + human; `key_identity_only: true`).
  - `rch why refusal --outcome <first-seen|serving-blocked|trust-refused|materialization-unavailable>` — read-only index-level refusal code explanation (`--json` + human).
  - `rch why fragmentation [--cas-root <DIR>] [--limit <1..=4096>]` — read-only privacy-safe digest fragmentation ranking (`--json` + human).
  - `rch doctor --fleet [--json] [--fleet-manifest <PATH>] [--fleet-timeout-ms <MS>]` — read-only fleet schema/protocol compatibility doctor (exits `0` compatible, `1` partial probe failure, `2` incompatible).
  - `rch rabs doctor [--cas-root <DIR>] [--min-seq-lag <SEQS>]` — read-only stale-operation and stale-pin recommendations (never mutates store).
  - `rch rabs locate <OBJECT_KEY> [--cas-root <DIR>]` — read-only physical replica location and raw checksum check (`verified_raw`).
  - `rch rabs object stat <OBJECT_KEY> [--cas-root <DIR>] [--max-replicas <N>]` — read-only recorded size, replica counts, verification sequences and holds without opening payloads; zero replica details still returns complete counts.
  - `rch rabs object verify <OBJECT_KEY> [--cas-root <DIR>]` — bounded read-only checks of raw, packed and encoded replicas, with separate logical and representation verification outcomes; preserves quarantine and repair evidence.
  - `rch rabs quarantine list [--cas-root <DIR>] [--scope <location|logical-object|action-entry>]` and `rch rabs quarantine inspect <SCOPE> <SUBJECT> [--cas-root <DIR>]` — read-only quarantine inspection.
  - `rch rabs quarantine verify <location|logical-object> <SUBJECT> [--cas-root <DIR>]` and `rch rabs quarantine release <SCOPE> <SUBJECT> --receipt-id <ID> [--cas-root <DIR>]` — offline maintenance (drain owning `rabsd` first); issues incident-bound repair receipt and verifies bytes again before releasing hold.
  - `rch rabs verify [--cas-root <DIR>]` — offline CAS integrity scrub and verified-donor repair (drain owning `rabsd` first).
  - `rch rabs worker reconcile <WORKER> [--cas-root <DIR>]` — offline departed-worker session/location reconciliation with complete filesystem inventory precheck (drain owning `rabsd` first).
  - `rch rabs gc plan [--cas-root <DIR>]` / `rch rabs gc history [--cas-root <DIR>]` (read-only) and `rch rabs gc run [--cas-root <DIR>]` (offline maintenance).
  - `rch rabs inventory [--cas-root <DIR>] [--l2-root <DIR>] [--allow-namespace <NS>]` — read-only L1/L2 inventory with namespace existence-hiding.
  - `rch rabs telemetry [--cas-root <DIR>]` — read-only durable CAS telemetry snapshot.
  - `rch rabs release-verdict show [--cas-root <DIR>] [--build <ID>]` (read-only) and `rch rabs release-verdict record --corpus <NAME> --replayed <N> [--cas-root <DIR>]` (offline maintenance).
  - `rch rabs mode {show, set, resolve}` / `rch rabs canary {configure, evaluate, peer-ack}` / `rch rabs rollback` — versioned persisted rollout configuration (`rollout-config.v1.json`) and fail-closed one-command rollback requiring confirmed in-flight drain.
- **Standalone packaged native RABS binaries (installed via `rabs-install`; legacy `scripts/cargo-rabs` scripted launcher is retired):**
  - `rabsd --coord-status` — read-only live daemon status probe over `RABS_SOCKET_PATH`.
  - `rabs-replay {inspect, replay, pair, gate}` — standalone corpus inspection, paired stock-vs-RABS replay, and release-gate harness.
  - Nine-tool native bundle (`rabs-install`): `cargo-rabs`, `rabs-cargo`, `rabs-wrap`, `rabsd`, `rabs-wkr`, `rabs-cargo-root`, `rabs-delivery-cas`, `rabs-recover`, `rabs-install`.
  - Nextest prerequisite (`rabs-cargo --local|--remote|--worker -- nextest run ...`): the captured toolchain must contain an ordinary executable `bin/cargo-nextest` alongside `bin/cargo`.
- **Explicitly Unsupported / Not Dispatched Legacy Command Names (fail closed with non-zero CLI parse error):**
  - `rch inspect action`, `rch inspect object`, `rch inspect operation`, `rch inspect worker`, `rch inspect cache` — **UNSUPPORTED**; use `rch rabs action show`, `rch rabs operation show`, `rch rabs object stat`/`verify`, `rch rabs locate`/`quarantine`, `rch rabs doctor`/`worker reconcile`, `rch doctor --fleet`, and `rch rabs gc plan`/`inventory`/`telemetry`.
  - `rch why crate`, `rch why rebuild`, `rch why worker`, `rch why volatile`, `rch why slow` — **UNSUPPORTED**; use `rch why {action, miss, refusal, fragmentation}`, `rch rabs doctor`, `rabsd --coord-status`, and `rabs-replay pair`.
  - `rch rabs status`, `rch rabs replay`, `rch rabs shadow-report`, `rch rabs object locate`, `rch rabs cache`, `rch rabs advise`, `rch rabs benchmark`, `rch rabs protocol` — **UNSUPPORTED**; use `rabsd --coord-status`, `rabs-replay`, `rch rabs {action show, operation show, object stat, object verify}`, `rch rabs {telemetry, doctor, locate, verify, quarantine, gc, inventory, worker, mode, canary, rollback, release-verdict}`, and `rch doctor --fleet`.

**Check the exit status before acting on a daemon reply**

Live `rabsd` status, speculation, prewarm and incident commands exit 0 after
delivering a matching JSON reply. Check `available` on coordinator status and
`default_on_permitted` on speculation decisions. Either can legitimately be
false. A daemon refusal returns one JSON line on stdout and exits 1.

An incomplete, incompatible or unrelated reply also exits 1, with a diagnostic
on stderr. If a connection breaks or stdout fails, the daemon may already have
recorded the change. The client never resubmits it automatically. Check
`rabsd --incident-bundle <id> --namespace <ns>` for the event before submitting
it again. If the daemon has stopped, add `--offline` to read the same journal.

Use ordinary files for `RABS_CONFIG` and request JSON. Symlinks to ordinary
files work. Named pipes and devices such as `/dev/null` are rejected. For
an intentionally empty configuration, use an empty regular file.

**Read recorded action state**

Both action command forms read the daemon's existing metadata directly through
the same inspection path:

```sh
rch why action <64-hex-action-key> --cas-root /path/to/rabs-state/cas
rch --json why action <action-key> --cas-root /path/to/rabs-state/cas
rch --json rabs action show <action-key> --cas-root /path/to/rabs-state/cas
```

Keys may also use the full `rabs.action-key.sha256.v1:<64-hex>` form. Without
`--cas-root`, lookup uses `RABS_STATE_DIR/cas`, then
`~/.cache/rch/rabs-state/cas`. The database must already exist and have a
supported schema (25, 26, or 27). Inspection opens it read-only and does not
initialize or migrate it. All report sections come from one snapshot, including
live WAL data while the coordinator is writing.

| Observation code | Meaning in the inspected tables |
| --- | --- |
| `no-recorded-action` | No action-specific record was found; this does not establish a first-ever request. |
| `no-recorded-publication` | Metadata exists, but no committed result was recorded. |
| `recorded-serving-blocker` | A publication exists with a recorded restriction, quarantine reference, or unresolved divergence. |
| `publication-recorded` | A publication exists; this is not a current cache-hit authorization. |

The report preserves the committed descriptor, manifest, result kind, winning
attempt/generation and recorded worker even when serving is blocked. It shows
the latest versioned live trust evaluation separately from any legacy trust
row, plus recorded serving validity, runtime class and quarantine references.
Each component/quarantine list is bounded and reports truncation. Missing key
component digests remain explicitly unrecorded; the command does not invent
miss causes or scheduler-selection explanations.

Newly admitted daemon actions persist all twelve component digests, the key
and projection epochs, the canonical numeric action class, and their
descriptor-derived runtime class under the active coordinator authority in
one transaction. Repeating an identical admission preserves the
record; conflicting retained evidence refuses admission instead of replacing
it. Matching historical partial records can be completed on a new admission.
Requests refused by availability, pressure, capacity or authority checks do
not add component records. Historical actions that are never admitted again
may still have no component evidence or key header. Schema 25 has no header
table and reports `breakdown_header: null`; schemas 26 and 27 also preserve
missing historical headers until a matching descriptor is admitted again.
Runtime serving classes are never substituted for canonical numeric action
classes.

`serving_authorization_evaluated` is always `false`: a stored `servable` value
does not evaluate the coordinator's current authority, clock epoch, requested
trust tier or class-wide gates. Successful inspection does not repair,
un-quarantine, run a compiler, or start a service.

**Read one daemon request's recorded history**

Use the exact `operation_id` returned by the daemon's compiler or native-tool
edge response:

```sh
rch rabs operation show OPERATION_ID --cas-root /path/to/rabs-state/cas
rch --json rabs operation show OPERATION_ID --cas-root /path/to/rabs-state/cas --limit 64
```

An operation ID identifies one daemon request. A Cargo build can issue many
such requests; the report leaves `build_id`, worker identity and other lineage
unset when the producer did not observe them. It never associates requests by
matching command text or selecting a recently published action. Recorded
admission, decision and terminal events survive daemon restart and carry only
bounded identities, reason/outcome codes and explicitly observed timing or
delivery facts. Raw commands, environment values and workspace paths are not
part of these events.

History recording is best effort, so a request can have partial history or no
retained events. `observed: false` and absent phases leave execution unknown.
A hit decision alone does not establish successful materialization or compiler
skip; those fields remain `null` until the edge records the corresponding
fact. Optional facts that were not observed remain `null` in JSON.

The default window contains the earliest 64 events; `--limit` accepts 1 through
256. `total_events` counts all retained events for that exact ID and
`events_truncated` reports omitted rows. `current_actions` and `current_objects`
contain only exact references found in the returned event window, with their
own totals and truncation flags. They show current action state and current
manifest locations or direct child links in the same read snapshot. Those
current records do not prove historical delivery or current serving authority;
`serving_authorization_evaluated` remains `false`.

The selected CAS must already exist. Lookup never migrates it, reconstructs
missing history, starts execution, or repairs objects. Supported older stores
and requests without versioned receipts remain explicitly unknown. Unsupported
database schemas and unrecognized receipt versions return an error.

**Read object metadata before checking replicas**

```sh
rch rabs object stat OBJECT_KEY --cas-root /path/to/rabs-state/cas
rch --json rabs object stat OBJECT_KEY --cas-root /path/to/rabs-state/cas --max-replicas 0
```

Use a complete `rabs.object.sha256.v1:<64-lowercase-hex>` object key. Stat reports
recorded logical size, total/durable/quarantined replica counts, logical-object
holds and bounded replica details. `--max-replicas 0` omits details while
preserving the complete recorded counts. An unknown object has
`known_object: false` and `logical_size: null`; a recorded empty object has size
zero. Each listed `verified_seq` is retained verification metadata.

Stat has `metadata_only: true`: it does not open or hash payloads, and recorded
durability or verification does not prove that bytes still exist. Use
`rch rabs object verify OBJECT_KEY --cas-root CAS` for bounded observations of
the current replicas. Both commands preserve quarantine and leave serving
authorization to the coordinator.

**Compare recorded action keys**

To identify which key inputs changed between two explicitly selected actions:

```sh
rch why miss --prior-key PRIOR --current-key CURRENT --cas-root /path/to/rabs-state/cas
rch --json why miss --prior-key PRIOR --current-key CURRENT --cas-root /path/to/rabs-state/cas
```

Both records come from one read-only snapshot. Each needs its recorded key
header and all twelve component digests. The command recomputes each key using
the live admission encoder and verifies that it matches the requested identity
before reporting causes. Reports include stable reason codes and exact changed
header or digest values in canonical order. Equal identities report `identical`
with `key_identity_only: true`; current serving permission still requires the
coordinator.

The JSON envelope's data identifies `comparison_basis: "explicit-key-pair"`,
`lookup_decision_evaluated: false`, and `serving_authorization_evaluated: false`.
An explicitly supplied prior key does not establish which candidate a past
request actually considered. If either historical record lacks a header or
component, `status` is `incomplete-key-provenance`, `comparison` is `null`, and
`unavailable` identifies the missing evidence. Corrupt digests, unknown or
extra components, truncation, and keys that fail recomputation are errors.

The file-input form remains available:

```sh
rch why miss --prior prior.json --current current.json
```

Each file is limited to one MiB and must contain a complete, correctly keyed
breakdown. Component order in JSON may vary; canonical names remain exact and
unique. Digests require exactly 64 hexadecimal digits, and `final_key.domain`
must be `rabs.action-key.sha256.v1`. Unknown fields, including an asserted
alternative digest algorithm, are refused. One file may be `-` for stdin;
the two input modes cannot be mixed.

## incorrect-result-divergence

- **Detect:** F022/J016 differential mismatch, or a same-key
  candidate classifying `SemanticDivergence` (A018).
- **Contain:** automatic — quarantine the ACTION key; serving for it
  stops fleet-wide; both candidates preserved.
- **Operate:** `rch why action KEY --cas-root CAS` (read-only);
  `rch rabs quarantine list --scope action-entry --cas-root CAS` and
  `rch rabs quarantine inspect action-entry KEY --cas-root CAS` (read-only);
  `rch rabs rollback --reason "divergence"` if a canary cohort triggered it.
- **Evidence:** both canonical manifests, both attempt evidence
  bundles, the key breakdown, the projection decision.
- **Recover:** root-cause the unsound key component; ship the key
  fix; epoch-bump if the fix changes key semantics; drain owning `rabsd` and
  release only after verified repair receipt.
- **Regression:** a fixture reproducing the divergence must land
  red-then-green with the fix.

## object-corruption

- **Detect:** digest mismatch on read/verify (F024 hit verification),
  or the T044 collision quarantine firing.
- **Contain:** automatic — the object is quarantined (never served);
  peers re-fetch from source.
- **Operate:** `rch rabs object stat OBJECT_KEY --cas-root CAS` (read-only
  recorded size, replica counts and holds);
  `rch rabs locate OBJECT_KEY --cas-root CAS` (read-only raw
  digest verification); `rch rabs object verify OBJECT_KEY --cas-root CAS`
  (bounded read-only raw/pack logical and encoded representation checks);
  `rch rabs quarantine list --cas-root CAS` (read-only);
  after draining `rabsd`, run `rch rabs verify --cas-root CAS`, restore trusted
  bytes, then run `rch rabs quarantine verify location PATH --cas-root CAS` and
  `rch rabs quarantine release location PATH --receipt-id ID --cas-root CAS`.
- **Evidence:** the stored bytes (quarantined copy), expected digest,
  observed digest, storage-path metadata.
- **Recover:** re-ingest or restore verified raw bytes from an authoritative
  source; prove bytes match via `rch rabs quarantine verify` and `release`;
  confirm `rch rabs quarantine list` returns empty and `rch rabs locate`
  reports `verified_raw: true` before resuming service.
- **Regression:** corruption-injection fixture over the read path.

## publication-fence-violation

- **Detect:** a publication attempt with a stale boot generation /
  incarnation (F029) or after an F031 tombstone.
- **Contain:** automatic — the publication refuses (fenced); the
  worker's lease is not renewed.
- **Operate:** `rch rabs doctor --cas-root CAS` (read-only stale-op/pin
  recommendations); `rch rabs telemetry --cas-root CAS` (read-only counts);
  after draining `rabsd`, run `rch rabs worker reconcile WORKER --cas-root CAS`
  to end departed sessions and repair drifted metadata.
- **Evidence:** the fencing tokens (expected vs presented), the
  publication record, the worker identity row.
- **Recover:** reconcile the departed worker incarnation offline; the worker
  re-registers with a fresh incarnation; no data repair needed when the fence
  held.
- **Regression:** the F029/F031 fence suites already gate; add the
  new ordering if the violation found a hole.

## orphan-process-or-resource

- **Detect:** G002 obligation leak report / G015 dashboard; worker
  reap sweep finds unowned process groups or temp dirs.
- **Contain:** automatic — kill the process group; reap the temp
  tree under the crash-cleanup policy.
- **Operate:** `rch rabs doctor --cas-root CAS` (read-only stale-operation
  check); `rabsd --coord-status` (read-only live daemon status); after draining
  `rabsd`, run `rch rabs worker reconcile WORKER --cas-root CAS` and inspect the
  offline maintenance receipt and orphan report.
- **Evidence:** the G011 crash scene, obligation table snapshot,
  process/resource inventory.
- **Recover:** verify the reap and post-reconcile `rch rabs doctor`; if
  obligations leaked, the G-series supervision bug is the incident, not the
  orphan.
- **Regression:** a cancellation-at-that-await fixture (G012 lab).

## protocol-compatibility-failure

- **Detect:** J002 negotiation refusals spiking, or the R009 doctor
  flagging skew.
- **Contain:** automatic — refused sessions stay refused (fail
  closed); no downgrade.
- **Operate:** `rch doctor --fleet` (read-only; supports `--json`,
  `--fleet-manifest <PATH>`, `--fleet-timeout-ms <MS>`; exits `0` healthy, `1`
  partial failure, `2` incompatible); stale-pin checks remain on
  `rch rabs doctor --cas-root CAS`; follow its remediation lines.
- **Evidence:** both hellos, the doctor report, deploy timeline.
- **Recover:** upgrade the older side per the doctor; verify return to normal
  with a fresh `rch doctor --fleet` exit `0` run.
- **Regression:** T009 upgrade-matrix case for the failing pair.

## worker-identity-mismatch

- **Detect:** S001 identity store mismatch: presented identity does
  not match the pinned worker key.
- **Contain:** automatic — the connection refuses; the worker is
  excluded from scheduling (I008 hard exclusion).
- **Operate:** `rch doctor --fleet` (read-only peer compatibility and identity
  probe); `rch workers list` (configured fleet inventory); after draining
  `rabsd`, run `rch rabs worker reconcile WORKER --cas-root CAS` to fence any
  stale sessions for the excluded worker.
- **Evidence:** presented vs pinned identity, rotation history,
  connection metadata.
- **Recover:** if legitimate rotation: re-pin through the S001
  rotation path. If not: treat as compromise; rotate fleet secrets.
- **Regression:** identity-mismatch fixture on the handshake path.

## secret-exposure

- **Detect:** S007 nonshareable classification firing on an artifact
  that already left the box, or plaintext found in a
  transcript/receipt audit.
- **Contain:** automatic — the artifact's namespace is marked
  nonshareable and pulled from serving; the S003 tokens for the
  affected slot are revoked immediately.
- **Operate:** rotate the exposed secret at its source FIRST; then inspect
  exposure paths read-only with `rch rabs locate OBJECT_KEY --cas-root CAS`,
  `rch rabs quarantine list --cas-root CAS`, and
  `rch why action KEY --cas-root CAS`.
- **Evidence:** the redaction outcome, the artifact identity, the
  slot name (never the value), the delivery audit trail.
- **Recover:** rotated secret + re-run of affected actions under the
  new slot version; confirm the old value is dead at the source.
- **Regression:** a planted-secret fixture through the exact leak
  path (S007's suite extends).

## storage-exhaustion

- **Detect:** S008 disk/temp quota refusals; store write failures.
- **Contain:** automatic — per-peer quotas already bound the blast
  radius; retention (P008/H-series) evicts by policy.
- **Operate:** `rch rabs gc plan --cas-root CAS` and
  `rch rabs gc history --cas-root CAS` (read-only dry-run and prior deltas);
  `rch rabs inventory --cas-root CAS` and `rch rabs telemetry --cas-root CAS`
  (read-only footprint); drain owning `rabsd` before `rch rabs gc run`.
- **Evidence:** quota counters, largest-namespace table, eviction
  log.
- **Recover:** raise quota or run offline `rch rabs gc run --physical` with a
  bounded file budget and positive `--grace-secs`. Inspect actual unlink/byte
  counters and verify headroom via `rch rabs inventory` and `rch rabs telemetry`.
  Omitting `--physical` retires metadata only and does not free payload bytes.
- **Regression:** quota-exhaustion fixture stays bounded (S008).

## scheduler-pressure-collapse

- **Detect:** I006 pressure signals + I012 brownout engaging;
  admission refusals spiking.
- **Contain:** automatic — brownout sheds speculative load first
  (I012); hard exclusions protect collapsing workers (I008).
- **Operate:** `rabsd --coord-status` (read-only live daemon pressure and
  queue counters); `rch rabs telemetry --cas-root CAS` (read-only durable
  counts); `rabs-replay pair --rabs-socket SOCK ...` for real monotonic
  scheduler-wait measurement; `rch rabs mode set` / `rch rabs rollback` if
  speculation or canary traffic must be shed immediately.
- **Evidence:** pressure receipts, brownout decisions, queue depths.
- **Recover:** capacity returns -> brownout lifts by its own
  hysteresis; review pool sizing (I013/I017).
- **Regression:** an I014 storm scenario at the collapse shape.

## cancellation-hang

- **Detect:** a cancel acknowledged but the operation still holds
  obligations after its deadline (G002/G010 supervision).
- **Contain:** automatic — escalate kill to the process group;
  fence the attempt (F031) so late output is dead.
- **Operate:** `rch rabs doctor --cas-root CAS` (read-only stale-operation
  diagnosis); `rabsd --coord-status` (read-only live daemon view); after
  draining `rabsd`, run `rch rabs worker reconcile WORKER --cas-root CAS`.
- **Evidence:** the cancellation timeline (sequence-stamped), the
  await-point inventory, the crash scene.
- **Recover:** kill + reap verified; the hang's await point gets a
  G012 lab case.
- **Regression:** cancellation-at-every-await must cover the point.

## reconciliation-conflict

- **Detect:** I52 sequence-domain reconciliation finds two
  irreconcilable authoritative records for one identity.
- **Contain:** automatic — both records preserved; the identity is
  quarantined from serving (never pick a winner silently — the
  T044/H003 posture).
- **Operate:** `rch why action KEY --cas-root CAS` (read-only publication
  comparison); `rch rabs quarantine list --cas-root CAS` and
  `rch rabs quarantine inspect action-entry KEY --cas-root CAS` (read-only);
  `rch rabs doctor --cas-root CAS` (read-only recommendations).
- **Evidence:** both records, their sequence provenance, the
  authority matrix rows in force.
- **Recover:** the A005 authority rules decide; if they cannot, the
  identity stays quarantined and the bug is in authority handling.
- **Regression:** a T040-family scenario reproducing the ordering.

## key-instability-regression

- **Detect:** Q011/F018 fragmentation spike on one component, or
  F014 invariance failures: identical inputs producing different
  keys.
- **Contain:** automatic — affected families demote to the
  path-preserving/local lane (D030) until stable.
- **Operate:** `rch why miss --prior-key PRIOR --current-key CURRENT --cas-root CAS`
  on sampled misses (read-only); `rch why fragmentation --cas-root CAS` to read
  the privacy-safe component histogram (read-only).
- **Evidence:** breakdown diffs, the fragmenting component's
  histogram, recent key-code changes.
- **Recover:** fix the unstable component; F014/F015 must pass;
  epoch-bump if persisted keys are poisoned.
- **Regression:** an F014 invariance case for the unstable input.

## hit-rate-fragmentation

- **Detect:** hit rate sags while Q011 shows variant spread rising.
- **Contain:** none automatic — this is an efficiency incident, not
  a correctness one; serving stays sound.
- **Operate:** `rch why fragmentation --cas-root CAS --limit 500` (read-only
  Q011 component ranker); `rch rabs telemetry --cas-root CAS` (read-only
  durable serving breakdown).
- **Evidence:** the analyzer report, per-category waste, the
  convergence deltas over time.
- **Recover:** converge the top fragmenter; re-measure.
- **Regression:** the fleet corpus report tracks the category —
  regression shows up as the waste number climbing back.

---

# RABS Section 173 Required Documentation Set (bead R013)

- **Governed Schema Fingerprint:** `0x94a506afe8d8a74c`
- **Evidence Vocabulary:** `OBSERVED` | `VERIFIED` | `PARTIAL` | `REPORTED` | `TARGET` | `HYPOTHESIS` | `OPEN` | `BLOCKED` | `DEFERRED` | `REJECTED`

## doc-01-architecture-overview

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.local-wrapper@1`, `rabs.application@1`, `atp.transport@0`
- **Profile Boundary:** Single-trust-domain fleet (native Rust `rabs-wrap`/`rabs-cargo`/`cargo-rabs` frontends, local edge daemon `rabsd`, coordinator, remote workers `rabs-wkr`; legacy scripted `scripts/cargo-rabs` launcher is retired).
- **Non-Claim Boundary:** `DEFERRED` cross-organization untrusted multi-tenant federation; `NON-CLAIM` zero-overhead local builds when daemon is unreachable (fail-open bounded to `<5ms`).
- **Operator Surfaces:** `rabsd --coord-status`, `rch rabs doctor`, `rch rabs telemetry`, `rch why action`
- **Executable Verification:** `rch/tests/r013_handbook_verification.rs`, `rabsd/tests/r012_canary_rollback_rehearsal.rs`

## doc-02-action-key-contract

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.action-key@1`, `rabs.action-family-key@1`, `rabs.action-key-breakdown@1`, `rabs.dependency-projection@1`, `rabs.observed-input-recipe@1`
- **Profile Boundary:** SHA-256 domain-separated (`rabs.action-key.sha256.v1`) canonical descriptors over byte-exact inputs, rustc compiler identity, and `v1` exact-artifact dependency projection; CAS inspection supports metadata schemas 25, 26, and 27 read-only.
- **Non-Claim Boundary:** `REJECTED` path-sensitive raw host strings in portable keys; `OPEN` semantic export-surface `.rmeta` projection until corpus equivalence gates pass.
- **Operator Surfaces:** `rch why action`, `rch why miss`, `rch why refusal`, `rch why fragmentation`
- **Executable Verification:** `rch/tests/r013_handbook_verification.rs`, `rabs-cas/src/action_inspection.rs`

## doc-03-canonical-execroot-contract

- **Standing:** `PARTIAL`
- **Schemas:** `rabs.build-path-semantic-policy@1`
- **Profile Boundary:** Canonical `/rabs/execroot/{work,out,deps,sysroot,tmp}` layout on Linux user/mount namespaces with deterministic `-ffile-prefix-map` / `--remap-path-prefix`.
- **Non-Claim Boundary:** `PARTIAL` macOS host-sandbox path-remapped fallback when Linux namespace isolation is unavailable; `NON-CLAIM` bit-identical paths for `SubscriberPathPreserving` local lanes.
- **Operator Surfaces:** `rch rabs doctor`, `rch why refusal`, `incident_bundle`
- **Executable Verification:** `rabs-sandbox` unit/integration suites, `rch/tests/r013_handbook_verification.rs`

## doc-04-sandbox-policy-matrix

- **Standing:** `PARTIAL`
- **Schemas:** `rabs.sandbox-semantic-policy@1`, `rabs.isolation-profile@1`, `rabs.source-capture-policy@1`
- **Profile Boundary:** Per-`ActionClass` hermetic sandbox enforcement (`StrictHermeticLinux`, `StrictHermeticVm`, `HostSandboxAudit`, `DependencyImmutableFastPath`, `VolatileLocal`) with network disabled by default and `.gitignore` never treated as a security boundary.
- **Non-Claim Boundary:** `BLOCKED` serving from `VolatileLocal` or `HostSandboxAudit` without matching trust policy; `NON-CLAIM` kernel-level containment on unprivileged non-Linux hosts without VM helper.
- **Operator Surfaces:** `rch rabs doctor`, `rch why action`, `incident_bundle`
- **Executable Verification:** `rabs-sandbox` policy tests, `rabs-wkr` Landlock/namespace tests, `rch/tests/r013_handbook_verification.rs`

## doc-05-rabs-atp-protocol-specification

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.local-wrapper@1`, `rabs.application@1`, `atp.transport@0`, `rabs.reason-codes@1`
- **Profile Boundary:** Length-framed canonical codecs, explicit `ATP/0` transport and `RABS/1` application negotiation, canonical remote compile wire `canonical-compile-remote-v13` (client and service upgraded together), 0-RTT idempotent-only replay guard, and dedicated control-reserve / saturation latency gate.
- **Non-Claim Boundary:** `REJECTED` implicit protocol downgrade or unauthenticated 0-RTT state mutation; `HYPOTHESIS` cross-WAN congestion superiority before shadow soak completion.
- **Operator Surfaces:** `rch doctor --fleet`, `rch rabs doctor`, `rabsd --coord-status`, `incident_bundle`
- **Executable Verification:** `rch/tests/fleet_compat_doctor_live.rs`, `rch/tests/r013_handbook_verification.rs`, `rabs-protocol` version-negotiation tests

## doc-06-object-cas-format-and-gc-policy

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.object-manifest@1`, `rabs.artifact-bundle@1`, `rabs.chunking-profile@1`, `rabs.pack-format@1`, `rabs.metadata-store@1`
- **Companion Document:** `docs/rabs-cas-maintenance.md`
- **Profile Boundary:** Acyclic bounded tree manifests, content-defined chunking, deterministic small-object packs, two-phase `PreparedResultOffered` -> `ActionResultCommitted` publication, incident-bound quarantine verify/release (schema 27), and pin/lease-respecting GC watermark sweeps.
- **Non-Claim Boundary:** `NON-CLAIM` serving unverified or partially closed blobs; `REPORTED` pack compaction ratios depend on workload crate graph shape.
- **Operator Surfaces:** `rch rabs locate`, `rch rabs object verify`, `rch rabs verify`, `rch rabs gc plan`, `rch rabs gc history`, `rch rabs inventory`, `rch rabs quarantine list`
- **Executable Verification:** `rch/tests/r013_handbook_verification.rs`, `rabs-cas` GC/scrub/quarantine tests

## doc-07-cancellation-and-obligation-contract

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.metadata-store@1`, `rabs.local-wrapper@1`
- **Profile Boundary:** Reference-counted subscriber interests, quiescent last-subscriber drain, process-group/cgroup kill escalation (`SIGTERM` -> `SIGKILL`), and zero leaked obligations across every await point.
- **Non-Claim Boundary:** `NON-CLAIM` instant teardown of unkillable kernel D-state I/O; `VERIFIED` attempt fencing ensures late outputs after cancellation are tombstoned.
- **Operator Surfaces:** `rch rabs doctor`, `rch rabs worker reconcile`, `rabsd --coord-status`, `incident_bundle`
- **Executable Verification:** `rabsd` liveness/completion-reservation tests, `rch/tests/r013_handbook_verification.rs`

## doc-08-trust-provenance-policy

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.metadata-store@1`, `rabs.artifact-bundle@1`
- **Companion Document:** `docs/rabs-trust-model-v1.md`
- **Profile Boundary:** Single administrative trust domain (V1), Ed25519 worker identity pinning, `Tier0`–`Tier5` trust evidence tiers, and non-shareable secret-tainted output quarantine.
- **Non-Claim Boundary:** `DEFERRED` cross-domain peer cache sharing; `REJECTED` promotion of `Tier0`/`Tier1` records into shared remote serving without re-execution.
- **Operator Surfaces:** `rch rabs quarantine inspect`, `rch rabs quarantine list`, `rch why action`, `incident_bundle`
- **Executable Verification:** `rch/tests/r013_handbook_verification.rs`, `rabs-cas` trust-provenance tests

## doc-09-worker-admission-policy

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.isolation-profile@1`, `rabs.application@1`
- **Profile Boundary:** Cryptographic identity handshake, toolchain digest equivalence, target-CPU/microarchitecture feature guard, PSI/disk headroom admission, and monotonic `WorkerBootGeneration` / `WorkerIncarnationId` fencing.
- **Non-Claim Boundary:** `NON-CLAIM` scheduling onto workers with drifted schema fingerprints or unprobed sandbox capabilities.
- **Operator Surfaces:** `rch doctor --fleet`, `rch rabs doctor`, `rch rabs worker reconcile`, `rch workers list`
- **Executable Verification:** `rch/tests/fleet_compat_doctor_live.rs`, `rch/tests/r013_handbook_verification.rs`

## doc-10-wrapper-cargo-compatibility-matrix

- **Standing:** `PARTIAL`
- **Schemas:** `rabs.local-wrapper@1`, `rabs.invocation-record@2`
- **Companion Document:** `docs/rabs-canonical-cargo.md`
- **Profile Boundary:** Native Rust `rabs-wrap` (`RUSTC_WRAPPER`) / `rabs-cargo` / `cargo-rabs` interception (legacy scripted `scripts/cargo-rabs` is retired), Cargo JSON diagnostic + early `.rmeta` pipelining notification, jobserver token hygiene, and `cargo check`/`build`/`test`/`clippy`/`nextest run` support (`nextest run` requires an ordinary `bin/cargo-nextest` alongside `bin/cargo` in the captured toolchain, uses a separate private compilation family, enforces single-target/partition bounds, and excludes doctests).
- **Non-Claim Boundary:** `PARTIAL` proc-macro host dylib cross-compilation caching; interactive/watch invocations execute locally by design; doctests are outside `nextest run`.
- **Operator Surfaces:** `rch rabs doctor`, `rch why miss`, `rch why action`, `rabs-cargo`
- **Executable Verification:** `rabs-cli` native launcher/nextest tests, `rabs-wrap` live Cargo layout tests, `rch/tests/r013_handbook_verification.rs`

## doc-11-rollout-and-rollback-guide

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.application@1`, `rabs.metadata-store@1`
- **Profile Boundary:** 14 independently scoped feature modes (`off` through `require-remote`) persisted in locked atomic `rollout-config.v1.json`, 6-dimension matched-cohort canary orchestration routing low-risk `RustcDependencyCompile` actions first, and fail-closed one-command rollback (`rch rabs rollback`) requiring confirmed in-flight drain while preserving active quarantines.
- **Non-Claim Boundary:** `REJECTED` rollback with undrained in-flight actions or past the coordinator's N-1 protocol compatibility floor without draining.
- **Operator Surfaces:** `rch rabs mode`, `rch rabs canary`, `rch rabs rollback`, `rch rabs release-verdict`, `rabsd --coord-status`
- **Executable Verification:** `rabsd/tests/r012_canary_rollback_rehearsal.rs`, `rch/tests/r013_handbook_verification.rs`, `rabs-cas` rollout-config tests

## doc-12-incident-runbooks

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.reason-codes@1`, `rabs.metadata-store@1`
- **Companion Document:** `docs/rabs-incident-runbooks.md`
- **Profile Boundary:** All 13 incident classes (`IncorrectResultDivergence` through `HitRateFragmentation`) with detection signal, automatic containment, real dispatched operator commands, redaction-safe authoritative v2 evidence bundles, verified manual recovery + restore proof, and regression-test closure gate.
- **Non-Claim Boundary:** `NON-CLAIM` automatic containment for `HitRateFragmentation` (efficiency incident only; serving remains sound); advisory templates never claim containment or recovery executed.
- **Operator Surfaces:** `incident_bundle`, `rch rabs quarantine list`, `rch why action`, `rch doctor --fleet`
- **Executable Verification:** `rch/tests/r013_handbook_verification.rs`, `rabs-protocol` authoritative incident-bundle tests

## doc-13-benchmark-methodology

- **Standing:** `OBSERVED`
- **Schemas:** `rabs.invocation-record@2`, `rabs.reason-codes@1`
- Check the supervised wait and artifact delivery separately. Keep ambiguous legacy outcomes, unobserved waits, failed collection and deadlines in coverage counts and exclude them from comparisons.
- **Companion Document:** `benchmarks/GATE_LEDGER.md`
- **Profile Boundary:** Nearest-rank p50/p95/p99 integer latency percentiles, warm/cold/noop/leaf-edit/branch-switch scenarios, real monotonic action-lane scheduler waits and terminal-only served-fraction `[H/N, (H+U)/N]` bounds (`>900` permille long-run target), and live incumbent vs candidate cohort-paired comparison in the same invocation.
- **Non-Claim Boundary:** `TARGET` `>90%` fleet `rustc` served fraction is `ReportedNotGated` until the Phase 5 / M16 frontier review; self-speedups (A/A) are maintenance, never release wins.
- **Operator Surfaces:** `rabs-replay`, `rch rabs telemetry`, `rch rabs release-verdict`
- **Executable Verification:** `rabsd/tests/bd_qyobv_replay_telemetry.rs`, `rabs-replay` CLI/benchmark tests

## doc-14-agent-command-palette

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.reason-codes@1`, `rabs.action-key-breakdown@1`
- **Profile Boundary:** Bounded JSON/TOON machine-readable outputs on stdout with diagnostics on stderr across real dispatched `rch why {action, miss, refusal, fragmentation}`, `rch rabs {gc, worker, doctor, verify, locate, quarantine, inventory, release-verdict, telemetry, mode, canary, rollback}`, `rch rabs object verify`, `rch doctor --fleet`, `rabsd --coord-status`, and `rabs-replay {inspect, replay, pair, gate}`. Legacy command names (`rch inspect *`, `rch why {crate,rebuild,worker,volatile,slow}`, `rch rabs {status,replay,shadow-report,action,operation,cache,advise,benchmark,protocol}`, `rch rabs object {stat,locate}`) are explicitly unsupported and fail closed on CLI dispatch.
- **Non-Claim Boundary:** `NON-CLAIM` unredacted environment/secret values in agent-visible JSON or TOON payloads; unsupported legacy command names never fall through to partial execution.
- **Operator Surfaces:** `rch why`, `rch rabs`, `rch doctor --fleet`, `rabs-replay`
- **Executable Verification:** `rch/tests/r013_handbook_verification.rs`

## doc-15-developer-contribution-guide

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.action-key@1`, `rabs.local-wrapper@1`, `rabs.application@1`, `rabs.metadata-store@1`, `rabs.object-manifest@1`, `rabs.sandbox-semantic-policy@1`
- **Profile Boundary:** Crate dependency-direction DAG (`rabs-protocol` leaf without Tokio/Asupersync/FS effects), `#![forbid(unsafe_code)]`, Rust-only policy (RULE 0.75), cold-namespace schema epoch bumps, and mandatory coverage-ledger + executable documentation currency checks in local/RCH/`/dsr` verification.
- **Non-Claim Boundary:** `REJECTED` compatibility shims, unversioned wire changes, or schema registry edits without matching documentation updates.
- **Operator Surfaces:** `rch doctor --fleet`, `rch rabs doctor`, `rch rabs release-verdict`
- **Executable Verification:** `rabs-protocol/tests/dependency_budget.rs`, `rch-common/tests/no_python_guard.rs`, `rch/tests/r013_handbook_verification.rs`

## doc-16-unsafe-boundary-ledger-and-review-guide

- **Standing:** `VERIFIED`
- **Schemas:** `rabs.sandbox-semantic-policy@1`, `rabs.isolation-profile@1`
- **Companion Document:** `docs/rabs-unsafe-boundary-ledger.md`
- **Profile Boundary:** Zero inline `unsafe` in RABS libraries; every privilege/namespace/seccomp/tracing boundary is isolated to audited helper binaries tracked with 6 required facets in `docs/rabs-unsafe-boundary-ledger.md`.
- **Non-Claim Boundary:** `BLOCKED` shipping any privileged helper binary whose path is absent from `docs/rabs-unsafe-boundary-ledger.md` or lacks fuzz/review metadata.
- **Operator Surfaces:** `rch rabs doctor`, `incident_bundle`
- **Executable Verification:** workspace `#![forbid(unsafe_code)]` compilation, `rch/tests/r013_handbook_verification.rs`
