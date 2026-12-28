# Recurring CAS integrity scrubbing and physical blob reclamation

`rabsd`'s janitor runs integrity scrubs and recurring usage scans on one joined
maintenance thread. Physical reclamation remains **disabled by default**.
A quota breach is advisory; it never enables physical deletion, releases a pin,
or evicts a published result. The previous startup GC audit remains available
in this default mode.

`rabsd --canonical-compile-service` and `--canonical-compile-remote-service`
run the same thread over the store they hold, with the same settings. Up to
version 2.1.49 only the plain daemon did. One `--canonical-compile-local`
build doesn't start it.

## Qualify a candidate metadata engine offline

The daemon and offline tools use rusqlite for production metadata.
An optional daemon build can compare FrankenSQLite with that reference
without opening the live index or starting a daemon. Build the candidate
with `rch exec --require-remote -- cargo build --locked -p rabsd --features fsqlite`.
Run the resulting binary against an existing, writable directory on a
local filesystem with room for the test databases.

```sh
target/debug/rabsd --qualify-cas-storage "$evidence_directory"
```

Each invocation creates a separate directory and leaves the databases
there. The JSON report identifies the build, evidence directory, engines
and outcome of each check. Exit 0 requires all five checks to pass. Exit 1
indicates a refusal or a failure to deliver the report. Exit 2 indicates
invalid arguments or a build without the optional feature.

The first four checks compare store operations, migrations, recovery
after a dropped connection and competing writers. If they pass, the fifth
injects SQL failures throughout publication and divergence handling,
reopens each database, checks startup reconciliation and retries, and
compares the two engines' recovered rows at each boundary.
Power-loss testing and a sustained workload soak remain separate.
Qualification leaves the production engine unchanged.

## Use FrankenSQLite in a standalone consumer

For an application that cannot link C SQLite, select the engine on its
dependency in `Cargo.toml`. Adjust the checkout path for your application.

```toml
[dependencies]
rabs-cas = { path = "../remote_compilation_helper/rabs-cas", default-features = false, features = ["fsqlite"] }
```

Open the database at a UTF-8 path on a local filesystem. The store reports the engine
behind the live connection, including when a dual-engine application
uses the qualification gate and falls back to the reference engine.

```rust
use rabs_cas::metadata_store::{FsqliteEngine, SqlBackend, SqlMetadataStore, StoreError};
use std::path::Path;

fn main() -> Result<(), StoreError> {
    let engine = FsqliteEngine::open(Path::new("objects.db"))?;
    let store = SqlMetadataStore::open(engine)?;
    assert_eq!(store.backend(), SqlBackend::FrankenSqlite);
    Ok(())
}
```

Cargo combines features requested by dependencies. Check the final
application with `cargo tree -e normal,build` for unexpected `rusqlite`,
`libsqlite3-sys` or `tokio` edges. The default `reference-sqlite` feature
provides the daemon's engine, read-only inspection and offline physical
reclamation. The built-in comparison gate requires both engines. Choosing
a standalone backend does not qualify it for daemon authority.

From the RCH checkout, check the isolated library and run the same storage
scenario against both engines. The comparison and in-crate unit tests use
the C SQLite reference. A downstream application does not inherit these
development dependencies.

```sh
cargo tree --locked -p rabs-cas --no-default-features --features fsqlite -e normal,build
rch exec --require-remote -- cargo check --locked -p rabs-cas --no-default-features --features fsqlite --lib
rch exec --require-remote -- cargo test --locked -p rabs-cas --features fsqlite --test ucr39_storage_provider
```

The [standalone consumer](../rabs-cas/tests/fixtures/ucr39_consumer/Cargo.toml)
resolves published dependencies outside the suite's workspace and patches.
Run these checks on each native target with `nm` installed. The binary
opens an in-memory database, checks the live schema and inspects its own
symbols. The first run must find no `sqlite3_*` symbols. The second opens
both engines and must find C SQLite symbols. Each prints the architecture
and operating system of the executing worker. Check those lines when
recording native results.

```sh
app=rabs-cas/tests/fixtures/ucr39_consumer/Cargo.toml
cargo tree --manifest-path "$app" -e normal,build
rch exec --require-remote -- cargo run --manifest-path "$app"
rch exec --require-remote -- cargo run --manifest-path "$app" --features reference
```

The storage test injects failures immediately before and after the
metadata commit. It reopens the database, verifies bytes and deduplication,
checks that a delivery pin survives emergency GC, and evicts the released
location after its grace period. It also drops the adapter before delivery
acknowledgement and checks the published manifest, evidence, pin and both
attempt owners on reopen. The reconnect scenario uses in-memory delivery
and charge records. These tests do not simulate power loss.

## Inspecting a store and running offline maintenance

`rch rabs gc plan`, `gc history`, `doctor`, `inventory`, `locate`, `action show`,
`operation show`, `object stat`, `object verify`, `release-verdict show`,
`quarantine list` and `quarantine inspect` read a single
SQLite snapshot per command. Planning leaves the run history untouched. An
active writer's committed WAL data is visible to a new inspection. A closed
Unix store with no journals can be inspected without creating SQLite sidecars
or a mount lock file. If journal files are incomplete, use the matching
daemon to recover the store before trying again.

Drain the daemon that owns the CAS before running `gc run`, `worker reconcile`,
`verify`, `release-verdict record`, `quarantine verify` or `quarantine release`. Verification can
repair or quarantine a location. These commands require exclusive ownership
and the matching `RABS_CLUSTER_ID` (default `local`). Only release recording
can initialize a missing index. For a schema upgrade, start the matching
daemon first. Leave `.mount.lock` in place across restarts.

Ordinary offline maintenance commits its metadata changes and an
`offline-maintenance` decision receipt together. The receipt identifies the
command, actor, index, cluster, authority term and schema. `gc run` without
`--physical` retains its metadata-only behavior; it does not recover disk bytes.

## Reclaim files from an offline store

After draining the owning daemon, explicitly request physical reclamation:

```sh
rch --json rabs gc run --physical --cas-root "$cas" \
  --budget 64 --grace-secs 300 --max-listed 20
```

The CLI uses the same collector as the live janitor. It acquires the mount lock
and an exclusive SQLite connection, captures a complete filesystem inventory,
then observes eligible files twice with positive monotonic grace between passes.
Both ownership locks remain held during that interval. A competing daemon,
maintenance client, or SQLite writer is refused. Missing authority, open action
generations, quarantine, divergence, incomplete publication metadata, or an
uncertain inventory prevents collection.

`--budget` accepts 0–1,024 physical backing candidates for the whole command.
Recovering an already-missing backing consumes that budget too. Zero does no
reclamation. A pack can contain many member-location rows, so the file budget
does not bound metadata scans or member retirement. `--grace-secs` accepts
1–86,400 and defaults to 300; it requires `--physical`. `--protect KEY` holds
the named object and its dependency closure in addition to all durable pins.
`--mode emergency` never overrides those holds or incident evidence.

The receipt reports actual `unlinked_files`, `unlinked_bytes`,
`recovered_locations`, and `retired_locations`. Stored representation bytes
are distinct from logical object sizes and freed filesystem blocks. Per-pass
sequences remain visible, and `--max-listed 0` suppresses only location details.
`gc history` schema `rch.rabs-gc-history.v2` identifies each row's reclaim unit
and physical counters. Older physical receipts have unknown byte/retirement
counts (`null`), rather than fabricated zeros.

Physical reclamation cannot use one transaction around the whole command:
each unlink intent must commit before its file is removed. SQLite exclusive
locking remains in force across those commits; the mount, index inode, schema,
namespace, and authority are rechecked at physical boundaries. An error retains
committed recovery state. Rerunning `--physical` finishes an interrupted unlink
without counting an absent file as another deletion. The command does not run
startup reconciliation first, which could erase that recovery binding.

## Reconcile a departed worker

After draining the owner, run `rch rabs worker reconcile WORKER --cas-root "$cas"`.
The command captures a complete, bounded inventory before ending worker sessions
or repairing location and tombstone metadata. An unreadable directory, symlink,
invalid locator, foreign location or exhausted inventory budget refuses the
operation and leaves those records unchanged. Fix the obstruction and retry;
an incomplete walk cannot establish that a copy is missing.

Confirmed missing copies can be reconciled after reopening the store. Copies
under quarantine retain their identity and evidence for the recovery flow below.
Raw files, pack members and historical relative paths resolve to their physical
files without rewriting stored locators. Orphan reports contain unregistered
payload files under `blobs/`, excluding SQLite files, locks and operator records.
The command does not remove payload files. Successful metadata repairs, worker
incarnation release and the offline maintenance receipt commit together.

A published result whose output is lost this way is no longer served. The next
build that needs it runs the compiler and stores the file again. Up to version
2.1.49 every such build compiled the unit again without storing it; one build
with a newer daemon ends that. A copy under quarantine isn't replaced: it
needs the recovery flow below.

## Follow a compiler request to its action and artifacts

Authenticated compiler requests expose an `operation_id` in their daemon replies
and replay telemetry when coordinator authority is available. The daemon mints
each identity from its actual authority and causal sequence. Repeating a caller
label or restarting the daemon does not reuse an earlier request's identity.
If you don't have the reply, look for the ID on the same store. Check the
recorded identifiers before selecting an operation. Adjacent receipts can
belong to different builds.

```bash
rch rabs operation list --cas-root "$cas"
rch --json rabs operation list --cas-root "$cas" --limit 50 |
  jq '.data | {older_receipts, listing_truncated, latest_observations}'
rch --json rabs operation show "$operation_id" --cas-root "$cas"
rch --json rabs operation show "$operation_id" --cas-root "$cas" --limit 256
rch --json rabs action show "$action_key" --cas-root "$cas"
```

`operation list` reads up to 4,096 receipts of all kinds in reverse append
order. It works after a coordinator restart. The `rch.rabs-operation-list.v1`
report gives the count of distinct operations in that window. Each entry
in `latest_observations` contains the last appended event for one ID.
Unknown fields stay empty even when an earlier event has a value.
Use `operation show` for the event history.

`older_receipts` means the store contains receipts outside the search
window. They may include additional operations. `listing_truncated` means
the display limit omitted known IDs within the window. The default is 20
IDs and `--limit` accepts 1–256. An empty list leaves execution unknown.
An exact ID can still be inspected outside the search window.

`action show` uses the same read-only action inspector as `rch why action`.
`operation show` returns admitted, decided and terminal observations in causal
order, including the exact recorded action and manifest references. Terminal
outcomes distinguish publication, successful delivery and failed installation.
Compiler-skip authorization and materialization success are separate facts;
unknown facts remain `null`. These identities describe individual daemon compiler
requests. Parent Cargo build, client request and worker identities remain absent
when the request boundary cannot establish their provenance.

The reply's `operation_history_recorded` field reports whether every observation
so far was stored. Optional recording can be skipped under contention; a later
successful write does not erase an earlier gap. Lost replies can also leave an
unknown terminal outcome. An unobserved ID means this index has no matching
receipt, not that the request never executed. Older requests have no retroactive
history, and this command does not infer links from timestamps, filenames or
command text.

The versioned `rch.rabs-operation.v1` receipt separates event-time facts from
`current_actions` and `current_objects`, which are read from the same current
metadata snapshot. Linked rows are restricted to exact references in the returned
events. `--limit` accepts 1–256 events and defaults to 64; the earliest events are
returned, with total counts and explicit truncation. Linked metadata has its own
bounded lists and truncation flags. Current metadata does not prove historical
serving eligibility, and inspection never authorizes reuse, repairs a store or
creates a missing index. Use `object stat` for recorded replica metadata and
`object verify` for a current payload observation.

## Inspect recorded object metadata

Use the complete object key to inspect its recorded logical size, replica
locations, durability flags, verification sequences and quarantine holds:

```bash
rch --json rabs object stat "$object_key" --cas-root "$cas"
rch --json rabs object stat "$object_key" --cas-root "$cas" --max-replicas 0
```

The command reads one metadata snapshot and never opens payload files. A
recorded replica may have disappeared or changed since its last verification.
`known_object: false` means the selected index has no object metadata; an empty
object instead has `logical_size: 0`. Recorded replica totals include every
location even when `--max-replicas` limits the details. Zero returns counts
without details, and `replicas_truncated` makes that omission explicit. Location
quarantine counts include both legacy flags and scoped incident holds; the
logical-object quarantine is reported separately. Use `object verify` for a
current content observation.

## Verify one object while the owner is running

Use the complete object key from an inspection result:

```bash
rch --json rabs object verify "$object_key" --cas-root "$cas"
```

This command reads one metadata snapshot and checks recorded replicas without
draining the daemon. It leaves payloads, quarantine holds, repair evidence and
publication state unchanged. A closed read-only index is also supported.

Each replica has its own outcome. `verified-logical` means the raw file or
selected pack member matches the requested logical object. `verified-representation`
means an encoded file matches its representation digest; it does not prove its
decoded logical contents. A byte-correct copy can still be quarantined. This
inspection creates no repair receipt and does not authorize serving or release.
Missing, corrupt, unreadable, changed and unsupported copies are reported
separately; uncertainty is never converted into a successful content check.

The defaults are 32 replicas and 64 MiB of payload and pack-index reads per
command. Use `--max-replicas` (up to 256) and `--max-bytes` (up to 1 GiB) to change
those bounds. A zero byte limit performs no content reads. Omitted replicas set
`replicas_truncated`; a copy whose verification cannot fit reports
`budget-exhausted`. Neither result establishes that every recorded copy is
healthy. The JSON envelope reports successful execution of the inspection;
consume the individual outcomes and quarantine fields when evaluating a copy.

## Recover a checksum failure

Use `rch rabs quarantine list --cas-root "$cas"` to identify the exact
scope and subject. A location subject is the recorded store path, including
the member offset for a pack. A logical-object subject is a full digest key.
`rch rabs locate "$object_key" --cas-root "$cas"` shows individual copies.
It streams each raw file and sets `verified_raw` only when the bytes match
the requested object key. Missing, unreadable, corrupt, packed and encoded
copies report `false` in that field. `exists_on_disk` refers to the backing
file. A restored raw copy can pass the content check while still quarantined.
`locate` leaves the hold and the store untouched.

At startup the daemon reports a missing replica under a location hold and
keeps its object key, path and encoding for recovery. The replica stays
unavailable. If an earlier reconciliation already removed the mapping,
restore the metadata through verified ingestion before attempting release.
Copying bytes to an unregistered path cannot prove which object belonged
there.

Drain the owner before the two offline commands below. Set `cas` to the
directory containing `meta.sqlite` and `path` to the location subject.
After restoring the expected bytes from a trusted source, verify the copy
and release only if verification returned a repair ID.

```bash
repair_id=$(rch --json rabs quarantine verify location "$path" --cas-root "$cas" |
  jq -er 'select(.success) | .data.repair_receipt_id') &&
  rch --json rabs quarantine release location "$path" --cas-root "$cas" \
    --receipt-id "$repair_id"
```

If `quarantine list` still shows `scrub-all-replicas-corrupt` for this
object, use the same pair of commands with `logical-object "$object_key"`
in place of `location "$path"`. This requires a verified, usable replica.
The two receipts have different IDs. Inspect the remaining holds before
restarting service. A release reporting `released: false` found no active
hold for that scope and subject.

Schema 27 retains earlier evidence. A version 1 repair ID lacks the incident
binding needed for release. Start the matching daemon to migrate the index,
then drain it and verify again. Each incident has a sequence per subject,
independent of the caller's GC or scrub sequence. The repair ID includes
the recorded cluster, scope, subject, incident, object key, path and encoding.
The release transaction checks the bytes again, clears the corresponding
serving blocks and records its decision together. A repeated incident
invalidates the previous ID even when the expected bytes remain identical.

This repair path supports raw files, verified pack members and artifact
bundle roots. A checksum of a compressed representation alone cannot prove
its decoded contents.
Ambiguous paths, digest collisions, manifest validity, trust decisions
and action conflicts require separate investigation. Keep those holds in
place. Never edit the quarantine flags or remove the mount lock by hand.

Versions 2.1.48 and older hold every bundle root they scrub, although its
bytes are intact (`rabs.artifact-bundle-root.v1` keys under
`blobs/bundle-roots/`). Release each held location with the two commands
above. The next scrub then lifts the hold on the object.

A bundle root that really is damaged has no donor. The next compile of a
changed input that yields the same outputs writes the file again; release
both holds after that.

When a later compile produces an object whose stored copy is damaged, the
store refuses to publish the result and leaves the damaged file in place. The
compiled bytes were verified before that, and they are kept in
`blobs/quarantine/` as `incoming-<digest>-*`. Copy such a file to the damaged
one's path with `cp --remove-destination` (stored files are read-only), then
release both holds as above. Versions 2.1.48 and older put the hold
`OBJECT_COLLISION_QUARANTINED` on the object, which these commands don't
lift.

Copies quarantined by delivery or ingestion now appear in `quarantine list`
and `inspect` as `location-integrity-unverified`. Older flag-only copies are
also visible through these read-only commands. Restoring bytes and running
the verify/release pair adopts the old hold into an incident-bound repair;
clearing a flag alone cannot authorize serving. A missing held copy retains
its recorded identity across restart.

After registering a healthy raw donor, running `rch rabs verify` also repairs
supported copies quarantined by an earlier verification or serving failure,
including across restart. The command verifies the donor, restores the retained
target, and releases only the corresponding integrity holds. An object under a
stronger physical investigation is deferred without modifying its evidence;
other objects can still be repaired in the same run.

## Automatic integrity scrubbing

The same joined janitor thread checks stored objects and repairs damaged raw
replicas from independently verified raw donors. It starts a sweep after one
hour by default, then continues bounded pages on the normal maintenance
cadence. A busy coordinator, queued/running Cargo root, active action generation,
pressure signal or unavailable authority defers work until a later tick.
No second store writer is started. The ordered cursor survives restart;
an interrupted page is safe to verify again.

| Setting | Default | Accepted values |
|---|---:|---|
| `RABS_SCRUB_ENABLED` | `true` | `1/true/on` or `0/false/off` |
| `RABS_SCRUB_INTERVAL_SECS` | `3600` | 1–604,800 seconds between complete sweeps |
| `RABS_SCRUB_MAX_OBJECTS` | `16` | 1–1,024 object keys per page |
| `RABS_SCRUB_MAX_BYTES` | `8388608` | 1–1,073,741,824 bytes per page |

Each object has a maximum of 32 recorded replicas per background page. The
byte budget includes streamed verification/copy bytes and conservative
reservations for the durable repair transactions' extra verification reads.
Oversized replica sets, paths outside the mounted root, and objects whose
complete verification/repair bound does not fit are deferred and reported;
an incomplete inventory never justifies logical-object quarantine. Increase
the byte bound or use explicit offline verification for those objects.

`janitor-cas-scrub` events report elapsed milliseconds, inspected/deferred
objects, scanned locations, streamed `scanned_bytes`, actual `repaired_bytes`,
the separate `proof_read_bytes_reserved` upper bound, quarantine/repair counts,
and whether the ordered sweep has more objects. The reserved proof bytes are
not a claim of measured disk traffic. Shutdown and foreground demand are checked
between streamed reads and repair phases; an already-admitted filesystem call
or durable verification transaction finishes before the mount is released.

A damaged copy stays quarantined if no healthy donor exists. Later sweeps can
repair that same target when a donor is registered. Only the scrub's own
`scrub-all-replicas-corrupt` logical hold can be released automatically after
content verification. Collision, semantic, action and trust holds remain in
place. Pack/encoded copies can be checked, but background repair does not
rewrite a shared pack or infer decoded content from an encoding checksum.

GC and usage scans retain their own deadline. Choosing a shorter scrub interval
cannot increase the collector's physical deletion rate or trigger extra usage
walks. Incomplete pages and transient deferrals retry at the shorter of the
scrub interval and normal maintenance interval; a completed sweep waits for the
full scrub interval.

## Back up the metadata index

`meta.sqlite` is the only record of which results are published, trusted, pinned
or quarantined. The stored blobs cannot rebuild it. Backups are off until you
choose a directory, preferably on another disk:

```sh
mkdir -m 700 /backups/rabs
RABS_BACKUP_DIR=/backups/rabs rabsd
```

| Setting | Default | Accepted values |
|---|---:|---|
| `RABS_BACKUP_DIR` | none | Absolute path of a private directory outside the CAS root |
| `RABS_BACKUP_INTERVAL_SECS` | `3600` | 1–604,800 seconds between backups |
| `RABS_BACKUP_KEEP` | `3` | 2–1,000 readable backups |
| `RABS_BACKUP_MAX_BYTES` | `10737418240` | 1–1,099,511,627,776 bytes for all of them together |

Invalid settings, or a bound without a directory, refuse maintenance startup.
The directory must belong to the owner of the CAS root. The daemon never creates
it: if its disk is not mounted, each attempt fails and is reported, instead of
filling the system disk. One directory serves one store.

The byte limit wins over the number of backups. An index larger than half of the
limit leaves only the newest backup.

For an on-demand backup, run `create` as the owner of the CAS root. The
daemon can keep running. The parent of the backup directory must exist.
Save the receipt separately so you can identify the exact generation
even after a scheduled backup.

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

Each backup is a directory `generation-N` with the index as one ordinary SQLite
file and a `manifest.txt`. The copy comes from one read-only snapshot. It
includes commits that are still in the write-ahead log, and the daemon keeps
writing meanwhile. Before a copy counts as a backup, it passes SQLite's integrity
check and the check for complete authority and publication records that the
daemon makes at startup. The manifest records the SHA-256, the schema, the
cluster, the latest authority, the generation high-water mark, the length and a
digest of the history of publications and decisions, and the number of
publications, objects, pins and quarantines.

A failed, damaged or interrupted attempt never replaces an earlier backup. The
daemon removes its oldest readable backups beyond the two bounds, and only after
the new one is complete. While it writes, the directory holds one backup more. A
copy starts only if 256 MiB of the disk stay free after it. `rch rabs backup
create` removes nothing unless you pass `--keep` or `--max-bytes`.

Only files that a backup wrote are removed. If you put something else into an old
backup, it stays behind in a `.unfinished-retired-N` directory. The `problems` of
each later backup mention it until you move it away.

A symbolic link in place of a generation is unusable. It never counts
toward the number of readable copies. When it ages out of the retention
window, rotation moves the link itself to `.unfinished-retired-N` and
reports it. The target stays untouched.

A backup with a missing file or a wrong size is unusable. It is neither counted nor
removed, and the daemon's events and `backup status` report it. Use `backup verify`
for a full read of one copy or `backup inspect` for all retained copies.

If the store was replaced by a fresh one or set back to an older state, its index
does not have the history that the newest backup recorded. The daemon then refuses
with `not-a-successor`, so that the backups of the lost store survive. Give a new
store a new directory.

Before publishing a copy, both manual and scheduled backups compare the
peer authority and operator reset records of the readable generations
in order. A higher credential generation can start at a lower term. A
regression in the new copy returns `not-a-successor`. Inconsistent records
already on disk return `unsound`. Neither failure rotates the backups.
Keep the directory intact and inspect it against a separate receipt.

The latest copy must also preserve the previous serving records. A
change to a result's validity window or disposition needs a higher
revision. A presentation quarantine can become a full quarantine,
and neither can become servable. The same checks apply between retained
copies before rotation and during inspection. They cover action-level
quarantines, divergence incidents and the history of trust evaluations
even when the publication count stays the same. Each recorded evidence
digest must remain associated with the same action, manifest, generation
and attempt. A later attempt can add its own evidence. A verified repair
of an object or a replica can still clear its own quarantine.

A restart does not repeat a recent backup: the next one is due one interval after
the newest. After a failure the daemon tries again after five minutes, then after
twice as long each time, up to the interval. `janitor-metadata-backup` events
report the generation, duration, size and SHA-256.
`janitor-metadata-backup-failed` events report the reason, the age of the newest
backup and the number of missed intervals. The last two are `null` if there is no
readable backup or its date is in the future. `backup status` shows the last
failure too, unless a backup succeeded after it. It cannot show attempts that
could not use the directory at all; those are only in the events.

A shutdown of the daemon cancels a running backup. It can still wait for the disk
to finish a write. `rch rabs backup create` on a store whose daemon is stopped keeps
the store locked until it is done, so the daemon cannot start meanwhile.

The SHA-256 finds damage. Somebody who can write to the directory can replace a
backup together with its manifest, so compare the digest with the one in the
daemon's event when that matters. Backups do not contain the blobs, and a
published result is only usable while its blobs exist.

### If the daemon refuses to mount the store

On startup the daemon checks for a missing index beside a blob layout or
SQLite sidecars, an empty index and missing schema history. It checks the
authority, generation and publication records before repairing missing
replica locations or clearing stale GC tombstones. An incomplete history
stops the mount before the coordinator can acquire a term. A readable
store with an ordinary missing replica can still start and repair its
location records.

On `CAS recovery required`, keep the database, sidecars, blobs, backup
generations and coordinator events together for inspection. Leave the
mount lock in place. A directory containing the backup manifest
`manifest.txt` cannot be mounted for writes.

Set `backups` to the directory containing the retained generations and
`receipt` to the separate receipt for the newest one. The original source
path need not exist. Replace the example paths with your own.

```bash
backups=/backups/rabs
receipt=/mnt/records/rabs-receipt.A1b2C3d4
generation=$(jq -er '.data.backup.generation' "$receipt") &&
source_root=$(jq -er '.data.backup.source_root' "$receipt") &&
cluster_id=$(jq -er '.data.backup.cluster_id' "$receipt") &&
database_sha256=$(jq -er '.data.backup.database_sha256' "$receipt") &&
rch --json rabs backup inspect --dir "$backups" --generation "$generation" \
  --source-root "$source_root" --cluster-id "$cluster_id" --database-sha256 "$database_sha256"
```

The inspection holds a shared lock against backup rotation. It requires the
newest generation, checks every retained index and compares consecutive
publication and decision histories, authority terms, generation counters,
operator resets and peer credentials. A peer can restart at a lower term
after a credential rotation. At the same generation and term its incarnation
must match. A missing peer record, an unreadable generation or an unexpected
SQLite journal stops the check. A backup taken before the first coordinator
acquired authority can still pass `verify` but cannot establish a history.

The `rch.rabs-backup-inspection.v1` report counts the checked generations
and the latest peer and reset records. It reports `blobs_verified: false`.

### Check a separate copy of the blobs

Use the receipt variables above. Give `--replica-root` the absolute path
of a separate, stationary copy containing `blobs/objects/` and, for
results with output bundles, `blobs/bundle-roots/`. Keep it outside the
source and backup directories. The inspector reads the recorded paths
relative to the saved source root and looks for the same files in the
copy. It never falls back to the original files.

```bash
rch --json rabs backup inspect --dir "$backups" --generation "$generation" \
  --source-root "$source_root" --cluster-id "$cluster_id" \
  --database-sha256 "$database_sha256" --replica-root /mnt/recovery/rabs
```

The `rch.rabs-backup-inspection.v2` report gives `blobs_verified: true`
and a count in `pinned_objects_verified` when every object reachable from
the newest index's unreleased pins has at least one durable, unquarantined
copy with the recorded logical size and digest. The count includes pack
backings. The check covers raw objects, indexed pack members, deflate
streams and bundle roots. For each publication it checks the canonical
manifest, descriptor, epochs, semantic digest, bundle root and the edges
to the outputs and winning evidence.

The winning evidence bundle must name the same action and manifest.
Its snapshot, observed inputs, process evidence, provenance receipt and
any incremental snapshot must be direct children of the original
publication. A later attempt's reference cannot replace a missing link.
The receipt must identify the worker, generation and attempt recorded
in the index. This checks consistency within the copy. It cannot
authenticate the worker. A short cross-edge bundle containing only
the action and manifest cannot pass this check. You can still inspect
the retained index history without `--replica-root`.

The transcript must match the observable result digest. If its lookup
record is absent, the inspector checks the publication's original children
for that digest and counts the case in `publications_without_transcript_index`.
It never creates a lookup record. A conflicting record stops the check.
The report does not certify every replica or unpinned data.

An empty pin set, missing publication binding, quarantined object or
absence of a usable copy stops the check. Symlinks and hard links cannot
serve as copies. Inspection accepts up to 256 locations per object and
128 MiB per representation and decoded object. The manifest limit is
16 MiB. The winning evidence bundle and provenance receipt may each
occupy up to 64 KiB. On failure, preserve the original evidence and check
another offline copy against the same receipt. Repeating the check creates
no repair records and releases no holds.

Both reports keep `serving_authorized: false`. Inspection cannot see
commitments made after the last backup or prove exclusive control of a
signing identity. No credentials are copied or rotated.

Do not install an older index over `meta.sqlite`. It can pass the integrity
check while missing a later publication or quarantine. A local mount lock
cannot establish that another host has stopped publishing. Keep the
store offline if the latest authoritative state or the former writer's
status is unknown.

## Explicitly enable physical reclamation

Set these in the daemon's environment before starting a new process:

```sh
RABS_GC_RECLAIM=1 \
RABS_GC_INTERVAL_SECS=60 \
RABS_GC_GRACE_SECS=300 \
RABS_GC_MAX_LOCATIONS=64 \
rabsd
```

This is an operator opt-in to deleting eligible cache **files**, not just
retiring their metadata. Qualify the Rust tests and a controlled deployment
before enabling it on a valuable store. Installing the code does not enable
reclamation or restart any running daemon.

`RABS_GC_RECLAIM` accepts `1/true/on` and `0/false/off` (default off).
The interval and grace each accept 1–86,400 seconds (defaults 60 and 300).
The location limit accepts 1–1,024 (default 64). Invalid, zero, overflowed,
or non-UTF-8 settings refuse maintenance startup and emit
`janitor-gc-config-refused`; they do not silently disable a requested safeguard.
`RABS_QUOTA_BYTES` keeps its existing advisory meaning.

The worker waits one interval **after finishing** a pass. Slow I/O cannot queue
catch-up sweeps. Shutdown wakes that wait, stops further passes and joins an
already-started pass before releasing the store. Kernel filesystem calls and
metadata transactions are not claimed interruptible; joining slow I/O can
therefore delay shutdown. Steady-state scans and sweeps do not run on the
Asupersync control reactor, and no nested runtime is started.

## What can be reclaimed

The physical collector supports recorded, unpinned `raw-v1` and `deflate-v1`
blobs at their exact digest-derived paths under this mount's `blobs/objects`
namespace. It can reclaim a whole pack through its raw backing object only
when every member's protection permits it. Historical relative member locators
are normalized against the held root for protection and retirement; their
stored metadata keys remain unchanged.
It uses the existing GC planner and pin-reachability closure. Every unreleased
pin remains a root, including an expired pin that has not passed the separate
explicit reconciliation/release flow.

When a compiler result is published, the same transaction records the
manifest's references to its outputs, bundle, evidence, optional snapshot
and stored transcript. Later matching attempts add their own evidence.
Physical collection reports `publication-closure-unknown` and defers the
whole pass if a publication lacks its pin or an active publication pin
lacks the original references. Older stores can have this gap. An upgrade
cannot reconstruct missing references from a manifest pin alone. Keep
reclamation off for that store until its references can be verified.

A file needs two matching inode/version observations separated by positive
monotonic grace. Replacement restarts grace. Restart forgets the in-memory
observations and starts grace again; old tombstones or a wall-clock change
cannot shorten it. Newly pinned or reachable candidates are rescued.

Collection defers when the metadata lock is busy, coordinator authority is
absent, startup reconciliation refused serving, or any action generation is
still open. Any recorded quarantine, quarantined replica, or divergence
incident also defers physical collection. These deliberately broad holds
favor evidence retention over disk recovery in the initial implementation.

The collector requires a private CAS root and the original held mount-lock
inode, owned real parent directories, and a regular single-link file. It
refuses symlinked parents, hardlinked blobs, external replica paths, unsupported
encodings, and noncanonical digest/path spellings. It never walks or deletes
staging or quarantine trees, unregistered files, publication rows, object/edge
records, or pins. A pack member locator is never treated as a pathname to unlink.

The exclusive mount and CAS mutex serialize this operation with participating
writers, new action admissions, materialization and pin updates. This is **not**
a security boundary against another malicious process with the same UID.

## Crash behavior and evidence

An exact-location unlink intent is durable before any file is removed. The
containing shard directory is synced before its location metadata is retired.
An interrupted unlink retains recovery state. A later pass may roll forward
an absent location only when the matching intent exists and the current
protection checks still permit it. Absence without an intent belongs to startup
reconciliation, not to an invented successful collection.

`janitor-physical-gc` reports actual `unlinked_files`, their stored
`unlinked_bytes`, `recovered_locations`, observations and retained candidates.
Recovery of already-missing files is not counted as another unlink. Stored
bytes are not freed-block measurements: an open descriptor can retain blocks.
A late failure explicitly reports the already-unlinked prefix and leaves
remaining recovery state rather than claiming nothing happened.

Usage scans do not follow stable symlinks or count hardlinked files twice. They
are observational samples, not coherent snapshots. A failed, cancelled, or
oversized traversal reports `janitor-store-usage-unavailable`; partial data is
not published as zero usage. The traversal is capped at one million entries.

## Limits and qualification

The per-pass limit bounds physical operations and retained grace observations,
**not** the GC planner's full-index metadata snapshot and sorting. Large-store
planning can still hold the metadata mutex long enough to delay a compiler
consultation; this needs real-store latency qualification. Continuous active
builds or retained incident evidence can defer collection indefinitely.

This does not implement LRU eviction of pinned published actions, automatic pin
expiry/release, a hard quota guarantee, individual pack-member compaction, or cleanup of
unregistered filesystem orphans. It does not add remote Cargo dispatch.

```sh
rch exec -- cargo test -p rabsd --lib janitor --locked
rch exec -- cargo test -p rabsd --test janitor_gc_live --test janitor_reclaim_live --locked
```

The unit tests use real CAS/filesystem APIs with synthetic objects and clock
injection. The integration tests use the actual prebuilt `rabsd` binary, verify
that files disappear only in opt-in mode, retain a pinned blob, require repeated
passes, and reopen the mount after child shutdown. No nested Cargo build runs.
Run the Rust tests on the target build host before rollout. The bounded scrub
tests also cover corruption recovery, restart cursor continuity, foreground
deferral, cancellation, and independent GC and scrub schedules. Passing these
tests does not establish large-store latency or fleet behavior; those require
qualification against representative deployed stores and workloads.
