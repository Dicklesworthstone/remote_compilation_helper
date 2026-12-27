# Runbook: Build Disk Budgets

RCH assigns a disk growth budget to recognized compilation commands and explicit
job requests, checks that budget during worker admission, and supervises the
remote command while it runs. This supplements the existing disk allowance per
CPU slot. A slot alone does not establish that a particular build will fit.

[Issue #121](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/121)
reported a FrankenNumPy workspace test placed on `hz3` with approximately 33 GiB
free, or 3.7% of its filesystem. Its target directory reached approximately
21 GiB before the shared worker exhausted its disk. That failed partial output
is evidence of a large build; it does not prove that 21 GiB would complete it.

## How RCH estimates a build

The daemon combines the project identity, requested command, and recorded build
history. The exact history key includes command options and the validated Cargo
profile environment bound into the command before selection. A successful small
package check cannot establish the requirement for a different workspace test.

Without usable history, RCH starts with these cold footprint estimates.

| Command family | One literal package (`-p` or `--package`) | Other narrow commands | Broad build |
| --- | ---: | ---: | ---: |
| Cargo test, nextest, bench | 10 GiB | 12 GiB | 16 GiB |
| Cargo build, zigbuild | 8 GiB | 8 GiB | 12 GiB |
| Cargo check, clippy | 6 GiB | 6 GiB | 10 GiB |
| Cargo doc | 8 GiB | 8 GiB | 8 GiB |

The first three rows come from the footprint books of three dispatchers, read on
2026-12-22. They held 3,666 successful Cargo builds measured from an empty
output folder. The budgets below cover 93.4% of those builds, and 98.7% of them
grew by 24 GiB or less. The measurements include some space that other builds
used on the same disk, so the real share is higher. Few projects are behind the
numbers and none of them was built on a Mac. A build that needs more is stopped
once and then gets [at least twice the budget](#learning-from-completed-builds).

The broad flags are `--workspace`, `--all`, `--all-targets`, and `--all-features`.
These are command-based estimates, not a dependency graph or a prediction of
each crate's output. Other recognized command families have their own defaults;
an explicit job without a recognized compilation command starts at 16 GiB.

RCH reserves additional growth using this formula, rounded up to whole GiB:

```text
growth budget = ceil(estimated footprint + max(25% of that footprint, 2 GiB))
```

A request's explicit `disk_headroom_gib` can raise this minimum. It cannot lower
the budget below the estimate. A worker cap can reduce it. The worker's
free-space floor is added separately.

For a script, compare the uncapped estimate with an admission preview.
Replace the example ID with the project ID from `rch queue --json` and run
the preview in that project.

```bash
rch footprints show engine-5d919732 --command './run.sh'
rch admit --job -- ./run.sh
```

The estimate assumes `--job` for commands outside the compilation classifier.
With no usable history, the 16 GiB prior plus a 4 GiB margin yields 20 GiB.
The preview also accounts for explicit headroom, worker limits and the floor.

### Reading a worker's budget

Use `rch workers list --json` to check `max_build_growth_gib` on each enabled
worker. For a disabled Linux worker, use `rch workers policy nitro --json`.
Both commands read `workers.toml` and omit the field when no cap is configured.

Run `rch admit --worker nitro -- cargo build --workspace` from the project
to see the daemon's current decision.
The preview shows the selected worker's growth allowance and protected floor.
A conditional warm allowance also shows how much growth a fresh cold admission
would need. A refusal lists the daemon's disk reason for each affected worker.
The preview reserves no space. A failed disk preflight returns `defer`.
If the request fits after competing reservations retire, the daemon can
report a busy worker and recommend `queue`.

For example, a cold workspace build starts at 12 GiB. Its 25% margin adds
3 GiB, giving a 15 GiB budget. Releases up to 2.1.49 started at 16 GiB, which gave
the 20 GiB budget seen in [#154](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/154).
With `[selection] min_free_gb = 10.0` and no other reservations, 15 GiB requires
25 GiB free. The daemon rounds the floor up to whole GiB. A worker reporting
decimal GB displays the 10 GiB floor as 10.7 GB. `disk_gb_per_slot` controls
slot capacity independently of this calculation.

If measurements support a smaller limit, set `max_build_growth_gib = 12`
in that worker's `[[workers]]` entry in `workers.toml`, then run
`rch daemon reload`. The cap applies last, including to explicit headroom
and cold retries. In this example the new requirement is 22 GiB free.
The worker can stop a job that exceeds its allowance with `RCH-E330`.
Existing reservations keep their limits.

`rch --json admit` reports byte counts under `data.selection.worker.disk_budget`.
`max_growth_bytes` is the proposed allowance and `min_free_bytes` is the
protected floor. `uncapped_growth_bytes` records the previous allowance when
the cap reduced it. A missing budget from an older daemon gives no estimate.

### Learning from completed builds

History uses the largest unexpired measurement, preserving high-water samples
within a bounded window of eight samples per key and a 30-day age limit. The
footprint book is stored beside the history log as `history.footprints.json`.
The default location also gets a [copy that survives a reboot](daemon-restart.md#daemon-state-after-a-reboot).
A missing, expired, or unreadable book falls back to the conservative defaults.

Cold history learns attributed growth. A verified retained target pool is
excluded from the starting output charged to the command. A single command gets
an estimate below the default only from a successful measurement with an empty
baseline on an unshared disk. Failed builds, measurements with a nonempty
baseline and unshared free-space deltas can raise the estimate. A total output
size alone cannot establish growth.

The worker loses the complete measurement of a build when a file disappears
while it reads the output folder, or when there are more than 100,000 files.
Most large builds meet one of the two. It still knows how much the build grew,
and the daemon learns from that number. The drop in free space counts only if
the worker or the client does not report one, because builds of other machines
write to the same disk.

The default stops applying once the project has eight unexpired measurements of
the same command kind and scope. If the largest of them is below the default,
the estimate is that largest growth, or the command's own if that is larger.
A command that hits its budget gets the default back for its next run, or twice
the growth it was stopped at if that is more. So do the other commands with the
same packages, until six later runs with these packages have finished.

Command-family evidence is grouped by project, command kind, and scope (narrow
or broad). A narrow Cargo command that names its packages literally with `-p`
or `--package` also has a family for exactly that package set, in any order.
When the command needs family evidence, its package family takes precedence
over the project's narrow family. A package set without a fresh sample gets
the default, or less if the project's eight measurements are all below it. The
project's heaviest test does not raise it, not even after a stop.
`rch footprints show --command` lists the package family as a version 6 family
row whose command column shows its `-p` arguments. At startup the daemon builds
any missing package family from the measurements it already holds for that
package set's exact commands.

A measurement counts in full for 30 days only for the command it came from. For
the other commands of its package set or project, the estimate is the largest of
the seven newest runs and of all runs of the last three days. One heavy run
therefore stops raising their budgets once it is three days old and seven newer
runs have finished. `rch footprints show` still lists it as the family's
high-water mark. Releases up to 2.1.52 count it for all of them for 30 days.

A job that runs a shell script has a family for that script. The file name
counts, not the folder or the arguments, because both often name a new commit.
A script without a measurement of its own starts from the 16 GiB default, or
less than the largest job of the project if that is smaller. A command measured
before keeps its own figure, and new arguments get the largest measurement of
the script from the last 30 days, because the arguments can decide how much it
writes. `rch footprints show` lists these as version 7 script families, and
the daemon builds missing ones at startup too. A command that names no `.sh`
file still gets the largest measurement of the project's unclassified commands.
Releases up to 2.1.52 use that largest measurement for new scripts as well.

If a command hits its budget at the largest observed growth, its next cold
estimate is the largest of its package family, the default prior and 1.6 times
the growth it was stopped at, even after an earlier success. With the 25%
margin, 1.6 times makes the next budget twice that growth. For example, a
2 GiB cold success gets a 4 GiB allowance.
If the next run of a `cargo test -p core` stops at 5 GiB, the default of 10 GiB
is the largest of the three, and the next allowance is 13 GiB before worker
limits. In a project without measurements, a `cargo test` stopped at its 15 GiB
budget gets 30 GiB next, then 60 GiB. A tie at 5 GiB retains
the stop. The fallback ends when a larger measurement supersedes the stop
or the stop expires. Hitting a growth limit does not trigger an automatic
retry.

A command without a package set takes the project family instead: if that
measured 32 GiB, its next allowance is 40 GiB. Releases up to 2.1.52 do this for
package sets too. On 25 December 2026 a set stopped at 14 GiB waited that way for
49 GiB, which no Linux worker could promise, so no run could correct the figure.

### A build that outgrows its budget

A running build that writes more than its budget is not stopped at once. The
worker asks its own ledger for a larger budget, half as much again each time,
while the build goes on. The ledger agrees only if the free space covers the
new budget, half of what the other running builds may still write, and the
protected floor. A new build is stricter: it starts only if the free space
covers everything that the running ones may still write.

Half is nearly always enough. Of 1,028 builds on 24 and 25 December 2026, one in
ten wrote more than half of its budget. If the disk fills up after all, a build
whose larger budget uses space that others have reserved stops before them, 4 GiB
above the point where every build on the disk is stopped.

An answer can take up to 30 seconds. Until it comes, only the protected floor
stops the build. A build that has ended needs no answer: it keeps its result if
it stayed within the limit.

The daemon sets the limit for this: four times its whole cold estimate.
`max_build_growth_gib` caps it, so with that setting a build never gets more
than the operator allows. The build is stopped with `RCH-E330` and reason
`growth` when it reaches the limit, when the ledger refuses, or when it has to
stop before the others. The message says which of these it was.

The receipt of a build that got more shows `granted_growth_bytes` next to
`max_growth_bytes`, the budget it started with. The daemon learns its growth, so
the next build of that command starts with more. The daemon, the client and the
worker must all support this. With an older version of any of them, a build is
stopped at its first budget as before. Admission previews show only the budget
a build starts with.

A build starts on its whole cold estimate. The daemon of 2.1.51 starts it on
half of that if it can get more later (`bd-xpan4.6`). From 24 December 20:35 to
25 December 2026 03:50 UTC, ten workers turned far fewer builds away for disk
space than before, 36 beside 1,028 started ones. But they stopped 11 of those
1,028 for their growth, more than the one in a hundred allowed beforehand. Each
of the eleven disks still had at least 26 GiB free; nine of the builds had been
refused more because others had reserved the space.

### Retained Cargo pools and incremental admission

[Issue #132](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/132)
reported 81–95 GB retained target pools charged repeatedly against approximately
220 GB free, although each incremental check added only hundreds of megabytes.
The daemon now maintains separate, versioned incremental observations for the
exact project, command, and worker endpoint. The book retains at most eight
pools per key and eight samples per pool, with the same 30-day expiry and
high-water policy as cold history.

A successful observation first establishes a pool anchor. A subsequent
successful observation must begin at that exact anchor before its additional
space can qualify a smaller reservation. The worker binds a pool to its physical
target path, boot, device, inode, and a fingerprint of the tree's names, inodes,
modes, sizes, and modification and change times. Equal directory sizes do not
prove equal retained state. Reading files does not invalidate the fingerprint;
changing or replacing them does. Metadata collection is capped at 100,000
entries. Incomplete, changing, oversized, or expired evidence cannot authorize a
smaller reservation.

Block counts are not part of the fingerprint, because they change without a
write. The kernel allocates a file's last blocks when it flushes the file, up to
half a minute after the build that wrote it. After one 2.0 GiB build on ext4, 55
untouched files that hold 968 MiB gained 240 KiB of blocks this way. A pool that
holds more than its proof is therefore still admitted, and the difference counts
as unproven baseline. A pool that holds less gets a cold reservation; that is
the usual case on btrfs with compression, where flushing shrinks new files.

Several commands usually build in one target folder. When a build changes the
folder, rchd withdraws the proofs that other commands hold for it. Those commands
get a cold reservation at once instead of a warm one that the worker would refuse.

Incremental observations conservatively charge:

```text
unproven baseline = total starting output - verified starting target pool
measured requirement = unproven baseline
                     + max(peak new/modified output, peak free-space decline)
```

Only the verified target pool receives retained allocation credit. Source trees
and other cache/output roots remain charged. New or modified inodes are counted
without subtracting old artifacts that disappeared concurrently. Rewriting an
existing inode can charge its entire current allocation, even when its final
size is unchanged. An inode whose mode, size, and times are unchanged is charged
only for the blocks it gained. The same holds for a file with several names when
only its inode change time is new: adding or removing a hard link sets that time,
as Cargo does with the packs its Git checkouts share.
Other writers can inflate the free-space decline;
RCH never divides shared usage into unsupported per-job estimates. The minimum
measured footprint remains 1 GiB, followed by the ordinary growth margin and
protected floor.

The proof covers the selected target, not every directory with a cache-like
name. Large sibling target pools inside the scanned source tree remain part of
the unproven baseline and can limit the reduction. They are not deleted or
silently excluded. This is a conservative scope limit when several retained
pools share one source mirror.

The smaller reservation carries its qualifying pool proofs and the cold
fallback requirement in durable ownership. The worker verifies a matching pool
before admission and launch. A mismatch or an unfunded current source/cache
baseline requires a **new cold reservation**; the worker cannot enlarge its
allowance independently. After confirmed release, `rch exec` refreshes capacity
and permits one cold reselection. A failed refresh does not waive freshness.
An ordinary positive client headroom request remains a minimum and permits
verified warm-pool credit. The client marks the cold retry explicitly and omits
warm capability on that request, so concurrently learned cold requirements
cannot turn the retry into another conditional reservation. Admission previews
use the same minimum and warm capability as ordinary durable execution.

New ownership snapshots use format version 3 so an older daemon cannot silently
discard the warm condition and restore a discounted reservation as unconditional.
The current daemon accepts legacy versions 1 and 2 only for cold reservations;
conditional reservations require the complete, validated version 3 state.

If the cold retry must queue, its durable row binds the exact previous remote
attempt's completion receipt. An older receipt cannot stand in for the new
waiter during cancellation, remove it on an unrelated ownership write, or
release another active attempt. Recovery verifies the same wrapper, project,
command, and predecessor ID; ambiguous legacy queued/terminal overlaps still
refuse recovery. The predecessor receipt is retained while that waiter needs
it. Older readers reject this additional queue field instead of discarding the
retry relationship.

Warm execution is currently limited to durable `rch exec` with ordinary,
single-root Cargo source synchronization. Its rsync receiver runs under the
same disk supervisor, using the selected reservation throughout upload; compiler
execution then verifies the exact target pool and takes a fresh capacity sample.
Canonical repository convergence is skipped on this path. Clean overlays and
source-content receipts ask for a cold reservation from the start. A build with
several source roots learns that only after its worker is selected: it returns a
warm reservation before uploading, asks that worker once for a cold one without
waiting, then queues for any worker the caller allows. Its later retries ask for
cold budgets too. Legacy hook clients keep cold admission. A started command or
uncertain source cancellation never authorizes replay.
If the source receiver cannot establish its bounded initial allocation map, it
refuses before rsync rather than proceeding with only a net-size measurement.
That preparation failure retains the existing cancellation/recovery path; it
does not manufacture a compiler completion or a retryable pool receipt.

Failed, cancelled, incomplete, or unreliable observations remove warm eligibility
without erasing larger measured bounds. Recovery must establish and match a new
successful anchor. Old installations therefore need two qualifying successes
before receiving a warm allowance; a worker that cannot fit even one cold
reservation remains conservatively refused. Deleting or manually shrinking
history is not a substitute for trustworthy observations.

### The 21 GiB incident and smaller controls

With the default 10 GiB floor and no other active reservations:

| Available evidence | Growth budget | Required free space | Disk-budget decision with 33 GiB free |
| --- | ---: | ---: | --- |
| No history for `cargo test` | 15 GiB | 25 GiB | Admit if the other worker guards pass |
| Workspace test with only a failed 21 GiB partial output | 27 GiB | 37 GiB | Refuse this worker |
| Workspace test stopped by its budget at 21 GiB | 42 GiB | 52 GiB | Refuse this worker |
| Hypothetical successful exact-command measurement of 21 GiB | 27 GiB | 37 GiB | Refuse this worker |
| Successful exact-command measurement of 2 GiB | 4 GiB | 14 GiB | Admit if the other worker guards pass |
| Cold ordinary `cargo check` | 8 GiB | 18 GiB | Admit if the other worker guards pass |

The small control does not require pretending the reported failed build
succeeded. It uses separate, successful output evidence. These rows describe the
per-build admission calculation; slot availability, health, capabilities, and
the disk-pressure policy still apply. With 33 GiB free at 3.7%, the disk
thresholds produce Warning under the default 25 GiB cap. The larger growth
budgets in the table are still refused.

## Reservations and fresh capacity

Admission requires all of the following:

- A valid build-filesystem free and total capacity sample. Generic `/tmp` disk
  telemetry alone is insufficient when the actual build storage differs.
- A current worker endpoint, probe generation, and transport generation, with
  a sample no older than 90 seconds. CPU telemetry and pressure reevaluation
  do not refresh disk age.
- Enough free space for the new growth budget, every active growth reservation
  on that worker, and the largest applicable free-space floor, counted once.
- Working durable ownership accounting. An accounting failure prevents new
  guarded admission.

If active disk-budget ownership cannot be restored safely at startup, the
daemon stops and retains the original snapshot. Invalid or mislabeled snapshots
must not shed their reservations, protected floors, or conditional allowances
through legacy quarantine recovery. Restore verified ownership before retrying;
clearing the ledger does not establish that the old work stopped.

Selection previews and the authoritative admission check use the same budget.
The authoritative check and reservation update share the ownership lock, so
concurrent selections cannot independently spend the same available headroom.
Active reservations stay whole even after their output consumes disk space.
This deliberately conservative accounting can reduce concurrency on a busy
worker; observed growth is not credit for another job.

Completing a job releases its reservation once, but does not claim its artifacts
have been deleted. Before the released allowance can fund another admission,
a new capacity probe must start strictly after completion. A probe already in
flight at completion is insufficient. Interrupted or unconfirmed ownership
remains reserved through retries and recovery; elapsed time or a reused PID is
not evidence that the old work stopped.

When fresh capacity proves that a request fits by itself but competing owned
reservations prevent admission, selection reports the worker as busy. With
queueing enabled, the request enters the same durable wait queue as a request
waiting for CPU slots. It retains the original deadline and cancellation
identity and does not hold CPU slots while waiting for disk. Other suitability
checks still apply; Critical pressure, insufficient capacity for a single
request, and missing observations remain refusals, and so does expired or
superseded evidence for a new request.

An existing queued request keeps waiting when its worker's last sample showed
room for that request by itself but is no longer current: taken before a
competing owner's confirmed completion, older than its age limit, or superseded
on the same endpoint, for example while the worker's capacity probes time out.
This permits waiting only: the old observation cannot fund admission, and the
request still leaves the queue at its own deadline. A last sample too small for
the request by itself is refused. When no worker is otherwise admissible, queued
requests and new requests both trigger one bounded disk-capacity refresh pass
per eligibility round for workers with stale capacity. A queued request does not
depend on another build completing, a new project arriving, or a background
health check to request this probe.

The durable queue waits one second between selection rounds, or up to five when
more than 50 builds wait, retaining its original deadline and cancellation
identity. Each refresh uses the shared SSH
pool and the selection refresh budget (15 seconds per phase and 31 seconds
overall at the default timing scale, subject to the global control-timeout
cap). If another probe is already running for the worker, selection skips the
overlapping probe and can retry on the next queue iteration. A failed probe
permits continued waiting only while the old observation still satisfies the
age, generation, and individual-capacity requirements above; it never
authorizes admission.

After a successful refresh, every admission check runs again. A probe must
start strictly after the latest budget release and prove enough current space,
including retained artifacts, remaining owners, and the protected floor,
before the waiter receives a reservation. A probe started before completion
is insufficient even if it finishes afterward. If another completion
invalidates the refresh, a later queue iteration can probe again; the current
round does not loop indefinitely. Queue timeout or cancellation still ends
the wait.

A connection loss invalidates earlier capacity measurements, including copies
already held by an admission attempt. Reconnecting or re-enabling a worker
does not restore those measurements or clear its reservations. Guarded
admission requires a fresh capability probe; successful health recovery
already schedules that probe. A probe started before the connection loss
cannot establish recovered capacity.

The worker checks capacity again immediately before launching the command. Its
private, locked ledger at `/var/tmp/rch-build-disk-<uid>` coordinates guarded
jobs using the same Unix account, including jobs from different dispatchers.
It charges each live build's budget on each involved filesystem, less what the
build has written, and preserves the largest active floor. Entries are retired
when the recorded boot has changed
or the process group has no executing members, not by a timeout or a partial
directory scan. Do not remove this ledger to manufacture free capacity.

What a build has written is missing from the free space already. Holding it back
a second time would keep usable space idle, so each supervisor publishes how much
its output has grown, in `written-<group>` beside the ledger, after every walk of
the output. The count is the smaller growth of the last two complete walks, so
files that were deleted again do not count. For example, a build with a 20 GiB
budget and 15 GiB written holds back 5 GiB.

Admission trusts these counts only as far as the disk confirms them. What the
disk has gained since a count is taken off again, because the build may have
deleted files. All counts together never reduce the charge by more than the free
space has fallen since those builds were admitted. One case stays open until the
next walk, usually a few seconds later: a build deletes files just as other
programs write the same amount. The floor and the supervisors, which stop a
build that comes too close to it, cover that.

A build is charged its full budget when its count is
missing or older than 60 seconds, when a walk was incomplete, when its output
lies on several filesystems, or when its supervisor is older than this feature.
A worker program without the feature that admits a build charges full budgets
too.

On Unix, `rch-wkr capabilities` can report `build_disk_reservations_v1`.
Each row gives, for one distinct project or staging filesystem with
reservations, the available bytes, what live builds may still write
(`reserved_bytes`), what they have written of their budgets (`written_bytes`,
left out when zero) and the largest live floor.
Aliases on the same filesystem count once. The probe checks the boot and
process groups, reads the ledger without taking its writer lock and discards
a snapshot that changes during the census. Missing or empty ledgers produce
no rows. An unreadable ledger or incomplete census adds a probe warning.

Upgrade both `rch-wkr` and `rchd` to use these rows before source transfer.
Each filesystem must cover live growth, the new budget and the largest
applicable floor. Local jobs still uploading or first reporting execution
since the probe began count toward that limit too. For example, 42 GiB free
with 15 GiB reserved and a 10 GiB floor leaves 17 GiB for growth. A 20 GiB
request can wait or use another worker.

A worker whose `remote_base` lies on a network share has two build disks:
isolated and clean-overlay builds write to the share, mirrored builds to the
projects disk. Such a worker adds `separate_staging_disk_v1` to its report. Its
`reservation_row` is the index of the share's row and is left out when no live
build reserves space there. The daemon then judges a build by the disk it writes
to: its free space, that disk's row, and its own builds and any refusal hold
there. For example, a worker with 40 GiB free on the projects disk and 450 GiB
on the share takes isolated builds that do not fit on the projects disk. A build
whose disk is not known, for example one recovered from an older record, counts
on both. What a build writes to a share does not train its disk estimate,
because other hosts write there too; its supervisor's own measurement still
does.

On Linux the same holds for a `remote_base` on a tmpfs, so a worker can take
isolated builds in memory for which its projects disk has no room. What lies
there takes RAM, and the worker's memory limit for builds does not know that:
give the tmpfs a size (`size=`) that leaves the running builds enough.

Without that field every build is held to the smaller of the two disks and to
the reservations on both. This is the case with an older `rch-wkr`, and on
purpose when both folders are on local disks, both on shares or both in memory.
ZFS datasets, Btrfs subvolumes and APFS volumes look like separate devices but
share one pool of free space. The pressure levels still follow whichever disk is
tighter, so a nearly full projects disk takes the whole worker out of the pool.

A build that uses Cargo also needs its whole budget on the filesystem of the
worker's shared Cargo cache: its `$TMPDIR`, else `/data/tmp`, else `/tmp`. If
that is none of the filesystems above, the worker reports it as
`cargo_cache_disk_v1`, with the same numbers as a row and also while no build
runs there. The daemon then turns such a build away before its source is sent,
instead of having the worker refuse it afterwards. Commands without `cargo` in
them do not use the cache and are not held to it, nor are isolated builds on a
worker with a `remote_base`, which keep their cache there. A full cache drive
does not count toward the pressure levels.

The same snapshot reports CPU slots as `build_cpu_reservation_v1`: the capacity
the worker admits builds against and the slots its live builds hold, for every
dispatcher. The daemon subtracts its own builds that ran there when the probe
started and treats the rest as others'. A request that does not fit beside them
and this daemon's builds waits or goes elsewhere. For example, a worker with a
capacity of 10 reports 9 slots held. This daemon runs a 4-slot build there, so
others hold 5 and 1 slot is free. If that build were still uploading, and the
worker held no room for it (see below), others would hold all 9 and the worker
would be full. A worker filled by others shows
free slots of 0 even when this daemon has nothing there. A build of this
daemon's that launches during the probe can count twice until the next one. A
build that is just about to launch can hide the same number of others' slots
until a later probe; the worker's own check at launch still refuses what does
not fit. A report older than 90 seconds, or from before a reconnect, is not
used.

Clean-overlay builds of one target pool share a source folder on a worker and
run there one at a time, whichever dispatcher started them. The snapshot lists
the pools of live builds as `build_overlay_pools_v1`, eight hexadecimal digits
each. The daemon leaves out the pools of its own builds that were there during
the probe. It sends a build of any other listed pool to another worker, or keeps
it in the queue with the reason `project.lanes_full`. Such a build used to be
sent anyway and waited for the folder with its slots reserved. This needs the
feature in `rch-wkr`, in this daemon and in the `rch` that started the other
build. Two dispatchers that choose a worker between two reports can still meet
there; the second build then waits for the folder as before.

The daemon also enforces its own reservations and any refusal hold independently.
Older running jobs and the hold can overlap the ledger, which has no dispatcher
identifiers. The probe cannot guarantee a slot during a concurrent launch.
The locked worker check remains authoritative. Pressure, cleanup and footprint
learning continue to use measured free space.

With older workers or an unavailable snapshot, the daemon still uses raw
capacity and its own accounting. After a confirmed refusal before launch,
the daemon holds the least space the ledger must have held beyond its own
reservations: the sampled free space plus 1 GiB, less its remaining
reservations on that disk, the refused growth and the largest floor. Admission
charges that hold like an active reservation. A build of the
refused size goes to another worker or waits, a smaller one can still use the
worker, and pressure and cleanup keep the measured free space. The daemon logs
each hold as `Holding worker disk space other dispatchers reserve`. The
refusal's reason is not reported to the daemon, so a pre-launch
`monitor_unavailable` refusal is held the same way.

The hold ends when a probe that started after the refusal reads the worker's
ledger, because its rows then show what others really hold. A row, or
`build_cpu_reservation_v1`, shows that the ledger was read. Otherwise the hold
ends after 10 minutes.

There is one exception. A report can show room for the build that was just
refused, because another build left in the meantime or because reports miss the
cause: a launch also checks filesystems that they do not cover, for example a
Cargo cache on its own drive. The first such report still ends the hold. If a
build placed there in the 10 minutes after it is refused too, and the report
after that refusal again shows room, later reports no longer end the hold: it
lasts 10 minutes from the last refusal that renewed it. A refusal with a
shortfall renews the hold if that shortfall is at least as large as the space
held, or if its build was placed in those 10 minutes after the first report. If
the ledger explains that refusal, the hold ends and this count starts again.

### Room held during the upload

An upload can take minutes, and a build of another dispatcher could fill the
worker meanwhile. The worker then refused the launch after the whole upload.
`rch exec` therefore asks the worker for the build's disk budget and CPU slots
as soon as it has the source locks, before it uploads anything. The worker checks
its CPU slots and the disks of the source and the target folder:

- **There is room.** `rch-wkr disk-supervise … hold` writes an ordinary ledger
  entry and stays connected. At the launch the build's supervisor replaces that
  entry with its own in one step, so no other build can get in between.
- **There is not enough room.** The refusal is the same as before a launch, but
  nothing has been uploaded. As after a refused launch, the build goes to
  another worker or waits if it has a try left, and otherwise ends with exit
  code 120.
- **No answer within 20 seconds, or a worker that cannot hold room.** The build
  uploads as before, and the worker decides at the launch.

The worker frees held room when the client disconnects or is silent for 90
seconds. `RCH_TIMING_SCALE` changes both times. The daemon learns from the
build's heartbeats that the room is held and counts it once. A daemon older than
the client counts it twice until the launch, so it may let another build wait
longer than needed.

What this does not do:

- Other builds cannot use the held slots and space while the source uploads.
- If the worker first installs a build's Node dependencies, that installation
  takes the room over. The build then asks again at its launch, and another
  build can come first.
- The launch also checks disks that hold neither source nor target, such as the
  one with the Cargo cache. It can still refuse for those.
- The upload itself uses disk space, and the budget stays held in full. Other
  builds write meanwhile too. The worker allows for that at the launch: beside
  the floor and this build's budget, only half of what the other builds may
  still write has to fit. With less free space it still refuses the launch.
- A warm budget is reserved by its own upload, as described above. Only the CPU
  slots are held for it here. The upload's own entry adds one slot to them.
  Workers up to 2.1.50 count each such upload as 8 slots.
- Windows workers, `--sync-only` and builds without a disk budget or CPU slots
  are not covered.

## Runtime enforcement and failure handling

The supervisor measures allocated blocks in the remote workspace and the managed
Cargo target, temporary, and Go output/cache directories supplied by the
execution plan. It checks available space on every filesystem containing those
roots. Both SSH and direct `rch-wkr execute` supervision include the working
directory in the output scan. Physical directory identities are verified;
symlink output roots, replacement roots, scan failures, and unaccounted
filesystem changes cannot silently become zero usage. Hard links and nested
output roots are deduplicated within a scan.

Tests may deliberately create unreadable files or directories. Regular files
are counted from metadata without opening their contents. Permission-denied
descendants are skipped when their metadata or directory entries cannot be
read; any allocation already measured still counts, as does other visible
output. Required output roots, filesystem probes, and other I/O failures remain
mandatory checks. The independent filesystem capacity samples continue to
enforce the free-space floor, and a later monitor failure reports the last
available sample instead of replacing it with zero.

A permission-incomplete scan reports `output_complete: false` for the entire
job. It can still confirm command completion and preserve the command's exit
status, but its partial byte count cannot teach a smaller disk requirement or
establish a reusable target-pool fingerprint. Restoring permissions later in
the same job does not retroactively certify its earlier peak.

Dispatcher-managed Cargo execution also includes the worker's durable
`rch-cargo-cache-<worker>` home, an explicit literal absolute `CARGO_HOME`
override, and physical destinations of their `registry` and `git` redirects.
The client captures the original command before shell wrapping; the monitor
resolves the default cache from the worker's canonical `RCH_CH_BASE`, before
client environment forwarding or a change of working directory. Redirects and
physical directory identities are rechecked during scans and free-space
sampling. Every resulting filesystem participates in reservation and floor
checks.

The same captured cache plan controls launch isolation and cache-base selection.
Source paths and generated wrappers that happen to contain `cargo` cannot add
a managed Cargo home after the original command selected no cache. Explicit job
scripts retain their original admission and environment rules; RCH does not
infer hidden Cargo invocations from script contents.

Existing Cargo cache bytes receive no target-pool credit. They remain an
unproven baseline, and an unfunded cache requires cold readmission before the
workload starts. New cache allocations count even if target cleanup masks
their filesystem free-space change. A dynamic, relative, removed, or otherwise
unresolved Cargo home refuses before launch with `monitor_unavailable` and no
learning receipt; a larger cold allowance cannot resolve an unknown output
scope. Cache preparation creates only the bounded home/registry/git
directories; their parent trees must already exist.

Each build walks its outputs every two seconds, and a walk that outlives its
deadline (30 seconds, or longer as described below) stops the build. A shared
cache past 25,000 entries is
therefore left out of that walk: one holding 600,000 entries took 30 seconds to
walk cold on an idle worker. Such a cache still participates in reservation and
floor checks, and its redirects are still verified, but its bytes are neither
charged to the build nor held against a warm admission. New downloads into it
are bounded by the free-space floor rather than by the growth budget, and a
usage receipt's peak growth omits them.

Direct `rch-wkr execute` remains cold-only and rejects conditional warm
budgets. Its existing inherited Cargo/Rustup home probes protect filesystem
floors, but do not provide the dispatcher's cache-output attribution or resolve
command-local home overrides. Arbitrary build-script destinations remain
outside the declared output scope.

The initial output size is the baseline. Runtime accounting tracks new and
modified allocation as well as positive net growth, so concurrent cleanup cannot
erase observed new output. A conditional warm execution also charges its
unproven baseline. Receipts retain total peak output for cold history and carry
optional incremental evidence separately from confirmed completion. Runtime
checks currently use a 250 ms control interval,
approximately two-second output scans, a one-second free-space probe deadline,
and a 30-second output-scan deadline. Scans run separately from free-space
sampling. A scan that is not done after one second gets seven more threads,
because on a network share every lookup waits for the server. An independent
guardian stops the owned process group if supervision or its heartbeat is lost.

A saturated disk answers late without being short of space, and a started build
cannot be replayed, so both running deadlines stretch while the last evidence
still shows the disk is safe. A free-space probe may take as long as the previous
sample covers every protected floor and buffer at an assumed write rate of
8 GiB/s, up to 30 seconds. An output walk may take up to five minutes while free
space has fallen by less than the growth budget since admission, which is the
loss that admission had already reserved. It may also take that long when the
growth proven by the last complete walk, plus everything free space lost since
the sample taken before that walk began, stays within the budget. Other builds'
writes before that walk then no longer cut it short. Each new free-space sample decides
again; without that evidence, the one-second and 30-second deadlines apply.
Before launch only the first output scan may run on, up to five minutes: every
30,000 entries it has looked up allow it another 30 seconds. A disk that hardly
answers does not get that far, so the build is refused there and can go to
another worker.

A network share mounted `soft` reports a late answer as an error of the one
lookup that waited for it (`Operation timed out`). Probes and walks then look
again until their deadline, so only a share that stays away longer ends the
build.

A complete usage receipt certifies that execution ended, remaining writers
stopped, and the final output scan passed. It also binds the original exit
status. Completion does not imply a successful build: ordinary nonzero compiler
or test exits are preserved, and only exit zero may establish a smaller learned
footprint. A missing or mismatched status follows uncertain-execution recovery.

The free-space stop threshold includes the configured floor and an extra buffer:
at least the smaller of 256 MiB and one-sixteenth of the growth budget, with a
one-byte minimum, raised when the observed aggregate write rate requires more
room. The rate component reserves roughly two seconds of the measured decline
in free space, counted at no more than 8 GiB/s. Reaching this threshold or
exceeding the growth budget stops the owned build group and preserves its output
for diagnosis and recovery.

A build can also write in a folder of its own, outside the ones it was given.
The growth budget does not cover that, but the space is missing for the other
builds. On Linux the supervisor therefore looks for such folders: a process of
the build works in one, and it was made after the build began, by the same
account and on a watched filesystem. It counts them every five seconds, or less
often if a count takes long. When the build's growth and these folders together
exceed its budget, the build stops 4 GiB earlier than the threshold above, so
before the others. While the disk has more room than that, it goes on. The usage
receipt gives the most these folders have held as `elsewhere_bytes`, and the
failure names the largest one. If a build needs that much space, let it write
below `$TMPDIR`, or state the need with `compilation.disk_headroom_gib`: then
the space is reserved before the build starts.

Typed failures use **`RCH-E330`** (`BuildDiskBudgetExceeded`):

| Evidence | Recovery behavior |
| --- | --- |
| Exact `cold_required` refusal before compiler launch | After acknowledged release, `rch exec` permits one fresh cold selection. Unsupported source modes make this decision before any source-content receipt or upload. |
| Confirmed refusal before command launch (`started: false`) | After the daemon acknowledges release, RCH may select another eligible worker while excluding the refusing worker. If the others are only busy, it waits for one after `admission`, or after `monitor_unavailable` when the disk check or the reservation lock ran out of time. If no other worker can take the build, it waits again for the workers that refused it with `admission`. Each wait uses one retry, or later one of the five extra ones, and has the full queue limit; `RCH_QUEUE_WHEN_BUSY=0` turns waiting and the extra retries off. Exhausting alternatives reports E330. |
| Command started, or spawning it may have started it (`started: true`) | Stop the owned group and report the failure. Do not automatically replay the command locally or on another worker. |
| Missing or invalid receipt, unknown execution state, or unacknowledged release | Retain uncertain ownership and use the existing no-replay recovery path. A transport error does not prove a safe pre-start refusal. |

The detailed reason distinguishes `cold_required`, `admission`, `growth`, `free_floor`,
`monitor_unavailable`, and `interrupted`. A confirmed `free_floor` failure also
feeds the existing worker disk-pressure recovery path. Exceeding one project's
growth budget does not by itself prove the entire disk is full.

For `monitor_unavailable`, look at `detail` before retrying. An error such as
`stat output[0]` concerns the target directory itself. Subsequent output
indices follow the distinct declared outputs and then any Cargo cache roots
included in the walk. An error such as `open probe[1]` concerns the second
free-space probe. Probe indices follow the submitted probe list, then any
output and cache roots absent from that list. Both lists start at zero.
These labels identify the operation without publishing the path. Check for
a moved or replaced mount or directory. Keep the original ownership records.

## Worker requirements

Deploy a matching native `rch-wkr`. On the worker, `rch-wkr disk-supervise
probe` should print `rch-wkr disk-supervise v1`. Shared CPU admission also
requires `probe-cpu`, and large command scripts require `probe-script`.

Linux requires procfs in the active PID namespace, readable kernel boot and
process-start identities, and `setsid` for the tracked SSH launch. macOS uses
`rch-wkr setsid` together with native boot-session and process information.
The accounting directory and receipt locations must support the required Unix
permissions, locking, and atomic replacement operations.

Missing worker support or unverifiable process identity refuse guarded
execution before the workload starts. If monitoring
becomes unavailable after launch, the job is stopped and cannot be replayed
automatically. Linux uses pidfds where available to terminate surviving
background descendants safely. Kernels without pidfd support and macOS fail
closed when such descendants require cleanup without a safe individual-process
signal mechanism. Ordinary foreground completion does not require that fallback.
See [worker recovery](worker-recovery.md) for ownership and cancellation recovery.

### Windows workers

Windows workers have no build disk supervisor, so they get a reduced check.
Right before the workload starts, the worker measures free space under each
build root with Git Bash `df`. The build is refused with a `started: false`
`RCH-E330` receipt unless that space covers the job's growth allowance plus the
protected floor. The reason is `admission` when the space is too small and
`monitor_unavailable` when it cannot be measured. A warm budget must cover its
cold allowance, because the check cannot prove the target pool. A build that
passes prints one `[RCH] warning:` line saying that growth during the build is
not limited. The worker then runs the build without stopping it at its budget
and without reporting usage for footprint learning. Concurrent builds on one
Windows worker are bounded only by the daemon's reservation ledger, which uses
the daemon's own disk telemetry.

## Configuration and diagnosis

The existing selection settings remain independent controls:

```toml
[selection]
min_free_gb = 10.0
disk_gb_per_slot = 10.0
disk_warning_free_ratio = 0.12
disk_warning_ratio_cap_gb = "uncapped"
disk_critical_free_ratio = 0.05
disk_critical_ratio_cap_gb = 25.0
```

Despite the legacy `gb` names, these capacity calculations use GiB.
`min_free_gb` defines the per-build protected floor and is rounded up to whole
GiB for the budget sent to the worker. Omitting it retains the 10 GiB default.
An explicit `min_free_gb = 0.0`, or `None` in a programmatic `SelectionConfig`,
opts out of that configured floor. It does not disable growth budgets, shared
reservations, runtime write-rate buffers, per-slot derating, or the separate
critical disk-pressure rules. Invalid negative or non-finite floors cannot
silently remove protection.

`disk_gb_per_slot` remains a positive allowance for deriving effective slot
capacity; changing it does not override a particular project's growth budget.
The separate critical ratio rule requires both free ratio at or below
`disk_critical_free_ratio` and free GiB at or below `disk_critical_ratio_cap_gb`.
The defaults are 5% and 25 GiB, including on a dispatcher without a config file.
Thus a 900 GiB disk with 30 GiB free can retain slots, while the same disk at
8 GiB free still triggers the independent 10 GiB critical floor. Existing
small-filesystem and `/tmp` rules still apply. Stale or unavailable build
storage telemetry, outstanding reservations, and an authorized budget that
cannot fit still refuse admission regardless of the cap.

An explicit numeric cap remains authoritative; `disk_critical_ratio_cap_gb =
"uncapped"` retains an unconditional ratio rule. Programmatic `None` and JSON
`null` have the same meaning and serialize as `"uncapped"` so configuration
edits cannot silently reinstate the default cap. `rch config get
selection.disk_critical_ratio_cap_gb --sources` reports the value and its source;
`rch config set selection.disk_critical_ratio_cap_gb uncapped` selects the
stricter mode. Numeric caps must be finite and at least 10 GiB. The CLI rejects
invalid values before writing; invalid numeric file settings make the daemon
use the stricter uncapped rule and log the reason.

The warning ratio is separately configurable. Its defaults retain the previous
12% warning with no absolute cap. For a large build disk, for example:

```toml
[selection]
disk_warning_free_ratio = 0.07
disk_warning_ratio_cap_gb = 50.0
```

This warns on the ratio only when the disk is at most 7% free **and** has at most
50 GiB free. A 1,900 GiB disk with 171 GiB available therefore avoids the ratio
warning. The independent 25 GiB warning floor, 10 GiB critical floor, critical
ratio, memory/I/O pressure, `/tmp` safety floor and build reservations remain
active. Warning caps must be finite and at least 25 GiB, or `"uncapped"`.
Ratios must satisfy `0 < disk_critical_free_ratio < disk_warning_free_ratio < 1`.
The `[remediation.disk_pressure] warning_avail_pct` setting is validated but
does not affect daemon selection, whose disk-warning thresholds come only from
these `[selection]` settings.

Use `rch config set selection.disk_warning_free_ratio 0.07` and
`rch config set selection.disk_warning_ratio_cap_gb 50` to edit the dispatcher
config, then `rch daemon reload`. The reload reports whether the disk policy
changed, and worker assessments adopt it on the next monitor cycle (within
30 seconds). Automatic config watching and SIGHUP use the same reload path.
Invalid reloads preserve the last installed policy. Removing a config file
also preserves that policy; reset the keys or write an explicit configuration
to restore defaults. `rch config get selection.disk_warning_ratio_cap_gb
--sources` shows the effective setting and where it came from.

The four disk ratio/cap settings reload without restarting the daemon. Other
selection settings, including the protected floor and per-slot budget, still
require a restart. The startup log records the effective thresholds. Update
the dispatcher, daemon, and worker together: a new dispatcher talking to an older
daemon uses a conservative cold command budget and a 10 GiB floor, without the
new daemon history policy.

To investigate a refusal, inspect the selected worker and the daemon's capacity
observations:

```bash
rch workers probe hz3 --verbose
rch workers list --verbose
rch status --remediation
```

`disk_headroom_unknown` means a valid build-storage sample or durable accounting
is unavailable. `disk_headroom_stale` requires a current daemon probe, including
the probe-after-connection-change and probe-after-completion rules.
`disk_headroom_insufficient` reports the free
and required GiB, including active reservations and the floor. Its text says so
if the space is missing on the drive of the worker's Cargo cache. Inspect space on
the actual remote build and target filesystems, and allow confirmed completion
and a fresh probe to update capacity before diagnosing a retained reservation
as a leak. Use the [worker recovery runbook](worker-recovery.md) for uncertain
process ownership; do not kill a process using only an old numeric PID.

`disk_headroom_reserved` identifies a request that fits alone and can wait for
competing reservations. `disk_headroom_awaiting_probe` identifies an existing
waiter awaiting a fresh sample after a completion, an expired sample or a
superseded one. Neither diagnostic waives disk
admission or reserves CPU capacity.

Callers can reduce artifact size with validated Cargo profile settings such as
`CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_PROFILE_TEST_INCREMENTAL=false`.
See [forwarding Cargo artifact-size settings](configuration-troubleshooting.md#forward-cargo-artifact-size-settings)
for accepted settings, custom profiles, shell precedence, and the operator
opt-out. Changing profile settings creates different command evidence; RCH does
not assume an unmeasured profile change has already made a build small.

## Limits of this protection

This is admission control and polling, not a filesystem quota. A sufficiently
fast write burst can consume the buffer before the next observation or process
termination. Byte budgets do not reserve inodes or replace filesystem quota
accounting. Large trees can exceed the scan deadline and be refused or stopped.

The worker ledger coordinates one Unix account. Other users and external
writers are visible through falling free space, but do not participate in that
ledger's reservations. A command that writes outside the declared roots is not
fully charged as job output, and it is only noticed there if it also works in a
folder that it has made; writes to an unobserved filesystem are outside the
monitor. Source uploads happen before the runtime baseline and retain their
existing transfer protections. Concurrent changes to a shared output pool can
also make one job's measured footprint conservatively include another's output.

Process groups do not contain children that deliberately start another session.
Use worker service or cgroup containment when stronger process isolation is
required. The monitor does not delete artifacts or make an interrupted command
safe to rerun. Diagnose the retained output and establish terminal ownership
before choosing an explicit retry.

## Implementation references

- [Budget defaults and arithmetic](../../rch-common/src/types.rs)
- [Footprint provenance and retention](../../rchd/src/headroom.rs)
- [Ownership and admission accounting](../../rchd/src/history.rs)
- [Capacity freshness and pressure policy](../../rchd/src/disk_pressure.rs)
- [Worker disk supervisor](../../rch-wkr/src/disk_supervisor/mod.rs)
- [SSH supervision and receipts](../../rch/src/transfer.rs)
