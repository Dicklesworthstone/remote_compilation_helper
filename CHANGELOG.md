# Changelog

This is a synthesized, agent-facing changelog for the full history of **rch** (Remote
Compilation Helper): the PreToolUse hook + CLI (`rch`), the local daemon (`rchd`), the
worker agent (`rch-wkr`), the RABS build sidecar (`rabs-*`, `rabsd`), and the fleet
dashboard (`dashboard/`).

Scope window: project inception (`v0.1.0`, 2026-01-25) through `v2.1.52` (2026-12-25).

This document was rebuilt from git history (`git log --no-merges` per tag range, `git show`
on representative commits), version tags (`git for-each-ref`), GitHub release metadata
(`gh release list`/`view` — a **release** is a published GitHub Release; **tag only** means
no release was ever published for the tag; a **draft** was never published: `v1.0.50`, and `v2.1.39`, whose
draft was stopped by its release canary), and the
checked-in issue tracker (`.beads/issues.jsonl`, queried with `jq`). Where sources
disagreed, git history won. Two tags have no successor number (`v1.0.32`, `v1.0.48` were
never cut) and one orphan tag (`rch-local-superseded-20260710`) lives only on local backup
branches.

This document is intentionally organized by landed capabilities, not raw diff order: each
version has a short narrative, the capabilities it delivered, the tracker workstreams it
closed, and the commits an agent should inspect first. Commit links go to the GitHub commit
page; workstream links go to the tracker file (search it for the id).

Sections for `v1.0.16` and earlier are inherited from the previous changelog and were
re-checked against the tag spine; nine of their commit links (in the `v1.0.16`, `v1.0.2` and
`v1.0.1` sections) point at commits that no longer exist in this repository's rewritten
history. They are kept as-is because the descriptions were verified against the tag ranges,
but those particular links will 404.

Repository: <https://github.com/Dicklesworthstone/remote_compilation_helper>

## 2.1.52 — 2026-12-25

The libraries with published security advisories are updated: `cargo deny check advisories` lists 6 advisories, down
from 31 in 2.1.51. A build that needs much memory now goes to a worker with room for it, builds start on their whole
disk estimate again, and on a worker whose staging root is a network share each build is judged by the disk it writes
to. `cargo run` can stay on the machine that asked for it, a build that a worker refused before it started tries again
even when it must return a receipt, and a worker refused for CPU or briefly suspended is waited for like any busy
worker. Disk budgets learn from every finished build, a package set's raised budget ends after six finished builds,
and a build that fills the disk from a folder of its own stops before its neighbours. Fewer builds lose their result
on a busy or slow worker: the heartbeat survives slow thread creation, a stopped build keeps its reason, and neither a
slow disk nor a folder removed during the scan ends a build. Workers come back sooner: right after a short outage of
the dispatcher's network, with a small tmpfs `/tmp`, or with a plain file where a disk root should be, and only the
drives that hold builds decide about I/O pressure. A long wait queue costs rchd less CPU. A dependency's workspace
root files now reach the worker, its credentials never, and finished source copies on a worker share identical files.

- **Security updates** (`bd-5j505`). rustls 0.23.47, rustls-webpki 0.103.17, rusqlite 0.43.0 with SQLite 3.54.1, zip
  9.9.0, serde_json 1.0.157, url 2.5.9 and rustix 1.1.7. Two are held back on purpose: rustls stays below 0.23.48,
  which deprecates calls that rabs-asupersync's transport uses, and tokio stays at 1.53.1, because the fixed version
  replaces `AsyncFd::new` with an unsafe function and this workspace forbids unsafe code; that advisory stays open.
  zip 9 returns file names as a `Result`, so `rch update` now handles a name it cannot read, and a new test covers
  unsafe paths in a zip archive. `UPGRADE_LOG.md` lists every version and the reason for it. `cargo audit` still
  reports RUSTSEC-2026-0620 in curve25519-dalek 4.1.3, which only the optional RABS crates link (through asupersync's
  nkeys and ed25519-dalek); none of the four released binaries contains it, and the fix needs curve25519-dalek 5.1.
  All parts
  ([`81e16b8d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/81e16b8dec41b0d6b7db98933b9899ceaa9f03b4)).
- **`cargo run` can stay on this machine** (GH #184). `rch config set compilation.cargo_run_local true`, or
  `[compilation] cargo_run_local = true` in a project's `.rch/config.toml`, keeps `cargo run` local, for a program
  that needs this machine's terminal, ports, sockets or files. `cargo build`, `check`, `clippy` and `test` still go to
  a worker, and a cargo command that the program itself starts, such as an xtask's, stays local too. The hook prints
  `[RCH] local (compilation.cargo_run_local)`. Like `force_local`, the setting outranks an exported
  `RCH_REQUIRE_REMOTE=1` and `force_remote`; `rch exec --require-remote -- cargo run` still gets a worker. Off by
  default. Client only
  ([`5266d036`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5266d036a862cccf366890fc6796587cc4328a97)).
- **A command that must return a receipt tries again after a refusal before the start** (`bd-1qu8a`), and **a worker
  refused for CPU is waited for** (`bd-4irrn`). A command run with a source-content receipt stopped at the first
  refusal, even when nothing had run. It now gets the same tries as any other build, each with a fresh source check
  and upload; a command that may have run is never repeated, so there is at most one receipt, naming the worker that
  ran it. A worker that refused a build because its CPU slots were full was waited for only when no other worker was
  busy. Now the build waits for it together with the busy workers and takes the first with room; each such wait uses
  one retry and does not mark the worker unhealthy. A connection lost before the upload also counts as "nothing ran
  there". `rch status` shows
  each worker's `slots_held_elsewhere`, and a selection over its time budget logs what it waited for, at most once a
  minute (`bd-i4koc`). Client, and rchd 2.1.52 for the status field
  ([`5266d036`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5266d036a862cccf366890fc6796587cc4328a97)).
- **A dependency's workspace root files reach the worker, and its credentials stay home** (`bd-rt7fw`). A build that
  needs one member of another Cargo workspace got only that root's Cargo files, so a member whose build script reads
  another file there, such as frankensim's `constellation.lock`, failed on the worker and built locally. The upload
  now also takes the regular files directly in that folder, up to 1 MiB each. The usual exclusions now apply to the
  Cargo files as well: `.cargo/**` had matched a dependency workspace's `.cargo/credentials.toml`, which then went to
  the worker. Clean overlays are unchanged. Client only
  ([`530997f0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/530997f0d0415e537a724e6042a8e95a487e8d78)).
- **Disk budgets learn from every finished build.** A large build often loses its complete output-folder measurement
  (a file vanished while the worker read the folder, or it held more than 100,000 files), and then taught rchd
  nothing (`bd-xpan4.10`). The client now forwards the growth of every finished build without such a measurement, and
  rchd records it as a lower bound for the next estimate; a free-space drop on a disk that other machines share no
  longer counts. Client and rchd 2.1.52
  ([`a4f890ad`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a4f890adea64f03186ca6856bee4aa41819fa601)).
- **A package set's raised budget ends after six finished builds** (`bd-xpan4.11`). One build stopped for disk growth
  kept every command of the same packages on the raised budget for 30 days: on 2026-12-24 a filtered test was held at
  31 GiB after the next seven runs had written at most 6.9 GiB. Now the set returns to the largest finished growth
  once six later builds of those packages have finished. The stopped command itself keeps its raised budget, and a
  command stopped in the last 30 days still starts on its whole estimate. rchd 2.1.52
  ([`028cf28b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/028cf28b5080f9370d5328d3ab15585a9bec3492)).
- **A build that fills the disk from a folder of its own stops before its neighbours** (`bd-0xodr`). The disk guard
  measured only the folders rch gave a build, so a build that unpacked and compiled elsewhere stayed at 0 GiB on paper
  while the disk filled, and near the protected floor every guard stopped its own build, also those within budget. On
  Linux the supervisor now looks every five seconds for folders that a process of the build works in, made after the
  build began, by the same account, on a watched filesystem. If the build's growth and those folders together exceed
  its budget, it stops 4 GiB before the others would. The failure names the folder and what helps (`$TMPDIR` or
  `compilation.disk_headroom_gib`), and the usage receipt gets `elsewhere_bytes`. Nothing changes while the disk has
  room. `rch-wkr` 2.1.52
  ([`b1c845a7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b1c845a7f8c3ec18bd8ba80c4e75c2660794b2ed)).
- **rchd logs each build a worker stops for its disk budget** (`bd-66vo4`). Such a build ends with 137 and rchd learns
  its growth, but its log said nothing: none of the 55 builds stopped on mac-studio from 2026-12-20 to 12-25 appears
  in it. Each stop now writes one WARN line with the worker, build, project and growth, and whether the build outgrew
  its warm allowance or its cold budget. rchd 2.1.52
  ([`73232f89`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/73232f89c1c9221b64d3027eeae9c7bdffec378a)).
- **Workers come back right after a short outage of the dispatcher's network** (`bd-n3tdr`). When the dispatcher's own
  network dropped, every worker waited out the 300 s interval for offline workers: on 2026-12-24 a drop of 2 min 15 s
  kept 13 of 18 workers away for four more minutes. A worker that connects again now gives one early probe to every
  worker whose failures began within 60 s of its own; if that probe fails, the full interval applies again. rchd
  2.1.52 ([`16d0df16`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/16d0df169f86ca112c37d139de55666b4a96bdbc)).
- **A worker with a small tmpfs `/tmp` rejoins after an incident** (`bd-tm5rj`). Recovery asked for 5 GB free on every
  probed root, `/tmp` included, while admission needs only 2 GB in a `/tmp` that holds no build trees. A worker with 2
  to 5 GB free there took builds until its first incident and then stayed out: ovh-a for 17.5 hours on 2026-12-24.
  Both checks now use one floor. rchd 2.1.52
  ([`d54ffb3c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d54ffb3c2429bc20c881fa4df5707f6d061948c5)).
- **A disk root that is a plain file is measured** (`bd-tmrf7`). A worker that failed for disk rejoins only after every
  configured root is measured, and the probe skipped a root whose nearest existing entry is a file. An old binary at
  `/tmp/rch` on vmi1149989 kept that worker out of hz1's dispatcher for 45 hours with 107 GB free. The probe now runs
  `df` on the file; a dangling link stays unmeasured. rchd 2.1.52
  ([`f078d240`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f078d240dfa805921d1c4e12eee88a57aba51a15)).
- **A full drive under the shared Cargo cache is seen before the upload** (`bd-q7cdr`). A worker reserves a build's
  whole disk budget on every filesystem it writes to, for Cargo builds also on the one with the shared Cargo cache, but
  its report named only the project and staging roots. On trj the cache has a full drive of its own: rchd sent builds
  there, the worker refused them after the upload, and rchd then held the worker back for up to ten minutes for every
  kind of build. The worker now reports that drive (`cargo_cache_disk_v1`) when it is none of the others, and rchd
  holds only builds that use the cache: commands with `cargo` in them, or unknown ones. An isolated build on a worker
  with a `remote_base` keeps its cache there and is not affected. Older workers and daemons behave as before.
  `rch-wkr` and rchd 2.1.52
  ([`e39105a2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e39105a2799340a332ea8c3bc252d40fde984764)).
- **Only the drives that hold builds decide about I/O pressure** (`bd-w3dkp`). The disk rules judged the whole host, so
  a hanging USB drive that no build uses, or an LVM volume whose figure counts requests waiting above the drive, made
  ts1 critical although its build drive was idle: 35 times since 2026-12-20 in one dispatcher's log. `rch-wkr` now
  reports how busy the physical drives below the project roots and the staging folder are, and rchd uses that figure.
  It ignores the host's I/O stall only if those drives are less than 50 % busy and another drive is saturated in the
  same sample. Nothing changes with an older worker, on ZFS or Btrfs, or with another staging folder or
  `[path_topology] canonical_root` configured. `rch-wkr` and rchd 2.1.52
  ([`923a5fa9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/923a5fa951c0395d4ba189f2d926d77879b86ab5),
  [`074da6d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/074da6d38bb69be99cf5ea2c39bc5798714035e2)).
- **A waiting build says once what it waits for** (`bd-edorx`), **queued builds are numbered by how long they have
  waited** (`bd-pusmx`), and **a full wait queue is logged once a minute** (`bd-spkom`). A build that still has no
  worker after 30 seconds prints the causes that `rch queue` lists, once, on standard error, so its caller can tell it
  is not hung. `rch queue` and `GET /status` list the longest wait first, which is the order the queue serves; a build
  that asked again is older than its new id. rchd wrote one WARN line for every build a full wait queue refused: on
  mac-studio 281,407 lines in nine hours, 41 % of its log. Now the first refusal is logged at once and then one line a
  minute gives the count; the client's message and the incident ledger still record each one. Client for the notice,
  rchd 2.1.52 for the rest
  ([`32d2f0f1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/32d2f0f188408c26d214bacd33de8e5576cb20ce),
  [`9f9aded0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f9aded0de65877b9f901624a5f6cbf49e783ae3),
  [`89dd1d14`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/89dd1d14512e3c89c4d088c9ad43b4cbe5522c69)).
- **After a refusal, a build waits for every worker it has not tried** (`bd-6xt5v`). When a worker refused a build
  before its start, the client asked every other worker once and then queued only for those that answered "busy"; a
  worker that was short of disk or unreachable at that moment stayed out for the whole wait. On 2026-12-25 a build
  that was first in the queue waited more than an hour this way, while a younger build got a worker it no longer
  asked for. The queued request now names every allowed worker the build has not tried, and the client says before
  each such wait which worker refused, why, and which ones it waits for. Client only
  ([`a0f4ba75`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0f4ba75cac9d08ceaca9e3148e5f72d88db45a3)).
- **A running build gets more disk while other builds have not used theirs** (`bd-xpan4.12`). A worker raised a
  build's budget only if its free space also covered everything the other builds had reserved and not yet written:
  from 2026-12-24 20:35Z to 12-25 03:50Z, 9 of the 24 builds that asked were refused and stopped with at least 26 GiB
  free. The worker now holds back half of what the others may still write and all of what the build asks for. A
  build that took space reserved by others stops 4 GiB before the point where every guard on the disk stops its
  build, with reason `growth`, so rchd starts that command with more the next time. New builds are admitted as
  before. `rch-wkr` 2.1.52
  ([`99981ac5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/99981ac5fd77a7bea5474e2f5046ed8067b96871)).
- **Builds start on their whole disk estimate again** (`bd-xpan4.6`). Since 2.1.51 a build that can ask its worker for
  more started on half of its estimate, with the rule set before that release: go back if workers stop more than 1 %
  of at least 1,000 started builds for their growth. From 2026-12-24 20:35Z to 12-25 03:50Z they stopped 11 of 1,028
  (1.07 %), each with 26 GiB or more free. This gives up a gain: 36 builds were refused for disk in that time, beside
  681 with 2.1.50. A running build can still ask for more. Clients and workers still announce that they can, because
  2.1.51 daemons read it. rchd 2.1.52
  ([`994b7d2c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/994b7d2c151f9b972be702d562c37b4d5ab6d23b)).
- **A waiting build no longer holds a worker whose disk other dispatchers fill** (`bd-8oubc`). After two minutes a
  waiting build can hold a worker, which keeps this daemon's newer builds off it until the old one fits. It did so
  even when other dispatchers' builds had reserved the space, which the hold cannot make leave: on mac-studio one
  build waited nine hours, and 116 of 280 queued builds were turned away from a worker that had room for them. rchd
  now takes its own builds' budgets off the worker's disk ledger and holds the worker only if the waiting build would
  then fit; otherwise it holds another worker or none, and asks again after every selection. rchd 2.1.52
  ([`f9871b86`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f9871b86bccdf404e71f0cad829b09e893009da4)).
- **A long wait queue costs rchd less CPU** (`bd-jiozr`). Every waiting build ran a full worker selection once a
  second: with 282 waiters, 258 selections a second, 96 % of them failing, took nearly all of rchd's CPU. With more
  than 50 waiters each now asks at most every five seconds, so up to 250 waiters still ask about 50 times a second. A
  build that holds a worker still asks every second, and cancellation, timeouts and a vanished client are still
  noticed within a second. Nothing changes with 50 waiters or fewer. rchd 2.1.52
  ([`704318ef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/704318ef3415e29a5057d0b0fdaded7fb25551a6)).
- **A build that needs much memory goes to a worker with room for it** (`bd-4uo9p`). On six workers the kernel killed
  43 compilers in 42 hours; single ones held 20 to 46 GiB. Each Linux worker now measures the most memory one process
  of a build holds, swap included, and rchd keeps the highest figure for 30 days, one for each kind of command with
  the same `-p` packages. Such a build goes to a worker whose RAM is larger than that and which has that much free.
  A build that may wait waits for one, up to two minutes for free memory and at most 30 minutes, or four fifths of
  its allowed wait, for enough RAM; then it runs anyway, and `rch queue` names `memory.insufficient` meanwhile. A
  `cargo build`, `check` or `clippy` whose compiler was killed is tried again on the worker with the most RAM, never
  on one with less than that process held. The first build of a command is placed as before, and so is every build
  while the worker or the dispatcher runs 2.1.51 or older. `rch footprints forget` drops the figure. See "Builds That
  Need Much Memory" in the worker guide. Client, rchd and rch-wkr 2.1.52
  ([`db8be823`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/db8be823ffdd520f7758599902abce6dfe3f07ad)).
- **A client killed while it asks for a worker no longer holds slots for 15 minutes** (`bd-eh0nw.36`). If it died
  after writing its claim but before rchd admitted the request, rchd had no process identity to check and kept the
  slots, the disk budget and the project until the 15-minute rule. The client's own journal now suffices when its
  process is gone, the journal belongs to that process and wrapper, and no admission was ever acknowledged. Such a
  death also no longer counts as a failure of the worker. rchd 2.1.52
  ([`db8be823`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/db8be823ffdd520f7758599902abce6dfe3f07ad)).
- **A pinned Mac worker takes a Mac build** (`bd-0586t`). `cargo build` names no target OS, so rchd admitted only
  workers that declare none, the Linux ones. On a Mac dispatcher a build pinned to a Mac worker (`--worker`,
  `RCH_WORKER` or `[routing] preferred_workers`) was refused as `wrong_platform` (RCH-I007), and without the pin it
  compiled on Linux before the client refused the Linux program (RCH-E327). On mac-studio one such command was sent
  261 times in eight hours, and 223 of the tries ended with RCH-I007. A worker that the request pins and that declares
  the dispatcher's own OS now takes such a command. Unpinned builds, jobs, isolated sources and pins of a worker with
  another OS are unchanged. rchd 2.1.52
  ([`75ad13c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/75ad13c927a64cdfb2d4615bb743822590ea520b)).
- **A late worker is asked again before a failed attempt is dropped** (`bd-k70be`). Before a build that failed before
  its command started moves to another worker, the client cancels that attempt's preparation, and it asked only once:
  builds were lost although the same step worked 11 to 51 seconds later. The client now asks a busy or silent worker
  again for up to 120 seconds (scaled by `timeouts.scale`), says so on standard error, and waits 30 s for each answer,
  since the worker itself may take 18 s. After that the build ends as RCH-I015 and rchd retries later. Client only
  ([`5dffaf09`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5dffaf09483eb19d14c10363ec56c7401f0995fb)).
- **A build cancelled on the worker is reported as cancelled** (`bd-f2wt5`). The worker's supervisor ends a cancelled
  build with 120, the code of a resource refusal. `rch jobs attach` and `rch jobs recover` now report status
  `cancelled` for it, `rch jobs show` reports `cancelled: true`, and all three carry rchd's `daemon_exit_code`.
  `exit_code` stays 120, as older clients expect. Client only
  ([`ec2cc652`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ec2cc652b7f08b18a01f0aac1442dd8037e0fe58)).
- **`--result-digest` keeps selected file digests in a job's receipt** (`bd-eh0nw.42`, `bd-eh0nw.43`). A job's evidence
  can be reclaimed an hour after it is acknowledged. On Unix, `rch --json exec --job --result-dir reports
  --result-digest reports/test.json -- ./verify.sh` adds what the publisher recorded for each named file to the single
  stdout document, which can be kept. It needs remote execution, declared result directories and JSON or TOON output,
  and works with incremental, fresh and mapped results; detached jobs cannot supply it. The capability is
  `job-result-digests-v1`. Client only
  ([`60cff6db`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/60cff6db390effc2015540c086b88654d7790d27),
  [`1f4ea562`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1f4ea5622050f4213ec06d2ef2662d96fa547666)).
- **Finished source copies share identical files** (`bd-ojagc`). A clean build leaves a sealed copy of its source on
  the worker for three days, and most files are the same as in the copy before: 765 of 965 MB in 15 pairs on
  hetzner2. The hourly sweep now replaces such files with hard links (same content, mode and owner, compared byte by
  byte), never in a copy that a build claims, that is open, mounted, in use or marked `.sbh-protect`. Each step runs at
  most 30 s and a pass at most 120 s; a shared file takes the older timestamp, so a copy can stay about six hours
  longer. rchd logs the copies shared and the space saved. `rch-wkr` and rchd 2.1.52; an older `rch-wkr` skips it
  ([`86010701`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/860107018a0c12dc4ee66aba03851afb6c3a6f2c)).
- **A cleanup sweep holds the worker's registry lock only for its claim** (`bd-g5rxk`, `bd-mi576`). The sweep ran GNU
  `sync -f` under the registry lock, which waits for everything unwritten on the filesystem, mostly other builds'
  output, while every admission on the worker waited too. It now flushes only the record or folder it named, through
  `rch-wkr`'s file sync when the worker has one, and gives the lock up as soon as its claim fences the folder. rchd
  2.1.52 ([`e17e8b1a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e17e8b1a55cc051b8b4b53b368fd4ee2977d77b6)).
- **`rch cache clean` says which safety check it could not complete** (`bd-e2loh`). A kept folder said "collection
  refused: unavailable". The reason now names the check (no `rch-wkr`, build claims, open files, processes, the
  folder itself, or giving back the claim) with the processes that blocked the census or the script's last line;
  `--execute` logs it as a warning. Every check still keeps the folder. Client only
  ([`c8ced2d1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c8ced2d1241f20ef35a0ab4e670711c594973831)).
- **The claims registry's `released` folder is created private** (`bd-g5rxk`). A cleanup sweep created it with the
  login's umask, while `rch-wkr` refuses one that the group may write. On a worker that rch logs in to as `ubuntu`
  (umask 002), a sweep that created the folder first left it 0775, and every sweep on a full disk, with the recovery
  reserve spent, would then fail there. The folders on the fleet are 0700 today, so no worker is known to be stuck.
  Client and rchd 2.1.52, which send the sweep
  ([`f54e91e7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f54e91e780a9707a152fe8fa7e4a55b9ceb09ff3)).
- **The disk guardian hears that a build's receipt is stored before it is copied** (`bd-moc3c`). A finished build's
  supervisor stored its receipt, copied it to stderr, and only then told the guardian, which allows just a 3 s
  heartbeat until then. The recovery wrapper sends stderr to a regular file, so on a stalling disk the copy could
  outlast the 3 s and turn a build that succeeded into "unconfirmed". The guardian is now told right after the receipt
  is stored. `rch-wkr` 2.1.52
  ([`5d907460`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5d9074600858b43ed5efeb9d0b13e6a69622d3ce)).
- **A build's heartbeat no longer stops while the kernel is slow to start threads** (`bd-qs0yy`). The guardian stops a
  build after 3 s without a heartbeat, and the supervisor made a new thread for every sample, walk, budget request and
  receipt on the heartbeat's own thread. On trj a build was stopped after almost four hours for 3.0026 s of silence,
  while creating a thread there took up to 0.94 s. Three helper threads now start before the command and serve it to
  its end; starting the command itself may take 300 s while the heartbeat goes on. On a Mac the heartbeat thread still
  starts `/bin/ps` once after the command ends. `rch-wkr` 2.1.52
  ([`009a62b7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/009a62b7115c297f4fd619257b22cd6551b0db9d)).
- **A build judged by the disk it writes to** (`bd-m4cd8`). A worker whose staging root lies on a network share has
  two build disks: the projects disk for mirrored builds and the share for isolated ones. Placement charged every
  build to the smaller of the two, with the sum of all reservations there, so the Mac mini ran at half its slots while
  its share had 450 GiB free. The worker now reports that its staging root has free space of its own, and rchd judges
  each build by the disk it writes to: reservations, ledger row, hold and learned growth follow that disk. A build
  whose disk is unknown counts on both; growth on a share is not learned. The headroom gate, which judges a worker by
  its smaller disk, now counts only the builds that write to that disk, so three builds on the share no longer close
  the worker to every other build. Folders in one pool of free space (one ZFS pool, Btrfs volume or APFS container)
  are judged as before; only a network share counts as separate. `rch-wkr` and rchd 2.1.52
  ([`5aeed840`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5aeed8403d039607123318c30af257fd01245278),
  [`d736598b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d736598bb36a4e4df65413b032ff9f9b935a0699)).
- **A stopped build keeps its reason on a busy worker** (`bd-u7cnf`). When rch stopped a build for its disk budget or
  time limit, it waited 2 s for the killed group to exit. Linux cannot end a process while one of its threads waits for
  the disk, so on a busy worker the build often ended as "completion unconfirmed" and its worker was suspended. The
  supervisor and the build reaper now wait up to 10 s each, inside the 30 s the client allows, and the client's kill at
  its own time limit asks again up to five times while the group is still exiting. `rch-wkr` and the client 2.1.52
  ([`0540c322`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0540c322419211c67143968bfe90c622281b4b28)).
- **A slow disk no longer refuses a build after its upload** (`bd-t7wqc`). Before a build starts, its supervisor
  wrote and synced its reservation in the worker's ledger, under the lock every build needs, within 5 s. On hz3 and
  hz4 that failed for 5 of 51 and 5 of 42 tries ("disk probe or scan deadline reached"). No record outlives its boot,
  so the ledger is no longer synced, and this step may take 30 s. A ledger left unreadable by a crash counts as empty
  after the reboot. `rch-wkr` 2.1.52
  ([`2b972ce7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2b972ce7178794cebd184d388dbff85584c8b22f)).
- **A folder removed during the disk scan no longer ends the build** (`bd-5hrwy`). On a network share a removed
  folder that the scan still holds open answers "No such file or directory", and the supervisor stopped the build as
  `monitor_unavailable`: on mac-mini-max with 538 GB free and 1.6 of 8.6 GB of its budget used. Such a folder, and
  ESTALE, now count as gone. `rch-wkr` 2.1.52
  ([`764889aa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/764889aa17ea978a56ae710a50d27a1521a15b3d)).
- **Caches on a network share are measured in time** (`bd-fh4ww`). The sweep ran `du` over each cache in turn; on
  mac-mini-max's share, about 950 entries a second against 1.1 million, so every sweep ended at its 600 s limit and the
  size limit was never applied. `rch-wkr` now measures the caches itself, with 16 readers on a network share and one on
  a local disk, and stops after 240 s. A cache not measured in time is neither counted nor removed, and rchd logs "Size
  limit not applied to all caches". An older `rch-wkr` falls back to `du`. `rch-wkr` and rchd
  2.1.52
  ([`8a92405b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8a92405b681dab43b26d76fb2e3180caf0c12ac8)).
- **A waiting build sits out a short suspension of its worker** (`bd-b7wsp`). One build whose end nobody confirmed
  suspends its worker until two probes and a canary pass, and every build that waited only for that worker was refused
  at once. On one dispatcher that ended 44 waits of more than a minute in five hours, although 20 of 22 suspensions
  ended within 41 to 118 s. A queued build with nowhere else to run now stays queued while the suspension is younger
  than ten minutes and its cause can pass by itself (an unconfirmed build, a lost connection, an open circuit). A full
  disk, a wrong binary, a missing tool, a drained or disabled worker and a first request are refused as before. rchd
  2.1.52
  ([`222d725c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/222d725c348c8c75ef01f693f1509ed467eb9137)).
- **Packaging:** `rch-hook` is marked `publish = false` (`bd-sl4xf`). It takes `config.rs` from the rch crate by
  `#[path]`, which a published package cannot carry; releases ship it as a binary beside `rch`
  ([`3a3e26aa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3a3e26aa2ce5253750881c28da69e9921696fb7d)).
- **Tests only** (`bd-xehux.2`, `bd-xehux.7`, `bd-6me0a`, `bd-f2wt5`, `bd-eh0nw.39`, `bd-eh0nw.42`, `bd-g5rxk`,
  `bd-n3tdr`, `bd-hlz1y`, `bd-fg9nb`, `bd-b7wsp`, `bd-m4cd8`, `bd-qs0yy`): two-dispatcher admission orders, rsync
  reports through refusals and interruptions, a build that found the queue full, report attribution, probes with
  production time limits, two tests that failed on a busy worker, two that failed with a working fix, and five disk
  guard tests that raced with their own file writer
  ([`3d44bb25`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3d44bb2586aefa8a053ab6dbf77de61937e34b64),
  [`fdda1f66`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fdda1f6639c8bb689ddc080a9b351bb6925e36c5),
  [`4b003b03`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4b003b03d239dcd3a5118dfa96af8725c24784af),
  [`d56ed4e0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d56ed4e02f45c7e91d7d9725c7c26bddcbb3c17f),
  [`fd955ec0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fd955ec06cdbab752ed3f647d460cc36b973554d),
  [`9711b19b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9711b19bde11b7169c2e13b9155a01d124bf6154),
  [`296fc9c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/296fc9c989c228cef31a1add43cb6b370d68c399),
  [`f0f46f18`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0f46f18061bfb77980cc2b90ddcac4f97de8192),
  [`7607c190`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7607c190f9a907749052ab48912d6296f66ac304),
  [`32da13a5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/32da13a53b9b09eecf8ebfea5cbfd4e9c1258e86),
  [`c563009f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c563009faf0edf2163ebc78b17f362dc6746ca9d),
  [`395b785f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/395b785f7fbbc5f856b88b2ecfadce36a13ffbde),
  [`b6b65348`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b6b6534806c2ebd069a5891041f39d3f05df064d),
  [`ccbc6adb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ccbc6adbf1e3ca9affc3e88d0b7d18149e4e27e2),
  [`94088d1f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/94088d1fc1521a4d7d96355782068ca66df80f75),
  [`7d4f5adb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7d4f5adbb9cf2aff5b5648a85c3fdf327daaa3f8),
  [`6adc70cc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6adc70cc697128846bd040c0d31f16bfe468f49f),
  [`645dfe19`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/645dfe1918fe664bae57a8ab193ea44860d3567b)).
- **Docs and site only** (`bd-n3tdr`, `bd-xehux.7`, `bd-ltzym`): the early recovery probe is named where the interval
  is documented, strict remote delivery describes its paired controls, and rch-tool.com's share cards show 2.1.51
  ([`28ffe74c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/28ffe74cc8544aa90e734a4f944124bd3ba7fe5b),
  [`5ccfed1a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5ccfed1ab15aa02b50c6b8beafe23fcec14a5a00),
  [`9f5d6fb9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f5d6fb9cff13697c4d22cfab4b17cd99f9ba8c3)).

**Upgrade:** upgrade `rch-wkr` on every worker first, then on each dispatcher `rchd` first and then the client, `rch`
and `rch-hook`. Entries that name a needed part change nothing until that part runs 2.1.52. Restart a busy rchd with
`rch daemon restart --handoff`.

**Known issues:** Most of these fixes have not been counted on a live fleet yet; numbers above come from tests, trials
and replays unless they name a worker or dispatcher. Memory placement (`bd-4uo9p`) counts a test binary of the build too,
while commands that differ only by a test filter share one figure: one heavy test keeps the others off smaller workers
for 30 days, or until `rch footprints forget`. A build that may queue but is not remote-only does not wait for RAM.
Two builds that start together on one worker can still exceed its memory; reserving a whole build's memory comes
later. A variable
exported before a build can be missing on the worker (`bd-vtwdr`). The hook still leaves `nohup cargo build &`, `!
cargo build` and `bash -c "a; b"` local. On a Mac, an unpinned `cargo build` can compile completely on a Linux worker
before rch refuses the result (RCH-E327, `bd-0586t`). Slow SSDs in two of our own workers still stall builds for
seconds to minutes (`bd-idh88`). Windows workers accept builds, but no build has run on a real one. On Linux workers
that rch logs in to without root, GC frees nothing until the process reader is installed (#181). Ordinary builds on
dual-role workers still go to the canonical mirror (`bd-p00ha`). tokio's advisory for `AsyncFd` stays open (see the
security entry).

Scope window: `v2.1.51..v2.1.52`.

## 2.1.51 — 2026-12-24

C and C++ builds no longer overwrite local edits in the folders they bring back, and `rch exec --detach` lets a build
outlive the command that started it. A build starts on half its disk estimate and asks its worker for more while it
runs. Builds wait less: one that workers refuse before the start keeps looking and keeps its place in the queue, as
does one that a daemon restart sends back; after two minutes a build may take a smaller free worker; and rchd keeps a
build away from a source folder that another machine's build is using. Mac workers no longer refuse finished source
steps at random, take unchanged files on a network share for replaced ones, or lose files whose names start with `_`,
and every SSH master on macOS starts the same guardian file again, which ends the syspolicyd backlog that stopped
mac-mini-max. rchd does far less work per waiting build and stops rereading finished job records. `rch status` counts
commands by how they ended, and `rch gc --scratch` shows and clears idle build temp folders.

- **A C or C++ build no longer undoes local edits** (`bd-iv12j`). gcc, make, cmake, ninja and meson builds bring back
  whole folders (`bin/`, `out/`, `.libs/`, `build/`). Files there that were also uploaded came back as they were at the
  upload and silently replaced edits made in the meantime: a log that `tee` wrote to `out/` was cut short, and a build
  from a fixed commit put the committed file over uncommitted work. The client now notes the hash of each such file
  right before the upload. A local file that changed stays if the returned one is exactly what went up, or only the
  beginning of the local one; a warning names it. A file the build changed is still returned. Limits: the first 1,024
  such files and 256 MiB per build, not on Windows workers, and a file edited both during the upload and after it can
  still lose the second edit. Also, `rch jobs recover` now finishes an output that already had the same bytes here
  instead of refusing the next output in that folder. Client only ([`489e62eb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/489e62eb1850105068fcd93877a966327934283d)).
- **`rch exec --detach` lets a build outlive the command that started it** (`bd-883fd`). A harness that stops
  background commands, or a closed SSH session, cancelled the build together with its `rch exec`. With `--detach` rch
  prints the job id and returns as soon as the build is a job. A keeper outside the caller's session runs the ordinary
  client and keeps the output and exit code under `~/.local/state/rch/detached/<id>` (or `RCH_STATE_HOME`), readable
  only by the owner. `rch jobs attach ID` shows the whole output from the start, can run in several terminals at once,
  and exits with the build's status; `rch jobs cancel ID` stops the build, which then records 143. `--detach` implies
  `--require-remote`, and every other option and limit is that of `rch exec`. A command refused before it becomes a
  job gets the usual answer and leaves nothing running. Unix dispatchers only. A detached build does not survive a
  reboot of its dispatcher, and a later `--detach` removes runs that ended more than seven days ago. Client only
  ([`bc6941ac`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bc6941ac2567f421f2c07eae36ad14fc322a7ee2),
  [`227490fc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/227490fc973f3d282614a7ecc4d2b849b1bdacac)).
- **A build starts on half its disk estimate and can ask for more** (`bd-vc7ab`, `bd-xpan4.6`). A build that outgrew its
  budget was stopped, even with plenty of free space; finished builds had reserved 14.5 GiB on average and written
  1.4 GiB. The worker's disk supervisor now asks the worker's ledger for more, and the ledger agrees if free space covers
  the new budget, what every other running build may still write, and the protected floor. The limit is four times the
  cold estimate, capped by `max_build_growth_gib`. A build then starts on half its cold estimate. Commands with a recent
  growth stop, Bun and Node builds (their package install cannot ask for more), and every build where the client or
  the worker is older keep the whole estimate. Needs `rch-wkr` 2.1.51 on the worker, rchd 2.1.51 and the 2.1.51
  client; any older side means the old behaviour ([`f9f9c72b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f9f9c72bab0234caea9b41d0be6a0e4c85783af0)).
- **Three refusals before the start no longer end a build** (`bd-xpan4.8`). A worker that refused a build before it
  started, because it was full, slow or lost the upload, used up one of the three remote attempts, and after three such
  refusals the client gave up with exit 120 although nothing had run: 15 commands in 14 hours on hetzner2. Such a
  refusal now gets up to five more placements. A build that ran and failed because of its worker keeps the limit of
  three, and so do `RCH_QUEUE_WHEN_BUSY=0` and `RCH_MAX_REMOTE_ATTEMPTS` below three. A stalled upload gets no extra
  placement. Each one can cost another source upload. Client only ([`f6c771ad`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f6c771ad12576d03c343ad6bdadb46c36d6ad83c)).
- **A build that a restart sends back keeps its age in the queue** (`bd-qk7wt`). A daemon stop that closes admission
  refuses every waiting build, and each came back as the newest: on 2026-12-23 a restart that gave up after 35 s did
  that to all 103 waiting builds of one Mac, some of which had waited more than six hours, and the oldest lost its
  worker hold. The client now sends `queue_waited_secs` when it asks again, and rchd backdates the queue row by that
  time, capped at 24 hours; the wait limit grows by the same amount. A first request sends nothing. Older daemons
  ignore the key, and a build can still resume a row stored by an older daemon. Needs rchd 2.1.51 and the 2.1.51
  client ([`39d2d31c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39d2d31c6df3ff8cc3820900aad9dcfa6586b020)).
- **A build that a worker turns away before the start keeps its place in the queue** (`bd-3v3k1`, `bd-4irrn`). A
  refusal before anything ran (for disk, placement or the source layout) sent the build back to rchd as a new arrival:
  it queued behind every build that asked later and lost the hold that the oldest waiter may keep on a worker that is
  only short of slots or disk. The client now remembers when the build was first admitted and sends that age as
  `queue_waited_secs`, as after a restart; a build that actually ran starts from zero again. When an ordinary command
  that used the default wait gets `queue_timeout`, the message now says that asking again starts at the back and that
  `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS=3600` keeps the place for an hour. Jobs, and commands that set a wait
  themselves, do not get that sentence. Needs the 2.1.51 client and rchd 2.1.51; an older rchd ignores the age
  ([`1bff2d3e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1bff2d3edd418afa4c913945f03cbaccd6880fa2)).
- **A waiting build is sent again when a dying daemon never read it** (`bd-bekbo`). A daemon that is killed can drop
  its connections before its socket goes away, so a client resuming a queued selection could still reach the old
  daemon. On Linux a reset connection or a broken pipe means the request was never read, and the client now sends the
  same request to the next daemon, within the original selection deadline. A daemon that read the request and then
  went away is not asked again, because a lost reply can mean the build was already admitted. A macOS client, or a
  client at 2.1.50 or older, can still end with exit 1 and "selection remains unconfirmed" without having started.
  Client only ([`4420063e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4420063ebcd3b27f115a175daf1d594719938734)).
- **macOS SSH guardians start from one shared file** (`bd-g7sy1`). Since `ce3b2781` every SSH master started its
  guardian from a new copy of the running executable, and macOS checks each new executable before it may run: 0.6 s
  of syspolicyd CPU for rchd, against 0.05 s when the same file starts again. On mac-mini-max, with about 30 masters a
  minute, 4,583 guardians waited to start, the dispatchers' `cargo --version` checks hung and the worker took no builds.
  There is now one private copy per installed path, next to the control directories; an updated executable replaces it
  in one step. It is still a file of its own, never a second link to the installed executable. Linux is not affected.
  Takes effect with the rchd and client that start the masters ([`1009b5ba`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1009b5bad27b4d565267b47a03632acfd3c91267)).
- **Edits during the queue wait no longer end a clean-overlay build** (`bd-epclq`). `rch exec --clean-overlay
  --overlay-path` read the selected files again from the checkout after the wait and ended the build when one had
  changed: hetzner2 lost 15 builds to that in five days. The files are now copied to a private folder when the command
  starts, and that copy is fingerprinted, uploaded and verified. A deleted file that comes back in the checkout no
  longer ends the build. Go builds still read `go.mod`, `go.sum`, `go.work` and `go.work.sum` from the checkout once a
  worker is chosen. Client only ([`3abec4f4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3abec4f42d4486d16066ae95874bc2d1d931710a)).
- **A worker holds a build's room while its source uploads** (`bd-xehux`). An upload can take minutes, and another dispatcher's build could fill the worker in that gap, so the
  worker refused the launch after the whole upload. rch now asks the worker to hold the build's disk budget and CPU
  slots once the source locks are held, before any bytes go up, and in parallel with the project-topology check. A
  worker that is full answers at once, and the attempt moves on before uploading. The worker's build supervisor then
  replaces the held entry with its own in one step. The hold ends when the client disconnects or has been silent for
  90 s, scaled by `RCH_TIMING_SCALE` like the worker's other waits, and the client lets go as soon as the worker's
  output ends. A warm budget holds one byte of disk, because the upload itself reserves that space. No hold is asked for on
  Windows workers, with `--sync-only`, or without both a disk budget and CPU slots. An older worker holds nothing and
  the build uploads as before; an older rchd can count the held room twice until launch. The cap on concurrent source
  uploads per worker drops from 8 to 7, because the hold uses one SSH session. Needs `rch-wkr` 2.1.51 on the worker,
  the 2.1.51 client and rchd 2.1.51 ([`127d71e2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/127d71e23fdd77ca3b52ebc9d0aaa83d7506ce5d),
  [`bf60bbb3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bf60bbb395cffe8f49259ad271df18712ab3fafc),
  [`a48218f7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a48218f7709defa664ca1fe709bf53490cdc1357)).
- **A worker that several dispatchers share can lend fewer CPU slots** (`bd-hucur`). As the login that receives the
  builds, write `~/.config/rch/worker.toml` with `build_slots = N`. The worker reports the smaller of that number and
  its CPU count, and turns away a build past the cap with `capacity_busy` before it starts. Each login has its own cap.
  A missing file lends one slot per CPU as before. A file the worker cannot read or parse, or a value of 0, is not
  applied: the worker lends every CPU and `rch workers probe` names the file in its warnings. Windows workers do not
  read the file. A source upload now takes one slot instead of eight, and it can proceed while every build slot is
  busy. Needs `rch-wkr` 2.1.51 on the worker; rch-wkr 2.1.50 and older does not read the file and still counts an
  upload as eight slots. Dispatchers have chosen workers by their reported slots since 2.1.49, so older dispatchers
  see the smaller number too
  ([`a48218f7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a48218f7709defa664ca1fe709bf53490cdc1357)).
- **A build no longer waits at a source folder that another machine's build is using** (`bd-ljbuy`). Clean-overlay
  builds of one target pool share a source folder on a worker and take turns there. rchd has kept its own builds of a
  pool apart since 2.1.50 (`bd-ufkoa`), but it knew nothing of builds that other dispatchers had started, so a build
  could sit in front of the folder with its slots: 17 and 20 minutes in two runs on 2026-12-24. The client now names
  the pool, `rch-wkr` reports the pools of its live builds, and rchd treats such a worker as full for that pool: the
  build goes elsewhere, or waits in the queue without slots. Needs the 2.1.51 client on the dispatcher that started the
  other build, `rch-wkr` 2.1.51 and rchd 2.1.51; with any older side nothing changes
  ([`90a37ca7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/90a37ca794fa7d47c477dbde6ee9cfcc5ccdbf5d)).
- **A source-folder wait over 30 s says so** (`bd-qt900`). The second of two builds that share a source folder on a
  worker keeps its slots while it waits and looked hung. After 30 s rch now prints, at every visibility, that another
  build is probably using the folder and that it keeps waiting up to the command timeout. Client only
  ([`e71ad959`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e71ad959c2571fade978101f4f12457652b2d8e2)).
- **A build that has waited two minutes may take a smaller free worker** (`bd-5d3er`). A build that asks for more
  slots than a worker has could wait until its timeout for a full-size worker that was only busy, while a smaller one
  stood free: on trj three test runs ended that way after 60 minutes. After 120 s in the queue, the time after which a
  build may also hold a worker, it now takes a free smaller worker and runs with fewer slots. A free full-size worker
  still comes first, and a pinned build stays on its workers. Daemon only
  ([`698163c6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/698163c66080d6960d8abb9c0d66c605d903f3f9)).
- **Worker selection does far less work per waiting build** (`bd-27vpy`). Each size lookup classified the same command
  about ten times and split its words about five times, for each worker and each waiting build, once a second: with up
  to 100 builds waiting, 324,705 of 5,700,768 selections on the Mac dispatcher took over 50 ms in 18 hours. The kind,
  scope and package set are now read in one pass, and each thread keeps the answer for the last command. Sizes and
  footprint keys do not change. Daemon only
  ([`2a79a33c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2a79a33cbca9686f23887eeac6471a441d0ec607)).
- **A restart no longer waits 15 minutes for a client that died in the queue** (`bd-xpan4.4`). A wrapper that was
  still waiting for a worker leaves no build behind, so once its process is gone its lease stops blocking a daemon
  restart at once. A lease with a remote build, a named worker, a source recovery or a running state still blocks, as
  does an owner whose state is unknown. Daemon only
  ([`9d7c718c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9d7c718c30d4711e97baa882a34d5d58cfa0063a)).
- **A handoff sees a build that ended during the switch** (`bd-si7xb`). After a restart rchd put the build receipts
  that only its ownership snapshot still held after the builds of its history file, so its recent builds were mostly
  old receipts. `rch daemon restart --handoff` looks there for a build that ended while the daemons changed; it called
  such a build unconfirmed and exited 1, on trj and on css during the 2.1.50 roll, each time for a build that had
  simply ended. The records are now kept in the order the builds ended. Daemon only
  ([`e1bf7e08`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e1bf7e082595ab4e15f5eb381c5249f6f4a8e512)).
- **rchd answers a wait that runs out while the client still listens** (`bd-qu9ag`). A client stops listening one
  second after the wait it asked for, counted from its request. rchd counted from the queue row, which it writes after
  a first selection round, and looked at the clock once a second, so the answer often came too late and the client
  reported the build as unconfirmed although nothing had started: 23 of the 43 long waits that ran out on one
  dispatcher in 19 hours. rchd now counts from the request's arrival, never sleeps past the end, and keeps one percent
  of a long wait, at most 10 s, for the answer. Daemon only
  ([`fe3a2112`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fe3a2112cd69bf3a4b4216c5202d00bb7db32ca7)).
- **`rch jobs` lists a large job history in seconds** (`bd-jq5lw`). `rch jobs pending` took 175 s on a Mac dispatcher
  with 95,000 journals at load 530, and `rch jobs` printed nothing in 280 s. Eight threads now read the journals, and
  an owner recorded under an earlier boot counts as gone without asking the kernel about its old PID. The output and
  its errors are the same as before. Client only ([`1cc99913`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1cc99913b5c7144480b3080a9ea64963a9c12bce)).
- **A retry waits out a daemon restart and keeps the previous attempt** ([`dedc6a06`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dedc6a06dda43307692be2e99ca72d5b8beae507)).
  A retry that met a restart refusal and then a silent daemon sent another request that could be admitted without an
  answer; it now returns the refusal. For 120 s after admission reopens, a busy answer may still queue. A missed lease
  renewal during the wait is logged and no longer ends the build. Recovery of a job that holds slots or source retries
  after one, two and four minutes for its first three failures. A patient selection counts workers kept out only by
  recent critical pressure, or the cooldown after it, as recovering instead of gone; a worker below the disk floor is
  still excluded. Client and rchd, each on its own.
- **A commit without a toolchain file builds with the caller's toolchain** (`bd-bc6l0`). `rch exec --base C
  --clean-overlay` refused every Rust build of such a commit. The caller's rustup now decides, as for a clean checkout
  in that place: `RUSTUP_TOOLCHAIN`, a directory override, a toolchain file above the repository, the default. A
  toolchain file that only lies in the checkout is passed over. Without any choice the refusal stays, and its text says
  that the commit has no toolchain file. Client only ([`e2c7fdf1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e2c7fdf150b1bc35b75815e8b97fb21919ef90f4)).
- **Builds inside rch's own shells get the selected Rust toolchain again** (`bd-wr7tc`). The managed Cargo cache, the
  clean-overlay guard and the build-source aliases put the command into a shell, and since `392270bd` (in every
  release since November) rch added a toolchain only to a command it could read, so those builds ran with whatever the
  worker selected: `RUSTUP_TOOLCHAIN` from the caller was lost, and the exact release of a floating channel
  (`bd-g4ho1`) never applied to an ordinary Cargo build. The toolchain now goes into the outermost shell's environment.
  A toolchain named in the command still wins, and nothing is set when the worker would pick the same compiler itself,
  usually from the uploaded toolchain file. The exact release is used only if it also has every target that the
  command asks for and the project declares. Where a worker lacks the exact release that the dispatcher has for a
  floating channel, each build on that channel now prints `[RCH] warning: this worker lacks <release> …` and uses the
  worker's own release; `rch workers sync-toolchain` installs the missing one. Client only
  ([`37141a02`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/37141a02a335ee31f636cd28715431d7ba7bc9fe)).
- **`cargo zigbuild --target` builds work with cargo-zigbuild 0.23.3** (`bd-49pjm`). rch gives a build its source
  stamp as two `--config` options, the second a lone `env.RCH_BUILD_SOURCE.force=true`. cargo-zigbuild 0.23.3 reads
  each `--config` on its own when it has `--target` and refused that one, so every such build failed within seconds
  on the workers with that version (hz3 and hz4 on 2026-12-23). `cargo zigbuild` and the `cargo-zigbuild` executable
  now get the form `cargo nextest` already gets: the value alone, with the same stamp set in the environment. Client
  only ([`f2839040`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f2839040d23e83d4e793fd4e8ea8f8f275fdd22b)).
- **A Cargo JSON caller gets the library of a named package** (`bd-bwjhf`). `RCH_CARGO_JSON_STDOUT=1 cargo build --lib
  -p PACKAGE --message-format=json` was refused, although named binaries, examples, tests and benchmarks worked, and
  since Cargo 1.102 keeps rlibs in its build cache the ordinary transfer does not bring them back either. The library
  is now found by its package, because a manifest can rename the crate; every file of its record comes back and is
  reported under the caller's paths, also from the build cache. Only packages from source on disk match. Without a
  literal `-p` the command is still refused before anything runs, and an ordinary `--lib` build is unchanged. An older
  client refuses to recover such a job. Client only
  ([`aa7f7e1c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aa7f7e1c50e807c07b32ecb77ca11870a160d4cd)).
- **Disk supervision stops fewer innocent builds** (`bd-hi8a3`, `bd-7hqpw`, `bd-o9wqe`). The supervisor keeps room for
  two more seconds at the observed write rate, which had no upper limit: space reserved in one step between two close
  samples stopped a build that had written 8 KiB with 48.8 GB free. The rate now counts at most 8 GiB/s. A new, empty
  build pool that a worker cleaner removed before the start is created again (on hz3 a build was refused with RCH-E330
  after its whole upload, 18 s after the janitor removed the folder). Needs `rch-wkr` 2.1.51 on the worker
  ([`79b16461`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/79b16461d5a4bd7d405e3302982765f3b44c66c7),
  [`38c47cc0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/38c47cc0bb29ce35c20152a05a1377106650b01b)).
- **A finished source step on a Mac worker is no longer refused at random** (`bd-mk3xg`). The guardian of a source step
  confirms its result by killing its own process group, and its observer accepts the result only if that signal ended
  it. The guardian called `exit(73)` right after the kill, and macOS can let the exit win. A complete result was then
  refused ("the guardian did not confirm its result (exit status: 73; 27 of 27 reply bytes)"). On mac-mini-max the
  released 2.1.50 program failed 36 of 300 runs that way in one comparison and 68 of 300 in another; with the fix it
  was 0 of 300. The guardian now waits for the signal. Linux was not affected. Needs `rch-wkr` 2.1.51 on the worker
  ([`4c498d41`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4c498d416ef904d782d6ff626675d7312c7e1c14),
  [`faacde18`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/faacde1832140c0e30f1ca9cdb17992b1b18ab94)).
- **An unchanged source file on a network share is no longer taken for a replaced one** (`bd-q3fha`). An isolated build
  stopped with "source replaced while hashing" when the lookup by name and the opened file differed in any detail, times
  included. On a network share the lookup can come from the client's cache; mac-mini-max refused seven builds that way
  in one night. The lookup now only has to agree on inode and type, and everything after opening is compared as
  strictly as before. A refusal names the file, and a change names the fields. Needs `rch-wkr` 2.1.51 on the worker
  ([`6ccd706a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6ccd706aaedc502f71f8454f63b4cd403c688bae)).
- **Files whose names start with `_` reach a Mac worker with a network share** (`bd-7vdmk`). rsync writes `_x.ts` as
  `._x.ts.AbC123` first, and macOS keeps `._` names for itself, so every new or changed `_*` file in an existing folder
  failed there. For Mac workers rsync now writes unfinished files into `.rch-tmp`. A failed upload also reports rsync's
  own reason; before, the record kept only progress lines. Client only
  ([`70250e58`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/70250e583fa13348e6238144dbe04ceb25c51fe8),
  [`db5d0be4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/db5d0be4e8fdb99f87db48e31cd53e1249979050)).
- **rchd stops rereading finished job records** (`bd-lscan`). Every 30 seconds the search for dead jobs opened and
  parsed every record in the job folder. With 89,000 records on a Mac one round took longer than 30 seconds, so rchd
  never stopped reading. It now skips the records it has seen finished and settled until a new version of one appears.
  Unfinished records are still read every time. Needs rchd 2.1.51
  ([`90d4fc51`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/90d4fc519787f1a8faec61be2ce0f463df207e9a)).
- **A build right after another of its project stays on the warm worker** (`bd-q4qsw`). When a build ends, rchd measures
  that worker's disk again, and until the sample arrived the worker was not eligible: a build that followed at once went
  to a colder worker and compiled everything again. In hetzner2's history 0 of 6 builds that started within a second
  stayed. A fresh request now waits up to 3 s for the sample, if only that keeps the warmest worker out and every
  alternative is colder. Queue polls, `fastest` and `fair_fastest` do not wait. Needs rchd 2.1.51
  ([`ca5f2201`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ca5f220153e1e6bd3f681616bdbb229c494d7597)).
- **A package that was never measured no longer gets its project's largest disk budget** (`bd-xpan4.9`). `cargo test -p X`
  without a measurement of its own took the largest narrow run of the whole project as its estimate: in one project a
  one-crate test asked for 49 GiB because another test had grown 39 GiB, and workers refused it. The project's history
  can now lower such an estimate below the default but not raise it above. A command that was stopped at its budget still
  gets at least twice that size. Replayed on 62 first runs of two dispatchers, the mean budget falls from 14.7 to 10.9 GiB
  and from 21.9 to 12.8 GiB, with 3 runs over budget instead of 1. Needs rchd 2.1.51
  ([`8e812f79`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8e812f79ac366003766383399f8a63400be3ba16)).
- **Two daemons that start in the same second no longer number their builds alike** (`bd-gyzcv`). rchd took the start
  second and counted from 1, so a worker that both used refused the second build as a repeat (exit 120). The count now
  begins at a random place. Needs rchd 2.1.51
  ([`ecb67602`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ecb67602011b786e1af38e9048c2516b3362a3c8)).
- **An opt-in trace shows what each upload attempt sent** (`bd-xehux.6`). With `RUST_LOG=rch::source_upload=debug` the
  client logs the bytes of every attempt, including attempts that fell back to another method or were refused late,
  which the totals do not show. Nothing changes without it. Client only
  ([`f0eb0ad1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0eb0ad10072b42304b07a2386715b296568e0ec),
  [`33996340`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3399634090fc3b2e46a192309d0008125c67975e)).
- **A large build folder on a network share no longer ends its build** (`bd-5hrwy`, `bd-4sytm`). The worker's disk
  supervisor walked a build's folders with one thread, and its first scan had a fixed time limit, so on the Mac
  worker's network share a folder with tens of thousands of entries could not be scanned in time and every build in it
  ended. On that share eight lookups at once were two to three times as fast as one. A walk still runs alone for one
  second, then gets seven helpers, newest directory first, and a directory that disappears or is replaced no longer
  ends the walk. The first scan earns another scan period for each 30,000 entries it looks up, up to the late-scan
  limit; a stalled disk that looks nothing up still ends the build, so it can move to another worker. On mac-mini-max,
  with 437,209 entries on the share, 2.1.50 gave up in each of three comparison rounds and the fix finished its first
  scan in 15.8 to 36.9 s. A build whose
  supervisor has stored its receipt and only waits for its process to exit is no longer called unconfirmed when a
  stalled disk holds that exit: the guardian first waits out the receipt interval. Needs `rch-wkr` 2.1.51 on the
  worker ([`8f21c56f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8f21c56f1b7079a8c926aae6b854254971aae67a),
  [`06271665`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/06271665d708fa6557a03b63c6f004f836f70b6c)).
- **A memory stall that is not a shortage no longer blocks a worker** (`bd-k7m2w`). ts1 refused every build twice on
  2026-12-22 with `memory_pressure_critical`: once with 43 GiB free, because one build had reached its own session's
  `MemoryHigh`, and once with 112 GiB free, while programs waited for huge pages. The Linux collector now drops such a
  stall when at least 16 GiB is completely free and both user slices are below 90% of their limits. Needs `rch-wkr`
  2.1.51 on the worker ([`f1ff8797`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f1ff8797ed1b14ff9b41dc66897592020d2d8d4d)).
- **Slow disks lose fewer builds before Cargo starts** (`bd-w8n3c`, `bd-uhk9u`). After a clean-overlay upload the
  worker reads every source file back, and that check stopped after a fixed 120 s; it now gets as long as the upload
  took, between 5 and 30 minutes. Each build also repeated 12 directory fsyncs on the worker; `rch-wkr file-sync
  confirm` now flushes a directory set once and keeps a record of it (a symbolic link, so a build stays cancellable
  under a file size limit). An older worker, or one that cannot report file birth times, flushes as before. The first
  build after the update still does one full flush. Client and `rch-wkr` 2.1.51 ([`365bd2d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/365bd2d336931338f03373339eb32a41ed8f1dd1),
  [`cc40dbd1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cc40dbd173b8de448919365bad4c64c6b2596982),
  [`6ac95326`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6ac95326ba6ffe87014b98a1a215a00523559090)).
- **Capability reports no longer start every tool again** (`bd-cm0j8`). Every rchd asks each worker for its
  capabilities about every 30 s, and npm, node, bun, zig, go, nix and the native compilers were started for each
  report: on 2026-12-23 the vmi workers got 8 to 18 reports in 30 s at 0.8 to 2.6 CPU seconds each. A successful check
  is now kept for 5 minutes in `<cache dir>/rch/tool-checks.json`, bound to the environment and to every file the name
  can resolve to. A failure is never kept. rustc, the Cargo check, load, disk and reservations are still read every
  time. Needs `rch-wkr` 2.1.51 on the worker ([`2a54ca1c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2a54ca1c552f6050b6a5a7008f8ad60951346d14)).
- **The periodic cleanup sweeps up to eight workers at once** (`bd-s4yqk`). Workers were visited one after another,
  so each one that used its whole 10-minute timeout held up the rest: on a dispatcher with 20 workers and a 20-minute
  interval the median time between finished rounds was 74 minutes, with 68 timeouts in 24 hours. What happens on each
  worker is unchanged. Needs rchd 2.1.51 ([`154d2843`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/154d284310f652ac69f69a07e7031ed4bd761bd0)).
- **A cleanup sweep no longer loses a worker's recorded projects for a cycle** (`bd-lvebw`). The claims registry was
  not read when its folder's times had moved, but builds add lock files there every one to three seconds (on one
  worker 26,390 of 27,286 entries were lock files and 4 were claims): 54 of 62 such lost cycles on one dispatcher in
  18 hours, and 12 of 40 cycles on the worst worker. The reader now lists the claims once more and repeats only when a
  claim came, went or was replaced. A metadata lock file whose times moved is accepted while it is still the same
  private file with a single name. Needs `rch-wkr` 2.1.51 on the worker
  ([`ac6d9adc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ac6d9adc78b65681744ca118f331e35fb3d2dc06)).
- **`rch gc --scratch` shows and clears idle build temp folders** (`bd-1qs3l`). A project that stops building on a
  worker leaves `<mirror>/.rch-tmp` behind, about 68 GB on 15 workers on 2026-12-22. The command lists each worker's
  idle entries with sizes; with `--apply` it removes them under the rules the upload-time pruning uses. Anything
  changed within 24 hours, open in a process, marked, holding a `.git` or under `.sbh-protect` stays, and so do the
  Cargo caches. The daemon's worker target sweep, when it is turned on, now also removes idle temp folders in
  projects that no upload visits any more (the owner approved this on 2026-12-23, `bd-8p44a`). It spends at most two minutes per
  worker and cycle, checks each folder at most once an hour, and starts with the one checked longest ago. Needs
  `rch-wkr` 2.1.51 on the worker. An older worker answers `rch gc --scratch` with an error and is skipped by the sweep
  ([`282dbb90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/282dbb90d11fd28949a4328453f51e25f0e4f9c3),
  [`4e39c632`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e39c632a808456b24be8d54fc57f5d82efafbb1),
  [`c637db27`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c637db27441407c89c215030c0fbc7cde8d7ee67)).
- **`rch status` counts each command once, by how it ended** (`bd-xpan4.7`). It counted attempts on workers, so
  commands that never got a worker, or whose client was killed, did not show. Each `rch exec` now writes a row to
  `commands.jsonl` next to the incident ledger when it asks for a worker and when it ends. `rch status` shows how many
  commands of the last 24 hours got their result from a worker and what became of the others, also as `data.commands`
  (status schema 1.4.0) and as `error.context.commands_24h` while the daemon does not answer. Cancelled commands are
  listed but do not lower the percentage; a full disk, a missing tool and a killed compiler do not count as answered.
  Client, and rchd 2.1.51 for cancelled builds ([`83d60656`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83d60656c8df789e754f05c38c679ddca09730a8)).
- **A lost `--json` result names its job** (`bd-eh0nw.25`). When `rch --json exec` cannot write its result, for
  example to a closed pipe, the error names the job and says to read it with `rch jobs show` before running the
  command again. Client only ([`422ce859`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/422ce8595fad79c58f8ccd5590509eb027b63802)).
- **The Git status request is validated before any root is probed** (`bd-bz4iw`, GH #120, #132). Raw NULs and invalid
  trailers are refused first, so a Git helper cannot read later roots. Client only ([`027127b5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/027127b5a32b97bfcd3dc95d9478df9a04d4be17)).
- **A cleanup sweep reports what it removed when the disk can no longer be measured** (`bd-06f7h`). If `df` failed
  after the sweep began, the script exited without its metrics line; it now prints it with `after_kb=unknown`. Needs
  rchd 2.1.51 ([`b80f1ecd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b80f1ecdcfe5aad382043c08dc8497c628713986)).
- **RABS: metadata index backups, and syncing keeps the index's locks** (`4pidu.59`, `bd-a9nav`). `RABS_BACKUP_DIR`
  makes rabsd copy its metadata index on a schedule (off by default), and `rch rabs backup create|status|verify` does
  it by hand. Each generation is checked before it counts, and a damaged or set-back index never pushes out a good
  one. There is no restore yet (`4pidu.60`). Each sync also opened and closed `meta.sqlite`, which drops every POSIX
  lock the process holds on it, SQLite's included; the admission store now keeps one handle
  ([`9529c46a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9529c46a4ee1d04c4e8a3be56d01993dab7bb4d4),
  [`a0c67212`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0c67212b4a0dc7a54a3db1e7ab19a0815008519)).
- **RABS prepares native compiles and archives under umask 002** (`bd-umk02`). rabsd copies the inputs of a C or C++
  compile or an archive into a temporary folder and keeps the compiler's runtime there, which it refuses in a folder
  the group can write. The folder followed the daemon's umask, so on a host with umask `002`, the Ubuntu default for
  ordinary users, rabsd refused its own folder ("runtime retention parent is not worker-owned and private") and
  prepared no such action. 2.1.50 behaves the same. The folder is now created with mode `0700`
  ([`c8d6d313`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c8d6d313ce1c353174905c238a38f8b05eb7bf93)).
- **rabsd keeps a decision logged at the same moment as another** (`bd-eze8q`). On Linux rabsd dropped a log line
  whenever another thread was writing one, and Cargo compiles independent crates at the same time, so the trail could
  show a commit without its execution. A line now waits its turn, within the same 100 ms limit, so a log reader that
  has stopped still cannot hold up a build
  ([`0815c78e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0815c78ef5e62de4ee98233e7e816a5b36e71e17),
  [`9fb6afc4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9fb6afc4a5b59ac88c2d6f84ab4283c8d783f8df)).
- **Tests only** (`bd-p7auy`, `bd-hlz1y`, `bd-22gk2`, `bd-3n1qs`): seven tests that failed at random under parallel load
  ([`582537cf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/582537cf0ae214e2fef3dabefdc346a49075504a),
  [`a60e3846`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a60e3846c3b69f81d310b17c58933d57f5138c46),
  [`1b3e9c29`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1b3e9c29017df214e88cb6471730504fe9b17c00),
  [`23cd63c1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/23cd63c1e2f06cfafaa98763aa6f30b991a0fcd4));
  RABS tests that hold sockets or a runtime folder get short private folders outside the checkout (`bd-eze8q`:
  [`4721a106`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4721a1061bc1b8fe0b514c4a68b9c09e8268a508),
  [`a140fde0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a140fde0d7bdfe394a89d2859e9a986b392e1063),
  [`2b20174f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2b20174f650f4d971f41bb66f77239eeac52d76e),
  [`0299ce7e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0299ce7e85f7dbae3263c0166804fa5366834890)).
- **Docs only** (`bd-eh0nw.20`, `bd-hucur`, `bd-xpan4.4`, `bd-4irrn`, `bd-ljbuy`): the rch agent skills and the
  dashboard README no longer name commands or flags that rch does not have, such as `rch workers add` and `rch workers
  benchmark --force`, and the output migration guide's jq example reads a field that exists. The daemon restart runbook
  says which waiting builds a switch loses, by client version: a 2.1.50 client keeps its place, an older one can lose a
  waiting build. The README says that `rch queue`, not `rch diagnose` or `rch admit`, shows a wait for another
  machine's build
  ([`7b104fd3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b104fd39494f2a9d497823197d41f758cdefe4c),
  [`cd36f26a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cd36f26a29602b876b50dfc01c94d51f3879c771),
  [`dd955098`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dd9550982c46710f9e00df7c901d650430ef99de),
  [`4c3b0d09`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4c3b0d09ca78cb406a312da6fc7a221860d04660),
  [`b719cef7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b719cef76172345bcabbca502326eb6ec8c54d50)).

**Upgrade:** upgrade `rch-wkr` on every worker first, then on each dispatcher `rchd` first and then the client, `rch`
and `rch-hook`. Entries that name a needed part change nothing until that part runs 2.1.51. The notes on restarting a
busy rchd under 2.1.50 still apply: use `rch daemon restart --handoff` from a 2.1.50 or newer `rch`.

**Known issues:** Most of these fixes have not been counted on a live fleet yet; numbers above come from tests, trials and
replays unless they name a worker or dispatcher. Most large builds still teach rchd no disk size, or a wrong one
(`bd-xpan4.10`). A variable exported before a build can be missing on the worker (`bd-vtwdr`). A file at the root of a
dependency's Cargo workspace, such as a lock file that a member's build script reads, does not reach the worker
(`bd-rt7fw`). The hook still leaves `nohup cargo build &`, `! cargo build` and `bash -c "a; b"` local. On a Mac, `cargo
build` can compile completely on a Linux worker before rch refuses the result (RCH-E327, `bd-0586t`). On a dispatcher
whose rchd gets too little CPU, a restart through an older client can fail with "maintenance identity request timed
out"; nothing is stopped then, and the old daemon keeps running. Slow SSDs in two of our own workers still stall builds
for seconds to minutes (`bd-idh88`). Windows workers accept builds, but no build has run on a real one. On Linux workers
that rch logs in to without root, GC frees nothing until the process reader is installed (#181). Ordinary builds on
dual-role workers still go to the canonical mirror (`bd-p00ha`).

Scope window: `v2.1.50..v2.1.51`.

## 2.1.50 — 2026-12-23

A busy dispatcher can now be restarted into a new release at once: `rch daemon restart --handoff` leaves running builds
to the new daemon and reports what became of each. Workers no longer reserve disk twice for what running builds have
already written, first builds get smaller disk budgets, and rchd keeps its build ownership and learned disk sizes
through a reboot. Builds that asked to wait keep asking a full queue, wait out a daemon restart and sit out a missed
health probe, and the hook offloads the builds inside shell lists such as `cd x; cargo test 2>&1 | tail`.

- **Disk that a running build has already written is no longer reserved twice** (`bd-xpan4.1`). A worker reserved the
  whole budget of every live build until it ended, but its free space was already smaller by what the build had
  written. Those bytes counted twice, and builds were refused beside disks that had room. Each disk supervisor now
  publishes how much its build's output has grown, and admission subtracts that from the build's budget. A missing,
  old, torn or foreign count means the full budget, as before. The capability report shows the written part as
  `written_bytes` and no longer includes it in `reserved_bytes`, and rchd subtracts it from its own sum, never from
  builds that have not started. In a test on a private 3 GiB disk, a second build that fits only without the double
  charge ran when both sides were new and was refused in every mix with 2.1.48. In five snapshots of all live builds on
  the fleet, what builds had written was at most 5.8% to 6.9% of what they reserved, so the gain is small; it falls on
  workers that are full on paper, for example vmi1152480 would have gone from 0.2 to 8.3 GiB of room. Needs
  `rch-wkr` 2.1.50 on the worker and rchd 2.1.50 ([`6c8bdeaf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6c8bdeaf1d96b96facc1302e8d22b1144e437a0c)).
- **First builds of a project get smaller disk budgets** (`bd-xpan4.3`). Until a project has eight measurements of a
  command, its budget comes from fixed estimates. They were wrong in both directions, 24 GiB for tests that used at
  most 10 and 4 GiB for builds that used 63, and on hetzner2 a two-file fixture got a 30 GiB budget, so that
  `rch diagnose` found none of 12 workers admissible, 10 of them for disk. The estimates are
  now, in GiB of growth for the whole workspace, other narrow runs and one package: `cargo test`, nextest and bench 16,
  12 and 10 (were 32, 24 and 10); `cargo build` 12, 8 and 8 (were 16, 8 and 4); `cargo check` and clippy 10, 6 and 6
  (were 8, 2 and 2). A plain `cargo test` of a new project needs 25 GiB free instead of 40. A command stopped at its
  budget now gets twice the growth it was stopped at, if that is more than the estimate; before, it got the estimate
  back. Replayed on the records of three dispatchers (the first eight runs of each project and command, 760 in all; no
  Mac among them), the mean first budget falls from 14.1 to 12.4 GiB and the share of runs stopped at least once from
  3.8% to 1.3%. Needs rchd 2.1.50
  ([`eb67a41a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eb67a41a58cf94a672f22eac26c51b48e33cc92b),
  [`fbce2d7b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fbce2d7b8a08be26ce0acfaec762087dea488fde)).
- **A cleanup sweep that meets a folder held by a build's claim no longer fails** (`bd-06f7h`). The sweep took a valid
  claim for unknown ownership, counted a remove error and exited 1, and rchd then dropped what it had freed: on ovh-a a
  sweep that removed 5 folders and freed 6,088 MB was logged as failed. Such a folder is now kept and counted as
  `held`, the sweep prints `RCH_CLEANUP_SOURCE_HOLD dir=… claim=…` and exits 0, and a sweep that ends with an error
  still reports what it removed. A claim that cannot be verified is still an error. The pass that evicts idle build
  pools runs only after a sweep without error, so it now also runs on workers where one old claimed folder used to
  switch it off, and some builds there will find a cold target. Needs rchd 2.1.50
  ([`eb67a41a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eb67a41a58cf94a672f22eac26c51b48e33cc92b)).
- **The opt-in mirror sweep also makes room for the next large build** (`bd-7896d`, GH #158). It evicted warm caches
  only below the placement ratio, while a worker refuses builds well above it once running builds have reserved its
  free space: on hetzner2 a workspace `cargo check` was refused by every worker while six of them had 48 to 87 GiB
  free. The sweep now also aims at room for one large build (a 30 GiB budget) beside what running builds have
  reserved. It first adds up what idle caches could free and evicts nothing for this line when they cannot reach it;
  the daemon log then says how far they reached. With default settings that line stays at 40 GiB free, although
  first-build estimates are lower. The sweep is still off by default (`remediation.pooled_target.reaper_enabled`).
  Needs rchd 2.1.50 ([`c840c000`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c840c000997c63cbf146439e293d1b1f0b5475a6),
  [`eb67a41a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eb67a41a58cf94a672f22eac26c51b48e33cc92b)).
- **One folder with a line break in its name no longer stops all cleanup on its worker** (`bd-zjh6a`, `bd-ym68w`). Both
  discovery walks, the worker's own and the one in rchd's sweep script, ended on such a path, so every sweep and every
  `rch gc` there reclaimed nothing until somebody removed the folder. The folders were left by tests. On 2026-12-22
  mac-studio logged 9 sweeps that failed this way on vmi1264463 and 5 each on hz4 and ovh-b. The path is now left out,
  its folder is kept, the walk goes on and prints `RCH_GC_DISCOVERY_SKIPPED_PATH`. Other walk errors still end it.
  Needs `rch-wkr` 2.1.50 on the worker and rchd 2.1.50 ([`1445cd6e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1445cd6ef5bcbe1cca8087ad987bac81701891ed),
  [`c840c000`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c840c000997c63cbf146439e293d1b1f0b5475a6)).
- **A busy dispatcher can be restarted at once and keep its builds** (`bd-xpan4.4`). `rch daemon restart` refused while
  builds ran or waited, `--drain` waited for all of them and `--wait-idle` for a moment without any, which busy
  dispatchers do not have for days: hetzner2 still ran rchd 2.1.47 with 2.1.48 on disk. `rch daemon restart --handoff`
  restarts now. Running builds go on under the new daemon, waiting ones ask it again, and the command reports for each
  running build its phase, the time to reconnect and the result. Before admission closes it checks that the new program
  answers `--version`, that the running one can be put back if it differs, and that no build uses an SSH connection of
  the daemon. If the new daemon does not come up, the old program is put back and started, and the failed one is kept
  as `rchd.failed-<version>`. In 25 handoffs on a private daemon, with one build in upload, execute, retrieval,
  finalize or waiting each time, all 25 builds finished with their own status, and admission was closed for 792 ms at
  the median and 5,559 ms at most. If the old daemon dies during any restart, the command now starts the new one once
  the old process is proven gone, and the report still names every build. `--force` does not interrupt running builds,
  although its help said so; unlike `--handoff` it does not check, wait or roll back. `rch update` and the fleet roll do
  not use the handoff yet, and the systemd and launchd paths are covered by unit tests only. Needs the 2.1.50 `rch`;
  the daemon it replaces may be older, see below ([`12cc2ef5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/12cc2ef5c6734b3cb70bdbca5ebd2272ffa90824),
  [`315232e6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/315232e64d57d735eb2021baf2c29211b945aa3c)).
- **rchd keeps its state through a reboot** (`bd-xpan4.2`). On Linux rchd keeps its build ownership, history, source
  fences and learned disk sizes beside its socket in `$XDG_RUNTIME_DIR`, a RAM disk that a reboot empties. The
  restarted dispatcher then knew nothing of the builds still running on its workers, sent new ones on top of them and
  sized every disk reservation from the fixed estimates again. This was found on eight dispatchers. The live files stay
  where they are, and a thread copies changed ones to `<state>/daemon/<socket path>/` every 30 seconds (disk sizes every
  10 minutes) and once more at a graceful stop. A start puts back every file that is missing beside the socket. A
  power loss can cost the changes since the last copy. In a test that killed a dispatcher and its clients with builds
  running on a real worker and emptied the runtime folder, the new daemon knew the builds, and its ordinary cleanup
  freed their slots 30 and 25 seconds later. Without the copies it showed every slot as free while seven processes of
  the old build still ran. Not used with `--history-file` or for sockets outside `/run` and `$XDG_RUNTIME_DIR`. An
  older rchd ignores the copies. Needs rchd 2.1.50 ([`873833fc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/873833fc9cf3dcbaed0ba4aac1357cedfdd7fdfa)).
- **After a restart rchd sends a project back to the worker with its warm cache** (`bd-9is9v`). Cache affinity lived
  in memory only, so after every restart a project's first build could go to a worker that had to compile everything
  again. rchd now rebuilds it at start from the finished builds in its history (the newest 100, or
  `--history-capacity`), as far back as pooled target folders are kept. With a private daemon and a mocked worker,
  2.1.48 answered `success` after a restart and the new daemon `affinity_pinned`; a real restart has not been measured.
  Needs rchd 2.1.50 ([`2ed9d6a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ed9d6a900a02ed15fe747b740fffa9e386d2295)).
- **A build that asked to wait keeps asking a full queue instead of being refused** (`bd-6me0a`). When the daemon's
  queue was full (`[queue] max_depth`, default 100), such a build was refused at once, however long it could have
  waited. On the busiest dispatcher that was 77 refusals a minute, most of them the same commands started again. The
  client now asks again every 10 to 15 seconds with the time it has left, and gives up only when its own wait is used
  up. In a test with `max_depth = 1`, two builds that found the queue full finished after asking again 3 and 5 times;
  the 2.1.48 client refused both at once with exit 103. Previews and builds that do not wait still ask once. A build
  that asks again holds no place in the queue, so a newer one can get a freed place first. Client only; it needs a
  daemon from 2.1.49 on, which says that the queue is full ([`23a3af9d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/23a3af9dc66a6d1bd6c490a1e180c56a313d6115)).
- **The hook offloads the builds inside shell lists** (`bd-ix9g6`). It recognized a build only when it was the whole
  command or the last one of a plain `&&` chain, while agents mostly write lists: `cd x; cargo test 2>&1 | tail`,
  several lines, `cargo build || echo failed`. Of 734 different commands from 21 days of agent sessions that start a
  build on one Mac, 2.1.48 marks 6 and this version 182 (94 Cargo, 84 `bun test`); another 180 ask for a local build
  and stay local. Lists joined by `;`, `&&`, `||`, `&` or line breaks get the marker in front of each build, and all
  other bytes stay. A line with heredocs, subshells, groups, substitution, loops, conditions or functions, one that
  replaces `PATH` before the build, and a list that exports a variable that would not reach the worker are left alone.
  A test runs original and rewritten lines in bash and zsh and compares output, exit status, files and the programs
  that ran. For single commands: a line with `RCH_SHIM_LOCAL_IDE=1`, or with `RCH_REQUIRE_REMOTE=0` and
  `RCH_CARGO_WRAPPER_BYPASS=1`, stays local as the Cargo shim promises (up to 2.1.49 the hook sent it to a worker);
  `rustc +toolchain -V` and `ninja --version` are no builds; `awk`, `cut`, `sed`, `sort`, `tr` and `uniq` may follow a
  build in a pipe; and a command that began with a blank line no longer runs locally. Not covered yet: `nohup cargo
  build &`, `! cargo build`, `bash -c "a; b"`. Client only, in `rch-hook` and `rch`
  ([`0bd2cbed`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0bd2cbed83d8c3ffd548973b9dcf3c41e20244b3)).
- **`rch diagnose` and `rch admit` judge a whole shell line as the hook does** (`bd-0uh10`). `rch diagnose 'cargo
  build && ls'` read the line as one Cargo command and said it would be offloaded, while the hook leaves it local, and
  `rch exec` handed such a line to the compiler as arguments. Diagnose and admit now use the hook's decision, follow a
  leading `cd`, check admission for the command that `rch exec` would receive, and show the rewritten line in
  `hook_runs`. `rch exec` refuses a single argument with an unquoted shell operator (RCH-E301, exit 1) and says how to
  run it; `cargo test 'a|b'` is accepted. A chain whose earlier, local part sets `RCH_REQUIRE_REMOTE=1` is still shown
  as offloaded, although the hook denies it. Client only ([`a94f7dd6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a94f7dd608346fdfb73d335cd8f94841dfee0a69)).
- **Builds survive a daemon restart and a killed compiler more often** (`bd-xpan4.4`, `bd-99f5u`, `bd-fopx5`). A
  waiting build whose daemon restarted could ask in the gap of about 0.1 s before the new daemon had its socket, take
  the missing socket for "no restart", and end with exit 1, "Daemon socket not found", without reaching a worker. A
  plain `rch daemon restart --force` lost every waiting build this way in a test. The refusal that admission is closed
  now counts as proof of the restart, so the client keeps waiting. In a test with both clients, 10 of 10 waiting builds
  of the new one finished and 0 of 2 of the older one.
  A retry on another worker that met a restart asked every candidate, got the same refusal and ended with exit 120,
  although no worker had been asked. It now waits for admission to open and asks again, and after that wait it treats
  workers the new daemon has not heard from as busy. Cargo exits 101 both for a compile error and when the worker's
  kernel kills a compiler. A compile-only command whose `rustc`, `clippy-driver`, `rustdoc` or build script died of
  SIGKILL is now retried on another worker, without taking the first one out, and a command that may not be repeated,
  such as `cargo test`, says that a compiler was killed and Cargo reported no compile error. The kernel journals of 14
  workers and hetzner2 showed 7 killed compilers in 14 days. Client only ([`561ce5b3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/561ce5b333321f8175f02422c743fef20f5b45ea),
  [`cb9c82c4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cb9c82c47f0ab780adc5bd43a0b6e0cd6a952b40),
  [`d47246f4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d47246f4156d05f1aa3abfc339eb37ce65b6d7ee),
  [`0502f04b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0502f04b2f16ce78d449b22f09c5353eaa8dd61d)).
- **The default time limit of a build is 30 minutes instead of 5** (`bd-6b9j5`). A cold build of a large graph on a
  shared worker takes longer than five minutes, and a build stopped at its limit returns nothing. `[compilation]
  build_timeout_sec` now defaults to 1800 seconds, the same as tests. A configured value still wins. Client only
  ([`6f943022`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6f943022ac82c53137c745dc351875bfc6086b47)).
- **Waiting builds keep their place through a missed health probe, a short outage or their own project's builds**
  (`bd-jpfso`, `bd-6h6nr`, `bd-70vsm`). When the last worker a waiting build could use missed one probe, every waiting
  build was refused at once: in a test with two workers and 64 builds, one probe that ran into its 10-second limit
  ended 58 of them within ten seconds. A waiting build now keeps its place while a worker it could use has missed a
  probe but is not declared down. A build that must run remotely, or that asked for a long wait, also sits out an
  outage of up to 600 seconds (of 136 outages on one dispatcher, the longest took 591 seconds), and it queues, instead
  of being refused, when only builds of its own project hold the workers that could run it. A build that may run
  locally still gets its answer at once. No real outage was produced in the tests. Needs rchd 2.1.50; that a build
  must run remotely comes from the 2.1.50 client ([`2ed9d6a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ed9d6a900a02ed15fe747b740fffa9e386d2295),
  [`d7feff90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d7feff903c99bfbb79a3d462e2068cdb749936c2)).
- **Clean-overlay builds of one target pool no longer queue behind each other on one worker** (`bd-ufkoa`,
  `bd-tq8on`). Every `--base` build had an identity of its own, so rchd could not tell that two of them share a
  target. It sent the next build of a pool to the worker where the first one held it, and that build waited there with
  its slots and disk reserved: on hetzner2 three builds waited the full hour for the pair lock and were then lost. The
  client now names the pool in the identity, and rchd lets one overlay build per pool run on a worker. The next one
  goes to another suitable worker or waits in the queue without slots or disk. With three `cargo check` of one pool on
  two idle workers, the time each held a slot before it could start went from 5.8, 59.4 and 116.5 s to 3.5, 2.4 and
  3.0 s, and all three were done after 99 s instead of 174 s. rchd also records cache warmth by pool, so an overlay
  build now returns to the worker that holds its warm target; before, it never did. If only one worker suits and the
  build ahead runs longer than the queue wait, the waiting build is now refused. rchd sees only its own builds. Needs
  the client and rchd 2.1.50 ([`d7feff90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d7feff903c99bfbb79a3d462e2068cdb749936c2),
  [`2ed9d6a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ed9d6a900a02ed15fe747b740fffa9e386d2295),
  [`fbce2d7b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fbce2d7b8a08be26ce0acfaec762087dea488fde)).
- **The polling around a running build slows down as the build gets older** (`bd-o9wqe`). On trj each running build
  cost about 40% of a CPU in rch's own polling for its whole life, sampled with watcher scripts from before 2.1.48. The
  watcher and watchdog start at 0.1 and 0.2 s and pause 0.5 s after 500 passes and 1 s after 1,100; a failed check
  goes back to the first rate. The output followers go from 0.2 s to 0.5 s and then 1 s while there is nothing to
  copy, and new output resets them. After a slow walk of the output the disk supervisor may rest up to twenty times as
  long as the walk took, between 2 and 30 s, but only while free space shows no overrun and the room left in the budget
  after the last complete walk would last that long at half a gigabyte per second. A build close to its budget, or one
  whose free space fell by more than its budget, is walked at the first rate again: free space that another program
  returns can hide a build's own growth from the free-space check. On trj, for a silent job, the watcher shells used
  9.11% of a CPU at the first rate and 2.29% at the 1-second step, the output followers 6.51% and 1.38%, and the disk
  supervisor over a tree of 120,000 files used 10.0% instead of 44.1% (measured before the rest was tied to the room
  left in the budget). Live builds have not been measured yet. Needs the client for the watchers and followers, and
  `rch-wkr` 2.1.50 for the disk supervisor
  ([`46ec5eac`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/46ec5eac08cef2c3261dae83112384ff5212617e),
  [`9ecf54c3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9ecf54c3c7acbeee20e3c2b9d925fdb7abcbc007)).
- **A worker whose Cargo does not print a Cargo version no longer counts as a Rust worker** (`bd-mksu5`, GH #133). With
  rch-wkr 2.1.48 a coreutils banner still advertised Rust, and inherited shim markers left `cargo --version` blank.
  The worker's own probe, the dispatcher's SSH probe and the toolchain check before admission now accept only a
  `cargo <version>` banner, and `rch-wkr info` prints the version or why Cargo is unavailable. Needs `rch-wkr` 2.1.50
  on the worker and rchd 2.1.50 ([`ff3b8400`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ff3b8400b9f930800db4dda9baa2fd4cc4b1903a)).
- **`/ready` and `rch check` no longer say ready while reserved disk leaves no room for a build** (`bd-8u95x`). A
  worker's free slots now count only if its disk has room for the smallest build budget, 2 GiB, beyond the free-space
  floor and everything that running builds have reserved there, also builds from other machines. A worker that has not
  reported its disk adds no slots. When slots are free but reserved disk leaves no room, `/ready` answers
  `disk_reserved`, and `rch check` says so and exits 2. An `rch` older than the daemon shows that reason as unknown
  readiness. Needs rchd 2.1.50 and the client ([`2ed9d6a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ed9d6a900a02ed15fe747b740fffa9e386d2295)).
- **The queue holds a worker that it can drain, and status requests no longer stall selections.** A build that has
  waited 120 s may hold one worker. rchd now prefers one where other dispatchers leave enough slots, so that its own
  builds can drain it (`bd-5pl5r`), and no longer holds a small worker that the build may use only when no full-size
  one exists while a full-size one is merely busy (`bd-j8p0d`). A status request waited for the slowest selection,
  including SSH checks of a stalled worker, and every later selection waited behind it; it now only reads the restart
  barrier, and a retry asks for the status up to three times (`bd-wks4t`). On hetzner2 all 397 status answers in seven
  minutes came within 0.5 s, so this should matter rarely. Finished jobs older than seven days whose worker never
  confirms the source cancellation are tried once after a start and then once a week instead of every 6 hours; on css
  they caused 93% of the recovery warnings (`bd-vvlq8`). Needs rchd 2.1.50; the status retry is in the client
  ([`2ed9d6a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ed9d6a900a02ed15fe747b740fffa9e386d2295),
  [`d7feff90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d7feff903c99bfbb79a3d462e2068cdb749936c2)).
- **A worker that lost its `/Users/<user>/projects` link no longer refuses every Mac build** (`bd-v3n8d`). Creating
  the link waited for every claim on a project below the tree, and the refusal named one unrelated claim, not the
  missing path. On vmi1153651 seven claims were held, and one session counted 29 refusals out of 29. The dispatcher's
  build now adds the missing link and goes on when the other name is a folder. It waits only for a claim on the
  missing name itself or on a parent of it, or when the link would put two owners on one tree, and every such refusal
  first prints `RCH_SOURCE_TOPOLOGY_MISSING path=...`. Client only ([`d7feff90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d7feff903c99bfbb79a3d462e2068cdb749936c2),
  [`4e1c3d6b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e1c3d6b39ed7e9867a251dbd9facacd028f72b1)).
- **`rch exec` names the build settings that it does not send to the worker** (`bd-vtwdr`). `export
  RUSTFLAGS=-Dwarnings && cargo clippy` was offloaded, and the worker never saw `RUSTFLAGS`. `rch exec` now names
  `RUSTFLAGS`, `RUSTDOCFLAGS`, `CARGO_BUILD_TARGET`, `RUSTC_BOOTSTRAP` and their variants, and `CC`, `CXX`, `CFLAGS`,
  `CXXFLAGS`, `CPPFLAGS` and `LDFLAGS`, when they are set and the build would read them. It names variables, never
  values, and still does not send them, because a value can name a path or a CPU of this host. A variable set on the
  command line or sent by `[environment] allowlist` is not mentioned. Other exported variables still stay behind
  without a word. Client only ([`d7feff90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d7feff903c99bfbb79a3d462e2068cdb749936c2)).
- **Workers reserved for pinned jobs are reported as such** (`bd-jdqbz`, GH #156). `rch status --workers`,
  `rch -v queue` and the TUI label them `pinned only`, `rch queue --json` counts them in `workers_pinned_only` within
  `workers_blocked`, and `rch doctor` warns that such a worker takes only jobs pinned to it. `rch check` lists their IDs
  in `data.workers.pinned_only`, apart from `data.workers.unhealthy`, and returns 2 when every worker is reserved. An
  entirely reserved fleet shows `local_only` in `rch status`, while a preview that names one reserved worker can still
  be `remote_ready`. Client only ([`cf0ab793`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cf0ab7934de701b2dc9b49e88738e5b499156e30),
  [`ab387595`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ab3875956fd3fd5483c2187cad8bc524c8838fb7),
  [`d36af596`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d36af59631bea34d09225ec3e6f08fd58d56f506),
  [`c967f7bd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c967f7bdf69543c92e29e32c7d1d17f9c709e1ac)).
- **Clearer reasons when a build waits or is refused.** A worker kept for an older waiting build was reported as
  `active_project_exclusion`, "worker already has an active build for this project"; it is now
  `queue.held_for_older_build`, and a build pinned to it hears that it may queue (`bd-zlyrt`, rchd,
  [`71e4328a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/71e4328ab7a651e6b76443f2f876361eb33d01f4)).
  Repo convergence, a reliability quarantine and a low success rate are named before a disk or slot wait, so the
  caller no longer reads that the build only has to wait (`bd-4yu4o`, rchd,
  [`45413bc4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/45413bc43ba033fd131b37a6aef0aae6f87003c4)).
  `blocked by` lines name a full lane (`project.lanes_full`) apart from a source fence (`project.source_fenced`),
  because only the first clears when a build ends (`bd-5xgoa`, GH #134, client and rchd,
  [`b9e6ea2d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b9e6ea2de5ff4afa5bf864a64570298c578e929f)).
  A request that does not wait and finds every worker busy now gets the reasons per worker, not only "all workers at
  capacity"; on a private daemon that meant 86 GiB of disk needed and 83 free (`bd-eh0nw.11`, client,
  [`db769b84`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/db769b84edaae1ef5f64d6cdaf12c60cd60c5e9f)).
  `rch diagnose` reads the reason codes that rchd really sends, and when every usable worker is only busy it names
  `workers_busy` instead of `no_command_capability` (`bd-session-history-remediation-ocv9i.4.3`, client,
  [`fbce2d7b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fbce2d7b8a08be26ce0acfaec762087dea488fde),
  [`2ed9d6a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ed9d6a900a02ed15fe747b740fffa9e386d2295)).
- **`rch daemon logs` says whether the running daemon wrote the lines** (`bd-60n1u`). The command took the first log it
  found; on 14 of 20 Linux dispatchers that was a file or journal of a daemon that had ended weeks or months before, and
  nothing said so. It now asks the running daemon for its process id and start time, looks through the log files and
  the journal (user unit, system unit, process id) and prefers a source with lines from that daemon. Otherwise it warns
  on stderr with the age of the lines and a command that would show them. JSON gains `newest_line_at`, `daemon_pid`,
  `daemon_started_at`, `current` and `warning`, and `rch doctor` has a `daemon_log` check. rchd now reports the same
  start second on every status call. Client only, apart from that last part in rchd
  ([`87bca553`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/87bca55381f390063b52956c777c26f9770a90b3),
  [`070197ab`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/070197aba1161465396124d493f17800a136744f)).
- **Installing and removing the hook keeps the order of the keys in the user's settings** (`bd-eh0nw.33`). In a source
  install the daemon's automatic hook setup sorted every key of `settings.json`, because `install.sh` builds `rchd`
  without `rch` and so without serde_json's `preserve_order`; the published programs kept the order. Removing rch's
  hook moved the user's last event into its place when `PreToolUse` held only that hook and came before the others;
  the published 2.1.48 did that too. A property test over the settings of Claude Code, Codex (`config.toml` and
  `hooks.json`) and Gemini found the second case. Needs the client, and rchd for its automatic setup
  ([`693fd3e5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/693fd3e59a25c5065c72bcec9a2556a4b5fefab8)).
- **Commands give agents answers they can act on.** Without a terminal, `rch hook uninstall`, `daemon stop --force`,
  `daemon restart --force`, `fleet deploy`, `fleet rollback`, `fleet drain` and `workers discover --add` ended with
  "IO error: not a terminal", and `rch cancel --all` printed "No builds cancelled." and exited 0. They now exit 1,
  change nothing and name `--yes` (`bd-rj84r`, client,
  [`df246492`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/df2464920098583122f23325b9dfd42ac7989335)).
  64 places in messages, the README and the guides named commands or flags that rch does not have, such as
  `rch workers reset-circuit` or `rch repo sync`. Each now names one that exists, and the advice to run
  `rm -rf /tmp/rch/*` on a worker is now `rch gc` (`bd-2uap9`, client and rchd,
  [`01db779b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/01db779b000b60fc3c3d42de2374d4a5054dcfaa)).
  When the client cannot resolve the caller's Rust toolchain and refuses before it asks any daemon, the receipt now
  says `"command_started": false`, so an agent can tell that trying again is safe (`bd-eh0nw.22`, client,
  [`25c2d798`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/25c2d79809f8c9e8508b6fe7ccfa03dd395da03c)).
- **The Cargo shim keeps opted-in JSON builds on the worker** (GH #97, `bd-i0v33`, `bd-aekyj`). With
  `RCH_CARGO_JSON_STDOUT=1` and `RCH_REQUIRE_REMOTE=1`, a build with the formats `json,json-diagnostic-short` went to
  rch, but the same two in the other order ran local Cargo without a word, and named tests and benches went local too.
  The shim now honours explicit JSON delivery before its IDE rule, in any order, and keeps ordinary IDE checks and help
  queries local ([`41ef096d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/41ef096dbc1c58984300ab835da430c31c3f2826)).
  Grouped manifest flags such as `-vm` and `-qrm` chose local Cargo even with `RCH_REQUIRE_REMOTE=1`, while `-m` went to
  rch; they now take the same route
  ([`8aee557c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8aee557c0adac33dc496074866f3d1d56aa7e8a5)).
  `rch shim status` reports `interception = toolchain` when the rustup proxy comes first on `PATH` and every installed
  toolchain is wrapped; up to 2.1.49 it said `none`
  ([`4ea46234`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4ea46234679b7b9859af2989a344b4fb2f0e9ce2)).
  Client only.
- **Smaller fixes.** `rch jobs`, `rch jobs pending` and `rch jobs prune` exited 1 for a partial scan but answered
  `success: true` without an error; they now return RCH-E336 and keep the valid rows and finished reclamations
  (`bd-k5z40`, GH #164, client,
  [`f5839a41`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f5839a41e9c65d5d6a8ff3cf7d8fcf3fea812356)).
  Node and Bun preparation on the dispatcher avoids 130 extra `od` calls on failed or deep preparations (`bd-nn2ad`,
  GH #132, client,
  [`d2528b5a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d2528b5a62dc503d846b8b81f8b1762f08ff1d42)).
  A source install fetches Git dependencies with the git program: on thinkstation2 `cargo fetch --locked` took 184
  seconds, where Cargo's own client had shown nothing for more than 16 minutes (`bd-eh0nw.10`,
  [`7ac4a290`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7ac4a290ba7dffa77dddb673fa89ccf3c2ca3d4b)).
- **RABS.** A published output whose file was lost is stored again by the next build; before, the result stayed a
  cache miss for good (`rabs-root-4pidu.36.6`,
  [`b497eb06`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b497eb06614cf35a9c59984c7bd3033d0ad7c72b)).
  The two compile services now run the thread that scrubs the store, watches its size and collects garbage, as the
  plain daemon did, and stop with exit 2 on unusable settings (`rabs-root-4pidu.26.23`,
  [`6df963e9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6df963e9b5761a867d869e020ce3f2805e3daadb)).
  `rabs-replay` no longer takes a version 2 record with an exit from 129 to 192 as the tool's own result, because the
  shell that runs the tool exits in that range when the tool is killed by a signal; none of 3,811 version 2 records on
  eight dispatchers is in that range
  (`rabs-root-4pidu.55`,
  [`2c0fed88`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2c0fed884dbc9b6db7f6863c63f7d1c011664163)).
  A spool line that a crash or a full disk cut short no longer swallows the next record (`rabs-root-4pidu.57`,
  [`8910c02e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8910c02ef791638003bb30fc954137c6abd4b925)).

The live-worker probe also runs shell lists and job rules (`bd-eh0nw.8`,
[`a43d0de4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a43d0de41d7ca0c601e6d8e55046940ccbb49509)),
and `cargo test -p rch-hook` compares the website's hook demo with the real `rch-hook` on 47 events (`bd-eh0nw.16`,
[`807d22a5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/807d22a55ad8043e65f8590f18528b58752ef232)).

**Upgrade:** upgrade `rch-wkr` on every worker first, then on each dispatcher `rchd` first and then the client, `rch`
and `rch-hook`. The credit for what running builds have written and the Cargo version check need both the new
`rch-wkr` and the new rchd; with an older side, builds are charged their full budget as before. The new `rch-wkr` is
also needed for skipping folders with a line break in the worker's own walk and for the slower disk supervisor. The
new rchd is needed for the smaller first-build budgets, the state copies that survive a reboot, warm caches after a
restart, waits through a missed probe or a short outage, the cleanup fixes, `disk_reserved`, the queue holds and the
reasons that the daemon names. Overlay pools and the waits of builds that must run remotely also need the new client,
which tells the daemon both. Most other fixes are in the client: shell lists, the full queue, retries around a restart,
the 30-minute build limit and the messages. Coming from 2.1.47 or older: from its first sweep, the new rchd deletes
source copies on workers that are more than three days old (`<name>.retained-<identity>`), wherever the pooled-target
reaper is on. Copy out anything you still need from them first, or put a file named `.sbh-protect` in the folder.

**Restarting a busy rchd:** `rch daemon restart --handoff` is part of the 2.1.50 `rch`. It starts the rchd that the
service manager names, otherwise the `rchd` beside `rch`, and the daemon it replaces may be older: when a 2.1.46 daemon
with 2.1.46 clients was handed over in a test, builds in every phase finished. Clients up to 2.1.49 lose a waiting
build if they find no socket before they learn that admission is closed, so the handoff keeps admission closed until
the daemon has refused its waiting builds, plus one second. With a positive `[transfer] ssh_control_persist_secs`, a
daemon older than 2.1.50 cannot say which builds use its SSH connections, and the handoff is refused while builds run;
use `--drain` there. A plain `--force` restart also keeps running builds, but waiting builds survive it only with 2.1.50
clients; for older clients give them a drain window first, for example `--drain --drain-timeout 5 --force`, as for the
roll to 2.1.49. If the daemon dies without answering, a build that was waiting ends with exit 1 and has not started.

**Known issues:** Most of these fixes have not been counted on a live fleet yet; numbers above come from tests and
replays unless they name a dispatcher. The hook still leaves `nohup cargo build &`, `! cargo build` and `bash -c "a;
b"` local. Explicit Cargo JSON output is delivered only for named programs; `cargo build -p <library>
--message-format=json` names worker paths (`bd-bwjhf`). On a Mac, `cargo build` can compile completely on a Linux worker
before rch refuses the result (RCH-E327, `bd-0586t`). On a dispatcher whose rchd gets too little CPU, a restart through
an older client can fail with "maintenance identity request timed out"; nothing is stopped then, and the old daemon keeps
running. Slow SSDs in two of our own workers still stall builds for seconds to minutes (`bd-idh88`). Windows workers
accept builds, but no build has run on a real one. On Linux workers that rch logs in to without root, GC frees nothing
until the process reader is installed (#181). Ordinary builds on dual-role workers still go to the canonical mirror
(`bd-p00ha`). `rch jobs` is slow on a machine with tens of thousands of old failed jobs (`bd-rqyhi`).

Scope window: `v2.1.49..v2.1.50`.

## 2.1.49 — 2026-12-22

Library builds work with current Rust nightlies again, `cargo test > report` writes the report, and a small build no
longer opens nine SSH connections. rchd reserves disk from a project's own measured builds instead of a fixed estimate,
and it knows how many CPU slots other machines already use on a worker. A program's exit codes 127 and 255 are reported
as they are.

- **Library builds and programs with a `cdylib` dependency are delivered again** (`bd-3i4z8`). Cargo nightlies since
  2026-10-24, and stable from 1.102, no longer copy a requested `rlib` to the profile folder. rch found nothing to
  return and ended a build that had succeeded with exit 102 (RCH-E309). `cargo build -p app` ended the same way when
  `app` depends on a crate of type `cdylib` or `staticlib`; that was also seen with stable 1.100.0. A library that Cargo
  keeps in its build cache now stays on the worker, and the build succeeds. A requested `cdylib` or `staticlib` still
  comes back. Client only ([`7b642777`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b642777980a683a73d679c261cd481a75798b65)).
- **The output of a remote program goes to stdout** (`bd-gpckb`). rch printed it on stderr, so `cargo test > report`
  left an empty file, `cargo test 2>/dev/null` hid the results and `cargo run | jq` read nothing. With `--json` or
  `--format` both streams stay on stderr, because the receipt owns stdout. Client only ([`c9b58927`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c9b58927f0b10c917ca6eb03dc699ba60cab1772)).
- **One SSH connection per build** (`bd-ylmgk`, `bd-er120`, GH #120, #132). A build runs about nine commands on its
  worker, and each opened a connection of its own. Over a connection with 79 ms of delay, a tiny build took 15.7 s from
  Linux and takes 8.3 s now; from a Mac 23.4 s became 15.1 s. If the shared connection is lost or the server refuses
  it, ssh connects on its own as before. `ssh_control_persist_secs = 0` turns sharing off, for rsync too. A
  `ssh_server_alive_interval_secs` of 0 is respected on shared connections as well. Client only ([`e1e1d3c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e1e1d3c9916b1c29c4ddc74d12b306859c6dec5c), [`30bb3de8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/30bb3de80fe6a134518879d7f404d3aea6a4e191)).
- **Disk is reserved from what a project's builds really use** (`bd-e4yxe`). A narrow `cargo test` reserved 30 GiB for
  builds that grew by 1 to 2 GiB, and other builds timed out in the queue beside free slots. Once a project has eight
  measured builds of the same kind, its largest one replaces the fixed estimate. A build that outgrows its budget is
  still stopped, and that command gets the fixed estimate back. Replayed on the records of three machines, the average
  budget on the busiest one falls from 14.8 to 9.7 GiB, and stopped builds rise from about 13 to 16 a day across all
  three. How many queue timeouts this prevents is not known yet. Needs rchd 2.1.49 ([`9cec9310`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9cec93107b8e042af1e76f0372364de739015048)).
- **Clean-overlay builds upload their source compressed** (`bd-v3up6`). A build with `--base` sends the committed source
  as one tar file. That upload ignored `compression_level` and `bwlimit_kbps` and went out raw. This repository's
  archive now takes 26.0 MB instead of 92.4 MB. Uploads over slow links also get more time: the default limit was one
  second per MiB and is now four, because it ended uploads that were still moving. One dispatcher lost eleven builds in
  67 minutes that way. A connection without any traffic still ends after two minutes. An explicit `sync_timeout_ms` works
  as before. Client only ([`b65c15cd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b65c15cddca44c0887ec6f4949beca5a503e2fc5),
  [`d52d2fed`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d52d2fed840b6fbbeab5e02dd53325678997ff83)).
- **A build is not uploaded to a worker that other machines keep busy** (`bd-cub1a`). A worker's report now includes the
  CPU slots its running builds hold, so rchd stops choosing a worker that would refuse the build after the upload.
  `/ready`, `/status` and `rch queue` no longer show those slots as free. Needs `rch-wkr` 2.1.49 on the worker and rchd
  2.1.49 ([`3bfd2055`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3bfd2055a0c16248ec58e919e588d9b5dc6c6507)).
- **A build with only one possible worker waits for it** (`bd-skhca`). When that worker refused because its CPU slots or
  disk were taken, the build ended with exit 120 at once. It now queues again, up to three times.
  `RCH_QUEUE_WHEN_BUSY=0` still never waits. Client only; it works best with `bd-cub1a` in place ([`417e9381`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/417e9381afbe824b4a9d2389c4c9fbcea58a613c)).
- **Builds with a long queue wait can hold a worker** (`bd-vk03b`, `bd-lij9y`). Every opening went to a newer build that
  needs less disk; one `cargo test` had waited 2 h 40 min. A build started with an explicit
  `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS` can now hold a worker after two minutes, as jobs already could, and a build
  that may run on a smaller worker can hold that one. Ordinary waits of 300 seconds hold nothing. Needs rchd 2.1.49
  ([`b4a715be`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b4a715be751b66de497a73e17b5b83ee7398af6e), [`3421ebee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3421ebeeb4244c6be3e46c19eb2ceb6e5628f53e)).
- **Builds whose client died give their slots back sooner** (`bd-zx43j`, `bd-8o316`). rchd settles such a build and then
  frees its slots and reserved disk. In three cases that took hours or never happened. Reading the build's receipt timed
  out on a stalled disk, and the next try came ten minutes to six hours later. Cancelling a build that had not started
  waited for a lock that another build held until its end. And after a restart of a Mac, which numbers its disks anew,
  rch took the build's own records for foreign ones. The receipt is now read up to three times, the cancellation no
  longer needs the lock, a new device number is accepted when everything else matches, and for the first hour rchd
  tries again every ten minutes. Needs the client and rchd ([`0c3b47f3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0c3b47f3e2f189c7ce26311ac75f64c812026368), [`0c9f064e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0c9f064e74b01935c1942ea3027076415d637927), [`d90abfbe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d90abfbe8c1989fb25b69e4beb266d9a122f42f1), [`05e81749`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/05e81749344b485400027483107e1381510b49b3)).
- **A disk refusal no longer closes a worker for ten minutes** (`bd-zuqsa`). After a refusal rchd guesses how much disk
  other machines have reserved there and keeps that much free. The guess now ends with the worker's next report, which
  says so exactly. Four machines logged 236 such guesses in a day. Needs rchd 2.1.49 ([`894bed71`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/894bed71d625dbde2fb8d4d9d822ab096bfd24f1)).
- **Kept source copies are about half as large** (`bd-8s1p4`). A clean-overlay build unpacks an uploaded archive of the
  Git base on the worker, and the archive stayed beside the unpacked files. In copies that are kept as evidence for
  three days, 1,149 of these archives took 207 GiB on 17 workers. The archive is now removed after the unpack. Existing
  archives go with their copies. Client only ([`c8d76d8c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c8d76d8c0d90838222b8aeacabfdee8e2185d141)).
- **`rch queue` says what a waiting build waits for** (`bd-2urhs`). A build could wait five minutes beside free slots with
  no reason shown, for example because other builds had reserved the workers' disk. A line such as
  `blocked by: disk_headroom_reserved (w1, w2)` now names the causes and the workers, and `rch --json status` has them
  in `queued_builds[].blocked_by`. Needs the client and rchd ([`51220f14`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/51220f14d2b5dfe2cd5e9914acd3312974a42d9f)).
- **A full wait queue is named** (`bd-spkom`). A build refused because `[queue] max_depth` was reached said "all workers
  at capacity" while slots were free. It now says that the queue is full, and gives the limit. Needs the client and rchd
  ([`eeb360c0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eeb360c0324399dde98d9b7d8def33e7a27809e6)).
- **A long queue costs less** (`bd-27vpy`, `bd-ntej0`). Waiting builds look up their disk budget once a second, and each
  lookup blocked the others: with 66 to 79 builds queued, 3.9 of 4.1 threads were waiting. They now run at the same
  time. Asking whether admission is closed no longer lists the job folder, which took 0.28 to 0.55 s per build on a
  machine with 176,000 old jobs. The first needs rchd, the second both rchd and the client ([`9e89bde9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9e89bde92b1792841521358324b6852ca97d3402), [`2f9eafc9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2f9eafc90ff51734fc36a20457d0dbd309bcfc80)).
- **A program's own exit 255 is kept** (`bd-rm713`). ssh uses 255 for a lost connection, so `exit(-1)` became an
  unconfirmed build with exit 1, and its worker was taken out for about a minute. 255 now counts as the program's own
  exit when the worker's receipt and its process supervisor both say so. Client only ([`a6acb695`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a6acb69564c7fd48ebe6f35295c4c88349be98df)).
- **A missing command on the worker is reported as exit 127** (`bd-iwzlf`). It was reported as a lost connection, without
  the command's own message, and the shared connection was dropped. Needs the client or rchd, whichever runs the command
  ([`9f5235ed`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f5235edb45a893ace534d816e84b04f91ec825e)).
- **A finished build keeps its exit code when its source check fails** (`bd-gvf9m`). With `--source-content-receipt`,
  tests that wrote into the project folder turned a finished build into "completion unconfirmed", in one case after 2 h
  8 min. rch now gives the program's exit code, the failed check and some of the changed files. Client only
  ([`4efd7916`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4efd7916f15dea25f0480ad4b920a345cfddcdbb)).
- **A build stopped at its time limit says so** (`bd-6b9j5`). It exited 137 without a message, which looks like an
  out-of-memory kill. The message gives the limit, the setting that raises it and the variable that raises it for one
  run, also when delivery fails afterwards. The limits are unchanged. Client only ([`aea3c15b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aea3c15b30855d8ec6d0db332b129f8e7d30a12e), [`d99e6774`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d99e677443277a9c8ff6f6ea25be573d8656dbc8)).
- **macOS workers keep the result of a build that leaves a process running** (`bd-jp071`). It ended with exit 137 and
  `monitor_unavailable`. The process is now stopped and the result kept, as on Linux. Needs `rch-wkr` 2.1.49 on the Mac
  ([`ba09d9f0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ba09d9f0fff0dead1a12e0c89e4b2e4b5d9c176e)).
- **In-place builds use the worker's own base folder** (`bd-0in6f`, `bd-tlwml`, `bd-qh8n6`, GH #104). Their completion
  receipt, and the runtime folder of Go builds, went under the dispatcher's global base. On a Mac without a usable
  `/data` the build stopped before it started. A worker whose base folder cannot be written no longer gets builds. Needs
  the client, rchd and `rch-wkr` ([`96a8b887`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/96a8b88795103fd4145afaa9427413ff34ef36ed), [`65a087d0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/65a087d07abcd2ab58ab6013d9f2cb7a75f6df83)).
- **Cleanup sweeps finish more often** (`bd-lvebw`, `bd-pcghi`). A sweep gave up on every recorded project when another
  build touched the claims folder, and on the whole worker when one folder vanished during the search. Both are tried
  again now, and macOS folders that always fail are skipped. The search itself reads folders with eight threads: 149 s
  became 43 s on one worker and 100 s became 15 s on another, each time over folders not read before. The first part
  needs rchd and `rch-wkr`, the second `rch-wkr` ([`d6ebfc08`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d6ebfc08c68923bf9a1e0b5b3e5582ad0e0ab495), [`8ab4a2cd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8ab4a2cd9dab79721d109e5b9674b985aff05af6)).
- **`-p` is honoured with Cargo JSON output** (`bd-1iyu7`, GH #97). With `--message-format=json`, a program of the same
  name from another package could be delivered. rch now checks the package that was asked for, also during recovery. An
  older client cannot recover such a job. Client only ([`428f613c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/428f613c3e3c28e83b0ba64dbcab4bb601ec70fa)).
- **Clearer reasons when a build is refused or excluded.** The final obstacle is named before one that passes by itself
  ([`303786f4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/303786f47e23576c1fbc05b05190fd325305dc0f)). RCH-E301 is used only for a command form that rch cannot run (`bd-eh0nw.2`, [`833a06d2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/833a06d20600c823195865f9c5ccfa2ac77f3b26)). `rch status`
  counts refused test commands by RCH code (`bd-m3biw`, GH #160, [`e5ce5b26`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e5ce5b2665f2fd9ea0f8066278e23a7f163408fb)). A project that is held back by its own
  earlier build shows that build (`bd-5xgoa`, GH #134, [`8f0d0ccd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8f0d0ccdcd7c0d7869b4ee161d306d3c7f59ab00)).
- **Settings and administration.** `rch config` can show and change the retrieval folder, its free-space reserve and the
  transfer time limit, also when the disk is nearly full (`bd-s6j5r`, GH #107, [`9570cbe0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9570cbe03d1e277c2fd65c775299ae8f649c7f92)). A disk review looks at the
  volume that builds really use, and worker lists keep figures apart when an address changed (GH #104, #117, #154, #156,
  [`a9ed6dd3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a9ed6dd360ad447c62af69ff2b5d2d3be65dcb2e)). rchd stops reading other daemons' finished jobs again and again (`bd-8blog`, GH #164, [`1f0bd75a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1f0bd75ae692d1f6e755659333f9cbc481106ef8)).
  The local-build scan no longer calls rch's own build unmanaged while it starts ([`2993e471`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2993e471bdc81d56629ead3c8bf56f2ad8f86c22)).
- **`rch self-test --load`** waits for queued probes, measures slot use over the whole run and follows an explicit
  `--worker` (`bd-2re2x`, `bd-ey371`, GH #101, #156; [`5d5434e0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5d5434e046e5bdbfc0e1f17e55e80447580e6936), [`1cf2247c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1cf2247c24139f5426b9ac8d8b09bfe45957b0c3)).
- **RABS.** `rch rabs verify` and the hourly check no longer hold intact bundle records as corrupt (`bd-fv0ud`,
  [`746c6aa4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/746c6aa46ea82678d0f1ecb27b12c064a93ffef4)). A damaged stored file that a later compile runs into can be repaired and released; it was held for
  good as a collision (`bd-1cx0q`, [`d724198f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d724198ffae8edf8a2b43d41448fbd3e6e770746)). Collection keeps the files of published results; collection is off by
  default (`bd-f8c2z`, GH #174, [`e00acb37`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e00acb371472af09e074c71cd43e52a45e0b22b1)). A reader that stops reading can no longer freeze the daemon at start
  ([`bdc456de`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bdc456de10b576f488469375b5ee58dc3c6caaa8)), and an operation with a published result can be inspected ([`2abbef1c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2abbef1c032f9cbef57763d281e4da9abc879bf0)), both `bd-eze8q`.
- **The release gate** compares the managed Cargo with the pinned version and needs results from both Linux targets
  (`bd-d8tlx`, GH #133, [`39b9ed72`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39b9ed72709a16b4ae328c02a6062d26904d4b58)).

The live-worker test suite runs again and has a new test that sends one literal command through the hook and the shim
(`bd-eh0nw.8`, [`b741afaa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b741afaa253902683cf0b53a686426f0c1856081)).

**Upgrade:** upgrade `rch-wkr` on every worker first, then `rchd`, then `rch`. The CPU slots that other machines hold,
the result of a macOS build that leaves a process running, the worker's own base folder and the faster search in cleanup
sweeps need the new `rch-wkr`. The new rchd is needed for the measured disk budgets, for long waits that hold a worker,
for dead builds that give their slots back sooner and for the reasons in `rch queue`. Most other fixes are in the client.
Coming from 2.1.47 or older: from its first sweep, the new rchd deletes source copies on workers that are more than three
days old (`<name>.retained-<identity>`), wherever the pooled-target reaper is on. Copy out anything you still need from
them first, or put a file named `.sbh-protect` in the folder.

**Restarting a busy rchd:** running builds go on and report to the new rchd. In a test, all four did when it was back
after 9 seconds. With a gap of 30 seconds, one build that ended in the gap got exit 1 instead of its own exit code.
Waiting builds ask the new rchd again and lose their place, and those beyond `[queue] max_depth` (100) are refused. So
restart while the queue is short.

**Known issues:** Except where a number is given above, the effect on a live fleet has not been counted yet. The hook
leaves a build local when it is not the last command of an `&&` chain or shares a line with `;` or a pipe behind `cd`
(`bd-ix9g6`, fixed on `main`); the Cargo shim still catches Cargo there. A variable that your shell exports before a
build does not reach the worker unless `[environment] allowlist` names it, and nothing says so (`bd-vtwdr`); write it in
front of the build. If the last usable worker misses one health probe, all waiting builds are refused at once
(`bd-jpfso`). `rch check` can say "ready" while reserved disk leaves no room for a build (`bd-8u95x`). `rch hook install`
sorts the keys of the settings file if `rch` or `rchd` was built from source one crate at a time; the programs in this
release keep the order (`bd-eh0nw.33`, fixed on `main`). Slow SSDs in two of our own workers still stall builds for
seconds to minutes (`bd-idh88`). Windows workers accept builds, but no build has run on a real one. On Linux workers that
rch logs in to without root, GC frees nothing until the process reader is installed (#181). Ordinary builds on dual-role
workers still go to the canonical mirror (`bd-p00ha`). `rch jobs` is slow on a machine with tens of thousands of old
failed jobs (`bd-rqyhi`).

Scope window: `v2.1.48..v2.1.49`.

## 2.1.48 — 2026-12-22

Fewer builds are lost to a fleet that is only busy or slow. A build now waits when its worker is short of reserved disk
or CPU, too slow to prepare, or drops the source upload, and restarting rchd keeps the builds in its queue. Refusals and
queue timeouts name what blocked each worker. Worker cleanup sweeps measure each cache only once, old source copies on
workers are removed after three days, and the small disk budgets meant for a warm build folder can now apply.

- **Restarting rchd no longer loses the builds that wait in its queue** (`bd-tbq3r`). A drain sends waiting builds back to
  ask the new daemon. Until a worker's first heartbeat and capability report arrive, that daemon knows nothing about its
  tools or disk, and it answered with a final refusal: `all workers unreachable`, or no worker with the needed runtime.
  In a test with a private daemon, a forced restart from 2.1.46 to 2.1.47 with 4 running and 8 waiting builds kept all 4
  running builds and lost all 8 waiting ones. Such a build now waits, for at most the two minutes that a new worker is
  given to report. Workers it could not use anyway do not count. The same test into the fixed daemon lost none of 8, and
  with 40 waiting none was lost to the restart either; a few then reached the ordinary queue time limit. A daemon that
  is killed without a drain was not tested. Needs rchd 2.1.48 on the daemon that starts
  ([`3988f1f5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3988f1f58f4b77b8445b48da8d5373fd7dacccfb)).
- **Files that nothing wrote to are no longer charged to the next build** (`bd-66vo4`). ext4 allocates a file's last
  blocks when the kernel flushes it, up to half a minute after the build that wrote it. The disk accounting compared
  block counts, so it took those files for new output. After one real 2.0 GiB build, 55 untouched files had gained
  240 KiB of blocks. A build that started in that window was charged the 968 MiB they hold, and the folder no longer
  matched the record that allows a small ("warm") disk budget. On mac-studio 87 of 9,625 such records had ever
  qualified. An untouched file is now charged only for the blocks it gained. When a build changes a target folder, rchd
  also withdraws the warm budgets that other commands had earned for it. More repeated builds should get a budget near
  their real growth, so that fewer wait for disk; the effect on the fleet has not been measured yet. Every record starts
  over once after the upgrade. Needs `rch-wkr` 2.1.48 on the worker and rchd 2.1.48
  ([`69714a8e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/69714a8ebe08f515466c44962f5c7f0304f0d0ef)).
- **A warm disk budget that a build cannot use no longer ends the build** (`bd-fg9nb`). Only a plain upload of a single
  source root can use a warm budget. Every other build refused the offer, asked the same worker for a full budget and
  waited there alone, although that worker had been picked for the small one. On mac-studio 12 builds in six hours gave
  up this way, each after a wait of 300 seconds. Clean-overlay and content-receipt builds now ask for a full budget from
  the start. A build that learns it later asks the same worker once without waiting, then queues for every worker the
  caller allows ([`a3459b7d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a3459b7dd95f12ae89dd677fd383e0e79f9a0ac9)).
- **A build waits when its workers' CPUs are busy with other machines' builds** (`bd-mdxk4`). A worker can refuse a build
  because of builds that this daemon cannot see. rch then asked each other worker once and gave up with exit 120 if all
  were busy at that moment. It now waits once within the queue limit, as it already did for a full disk.
  `RCH_QUEUE_WHEN_BUSY=0` still never waits. A job pinned to one worker is not covered
  ([`6a12275d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6a12275d082ceb26a55980a07513952c7f0c8212)).
- **A slow worker no longer costs the build while other workers are only busy** (`bd-croj8`, `bd-4oca3`). When a worker
  ran out of time checking its disk, locking its reservation ledger or preparing the source folder, rch tried the other
  allowed workers once and gave up with exit 120 if none was idle at that moment. On mac-studio 67 builds ended after a
  slow disk check in eight days, and 36 after a slow source folder in 29 hours, most of them on hz3 and hz4, whose SSDs
  stall. The build now waits for another worker within the queue limit. Any other failed check still ends it
  ([`7715628a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7715628a0d2791f1318e025fd5bda9d9b063f2d6),
  [`2bfc208c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2bfc208cc115951604d70b2aa5490d938cbcb3aa)).
- **One lost source upload no longer ends the build** (`bd-08me2`). An upload that holds the source lock was never sent
  again, and a dropped connection ended the build if the other workers were busy: up to 37 builds on mac-studio in 29
  hours. rch now sends the upload again when ssh failed before it logged in, because nothing can have run on the worker
  then. After any other lost connection it waits for another worker. Uploads to Windows workers, and transfers that
  stall without output, are not covered
  ([`5017306e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5017306eee990db14bce1a4bd61361aa5ad65357),
  [`83be512a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83be512a4519d45ca8193147034f321633f8703c)).
- **A build that a loaded worker refuses is retried instead of ending "completion unconfirmed"** (`bd-j77zi`). When a
  worker refused a build before it started, rch dropped the source locks it held and had to win them back within 15
  seconds. It now settles the refused build with the locks it still holds, and allows 60 seconds when a lock is lost
  ([`f2c9ac5e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f2c9ac5e16c4a38214965d6c043b786224110684)).
- **The incident record of a refused worker pin says why** (`bd-yyacx`). It held the requested workers and nothing else:
  1,242 rows on mac-studio in 28 hours. It now has the selection reason and, after a queue timeout or when no worker was
  admissible, what blocked each worker
  ([`220813d9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/220813d95318c8e4387b53413f2b4e881cced262)).
- **Windows workers accept builds again** (`bd-wlkkr`). Since 2.1.35 a client refused every build it sent to a Windows
  worker, because Windows has no build disk supervisor. The worker now measures free space right before the build and
  refuses only when the budget and the protected floor do not fit, or when it cannot measure. A build that starts prints
  a warning that its growth is not limited. Tested with the generated command under a Unix shell; no build has run on a
  real Windows worker yet ([`a91878d0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a91878d042c0d04b4d6be221a6d684fedf479aeb)).
- **Fewer requests hold the worker's registry lock** (`bd-mi576`). A job that waited for the release of its source pair
  listed the whole registry four times a second under a lock that admissions need, with about 20,000 entries on busy
  workers. It now searches without the lock and then makes a few name lookups per tick. Needs `rch-wkr` 2.1.48. This is
  not shown to be the cause of the lost builds counted on the bead ([`22618cad`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/22618cadfb01c9dd9d5c802ed889f0872c8f136b)).
- **`rch workers toolchains` shows which Rust toolchains nothing needs any more** (`bd-39sk8`). Workers hold 15 to 33
  toolchains each. The report gives size, last use and the reason to keep each one, and changes nothing. There is no
  command to remove them yet ([`a96809e0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a96809e044bcd071fc1ee1873e0276827987fd4e)).
- **The daemon log says why a build that asked to wait was refused** (`bd-t1n5k`). One warning gives the project, the
  time waited and the reason codes of every worker the build could have used
  ([`49ee9cc0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/49ee9cc089b62bfc69e6641ea04455f3f64b3b22)).
- **A client that stops reading can no longer keep a worker's activity lock** (`bd-94cve`). If the process that copies a
  build's output was stopped at the wrong moment, a helper stayed behind, blocked on the unread stream, and recovery
  could not prove that the build had ended ([`3dd6ad27`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3dd6ad2751b1110688446ac85609ca0a6620e030)).
- **Incident records of unconfirmed builds say how far the build had got** (`bd-j77zi`). `RCH-I015` now carries the
  phase the build was in, for example `execute`
  ([`deac6537`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/deac65377ad636136072627f2e62f4ab57cdac2e)).
- **Worker cleanup sweeps measure each build cache only once** (`bd-pcghi`). rchd sweeps a worker's idle build caches with one
  script. For every project folder it had recorded there (up to 1,410), that script ran `du` again on the same shared
  caches: by estimate about 72,700 runs for 121 caches on fmd and 33,900 for 43 on vmi1227854. On mac-studio, 44 of the
  67 sweeps that failed in 13.7 hours had hit their 10-minute limit, and a full round over the workers took 45 to 78
  minutes instead of 20, so full disks stayed full longer. Each cache is now measured once per sweep. Budgets and the
  pressure line still apply per project folder. The dispatcher generates the script, so this takes effect once rchd is
  on 2.1.48. The effect on live sweeps has not been measured yet
  ([`46af61bf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/46af61bfe85855c61fba0d7b11804c7a015497c8)).
- **The check before each removal holds the worker's registry lock for less time** (`bd-pcghi`, `bd-mi576`). Before it
  removes a cache, a sweep compares it with the source folders of every running build, and it started about three
  processes for each of those folders while it held a lock that starting builds wait at most 9 s for. It now resolves
  up to 128 folders per process: 4 `realpath` calls instead of 302 for a claim that names 301 folders (same commit).
- **A project folder that disappears during a sweep no longer ends the sweep** (`bd-putwo`). `rch-wkr`'s discovery walk
  stopped with `No such file or directory`, and no path, when a build removed its own mirror while the sweep ran: 9
  sweeps on mac-studio in 13.7 hours and 7 on trj. A folder that is gone is now left out. One that was replaced by
  another folder or a link still ends the walk, and the error names it. Needs `rch-wkr` 2.1.48 on the worker
  ([`4b247610`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4b247610e5977b8e46df9dfb4c0766c037e7013e)).
- **A build that waits out the queue now says what blocked each worker** (`bd-ysq58`). The refusal used to read only
  `selection error: queue_timeout`, 363 times on mac-studio on 2026-12-21, although rchd had checked every worker once a
  second while the build waited. rchd now sends the last round's reasons with the timeout, and rch adds them to the
  message and the incident record, for example `blocked when the queue wait ended: disk_headroom_reserved (hz2, hz4),
  pressure.critical (ts1)`. It names up to eight workers per reason and leaves out disabled workers and those the
  request could not use. A timeout for a requested worker set now also carries the specific refusal code. Needs 2.1.48
  on both rch and rchd; with an older rchd the message is unchanged
  ([`8139238e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8139238e1b33dc568f9483ce65801fe1b0b9a840)).
- **`rch self-test` works on a worker whose `/data/tmp` belongs to root** (`bd-1divq`,
  [#182](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/182)). Ordinary builds ran on such a
  worker, but the self-test's canary build could not create its temporary Cargo home there, so a healthy worker failed
  the test. The canary now uses its own project folder when it cannot write to the shared base
  ([`f0b32995`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0b32995b25f6e771d4ec20728a7dc5c0d9065b0)).
- **Only the owner of a job's journal can grant its retry, and only for the build that was released**
  (`bd-eh0nw.34`, `bd-eh0nw.35`). The journal function that starts a retry did not check which build had been released,
  or that its caller held the journal lock; its callers did. No double dispatch is known to have happened. The function
  now refuses both cases itself
  ([`a38f4508`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a38f4508815216dab52c6d1ddbfd9bf0e5200906)).
- **Installing or editing agent hooks no longer reports the settings as busy when nothing else is editing them.** A
  process that rch was starting at the same moment kept a copy of the settings lock open, so the next edit could be
  refused with `Agent settings are busy`. It was seen once, in a test run
  ([`2f3446da`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2f3446dac772fd36909606f4f93013cfaf51bd43)).
- **`rabs-replay` intent-to-green times no longer pair commands that overlap** (`rabs-root-4pidu.62`). A quick success could
  close a loop whose failing command was still running, and that time entered the percentiles. A failure is now resolved
  only by a success that started after it ended. Loops that cannot be told apart are counted in `ambiguous_loops` and
  left out of the times ([`515cabbd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/515cabbdcffa2550bcdf74daa52f00421431f94c)).
- **`rabs-replay inspect` no longer certifies trace coverage from tool labels** (`rabs-root-4pidu.64`). Ten rows that it
  called malformed itself were enough for `satisfies_two_repo_all_contexts: true`. The answer now needs
  `--capture-trial`, a file that ties each repository to a benchmark session and a root folder, and counts only complete
  records whose exit was observed. Without the file it is `false`, with the reasons in `unmet`
  ([`8d73a536`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8d73a53624aeea2220342e069d7f354a9b645eca)).
- **A build waits for reserved disk on a busy worker instead of being refused** (`bd-bv64p`). When other builds had
  reserved the disk space it needed, a build was supposed to queue, as it does for slots. That only worked while the
  worker's load was low. With a load above `max_load_per_core` it was refused at once, even when it was pinned to that
  worker with `RCH_QUEUE_WHEN_BUSY=1`, the setting that the refusal itself recommends. It now waits. mac-studio refused 93
  pinned builds in 14 hours with `request fits after competing disk reservations retire`; the load was not recorded, so
  how many had this cause is not known. Needs rchd 2.1.48
  ([`434969a0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/434969a009a299c1b3b407d98478f5a928ecf5d1)).
- **`no admissible workers` now names what blocked each worker** (`bd-lxo65`). The refusal used to give only counts, such
  as `critical_pressure=1,hard_preflight=15`. On 2026-12-21 those 15 were workers without the `wasm32-wasip1` target, and
  two projects were refused about 190 times in two hours. The message and the incident record now list the causes with
  the workers they stopped, and a missing Rust target comes with the command that installs it
  ([`35f38844`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/35f38844d1118359751ccbb580d9b8fefbb6ab10)).
- **Old source copies on workers are removed after three days** (`bd-psywj`). Each finished job leaves its private source
  on the worker as `<name>.retained-<identity>`, and nothing ever removed it: 727 GB on 14 workers on 2026-12-21, and
  growing by 70 to 110 GB a day. rchd's periodic sweep now removes a copy once its modification and change times are both
  more than three days old. A copy stays while a claim covers it, a process or mount uses it, it holds a keep marker or a
  Git repository, or its seal does not match its name. A check that cannot be completed also keeps it. A pass starts no
  new removal after 300 seconds or while the worker's disk is stalled, and rchd logs every removal. The limit is fixed,
  not a setting. The pass runs only where the pooled-target reaper is on, and needs rchd 2.1.48
  ([`e8bbae5a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e8bbae5a9c253370e0250d64e4359529822b46df)).
- **A finished build no longer hangs on an SSH connection that stays open**
  ([#132](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/132), `bd-tmku1`, `bd-jufrs`). Once the
  output had ended, rch stopped its completion checks and waited for the SSH process without a limit. The checks and the
  deadline now stay active until it exits. If SSH and the worker's record disagree about the exit code, the build is
  reported as unconfirmed, whichever answer came first. Receipts and history gain `timing.confirm`, the time spent on
  the checks after the command ended
  ([`12a199c1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/12a199c1e31683f122818fe7924e007bd8efc79d)).
- **A stopped build gets a larger disk budget on its next run**
  ([#132](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/132),
  [#154](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/154), `bd-d2zxr`). When a worker stopped a
  command at its budget, a smaller successful run or a tie at the same size could hide that stop, and the next run got
  the same budget again. The stop now counts until a larger measurement replaces it or it expires.
  `rch footprints show --command` also shows the estimate for a script run with `--job`: 16 GiB plus a margin, so 20 GiB,
  when nothing is known about it
  ([`52a84c75`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/52a84c759f4ce87267f6480792913a7ed3148c2b)).
- **Test results reach the daemon even when collecting the artifacts fails**
  ([#160](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/160), `bd-97yqg`). rch now reports the
  confirmed exit before it collects anything, checks the daemon's reply, and gives up after two seconds. A report that
  fails produces a warning and never changes the command's result
  ([`370b3188`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/370b318812bc4e92781799355141fac9bb8362df)).
- **The Windows client compiles again, with a receipt for local runs**
  ([#176](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/176), `bd-pjkhh`, `bd-o32cw`). A receipt
  type was missing there since 2.1.46. `rch --schema exec` now describes what such a client can return, a permitted local
  command gets a receipt with `location: "local"`, and requests that need a worker (`--job`, `--sync-only`,
  `--require-remote`) fail before anything starts. Checked by compiling for Windows; no test has run on Windows
  ([`2f046b6a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2f046b6a3dbb8b99528d83928dd2090f899b4df9)).
- **The daemon log says where a slow admission, heartbeat or release spent its time**
  ([#170](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/170), `bd-wp140`). An operation of a
  second or more is logged with its wait for locks and its wait for the disk, and a slow write names the operations it
  covered. `docs/runbooks/daemon-restart.md` explains how to read the lines
  ([`d08d2615`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d08d26155ba49970c77d7938d28c15a03da4e4a8)).
- **Watching a remote build starts fewer processes on the worker**
  ([#132](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/132), `bd-q65lp`). The scripts that watch
  a build poll ten times a second and asked for the platform with `uname` at each poll. On trj, four running builds
  caused about 1,200 of the host's 2,300 process launches in six seconds. The platform is now read once per shell. The
  polling itself has not changed, and the saving on a live worker has not been measured yet
  ([`aac6a293`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aac6a293f5e182436f58244630498d92a1557c28)).
- **Source locks and worker probes on Linux skip the login shell's setup files**
  ([#132](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/132), `bd-jufrs`). They need only system
  tools, so a slow profile no longer delays them. Compiler commands, package installs and Windows workers are unchanged
  ([`83688db1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83688db1bf1ed7bd243da6d4bc6864819b90e710)).

**Upgrade:** upgrade `rch-wkr` on every worker first, then `rchd`, then `rch`. The disk accounting fix, the pair release
waiter and the vanished-folder fix need the new `rch-wkr`. The new rchd is needed for keeping queued builds over a
restart, waiting for reserved disk, naming what blocked each worker in a queue timeout, the faster sweeps, and the
removal of old source copies. The other build fixes are in the client. In the tests, running and queued builds also
survived a drained restart from an older rchd into the fixed one, except for queued builds that then reached the
ordinary queue time limit. **From its first sweep, the new rchd deletes source copies on workers that are more than
three days old** (`<name>.retained-<identity>`), wherever the pooled-target reaper is on. Copy out anything you still
need from them first, or put a file named `.sbh-protect` in the folder.

**Known issues:** The fixes for lost builds have passed their tests, but none has been counted on the live fleet yet.
Disk budgets are still far above what most builds write: at one moment 41 live builds on this fleet held 833 GiB and had
written about 86 GiB (`bd-e4yxe`). The SSDs in hz3 and hz4 still stall for seconds to minutes (`bd-idh88`); a build that
they are too slow to start now moves or waits, but a running one can still fail there. A job pinned to one worker has no
other worker to wait for when that worker's CPUs are taken by builds its daemon cannot see. Windows workers accept
builds again, but no build has run on a real one. On Linux workers that rch logs in to without root, GC still frees
nothing until the process reader is installed (#181). Ordinary builds on dual-role workers still go to the canonical
mirror (`bd-p00ha`). `rch jobs` is still slow on a machine with tens of thousands of old failed jobs (`bd-rqyhi`).

Scope window: `v2.1.47..v2.1.48`.

## 2.1.47 — 2026-12-22

This release stops `rch-wkr` from killing builds that already finished on a slow disk and from losing a starting
build's cache folder to worker cleaners, and cache cleanup no longer makes other builds on the worker wait out its
deletions. A narrow `cargo test -p X` is now budgeted from its own package's history, a
job pinned with `--worker` reaches a worker drained with `--allow-pinned`, and a saturated dispatcher no longer refuses
builds because `rustup show` took more than 2 s. Worker and fleet maintenance commands need a confirmed daemon reply,
an invalid config stops cache, GC and fleet commands instead of falling back to defaults, and the new
`rch workers policy <id>` inspects a Linux worker before it is enabled.

- **A slow receipt write no longer kills a build that already finished** (`bd-xwrmh`). After the workload exits,
  `rch-wkr`'s disk supervisor writes its usage receipt durably (file fsync, rename, directory fsync). It did so on the
  thread that sends the guardian's heartbeat, and the guardian stops the job's process group once the heartbeat is 3 s
  old. One appended line plus the two syncs took 84 s on hz3 and over 3 s in 3 of 14 tries on hz4 (max 28 s), against
  0.65 s at worst in 224 tries on fmd. The 2.1.46 test gate hit this stop on both hosts, each time after a trivial
  command had already finished; no real build is known to have been lost this way. The receipt of a finished workload
  is now written on a helper thread while heartbeats continue, for up to 300 s. The failure path is unchanged, because
  the workload may still be running there. Not tested on macOS workers, and starting the workload still happens on the
  heartbeat thread (`bd-qs0yy`)
  ([`36121d66`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/36121d664a171c4dddace69b921b77b55b6e9859)).
- **A starting build's cache folder is held open so worker cleaners leave it alone** (`bd-4vup3`). A build's cache
  folder starts out empty, and until Cargo opens a file in it no process holds it open. The cleaner that removes idle
  pools on Linux workers spares a cache that a live process has open and otherwise judges it by its newest file, so it
  could remove the folder under a build that had just started or was waiting for admission. The supervisor then
  stopped the build with RCH-E330 `stat output[0]: No such file or directory`; on vmi1149989 on 2026-12-20 a
  `cargo clippy` exited 137 with that error. `rch-wkr`'s disk supervisor now opens each output root when it records
  the root's identity and keeps it open until the supervisor exits; the build does not inherit the descriptor. Each of
  the three such losses on record (vmi1149989 on 2026-12-18 and 2026-12-20, vmi1153651 on 2026-12-19) came seconds
  after the cleaner's log recorded removing that exact folder. With the previous scanner, the new test finds no process
  holding the empty folder open. The fix has not yet been observed on a live worker
  ([`4e0b1265`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e0b126502635fb8da044322a772c967ad021f81)).
- **Cache cleanup no longer holds up every build admission on a worker while it deletes** (`bd-mi576`). Every
  collection that claims a folder held the worker registry's metadata lock from claiming it until it had sized and
  removed it: rchd's stale-target passes and project-cache cleanup, `rch gc --apply`, and `rch-wkr`'s transfer-time
  idle-cache collection. A build's admission waits at most 9 s for that lock, so a slow removal on a busy disk could
  refuse unrelated builds with `RCH_SOURCE_NAMESPACE_METADATA_LOCK_BUSY`. That refusal ended 15 strict-remote builds on
  mac-studio and about 21 across the fleet in the 24 hours to 2026-12-21 18:20Z. Two earlier ones were caught during a
  sweep (`bd-3n1qs`); the rest were not attributed to a cause. A collection now releases the lock once its claim on
  the folder is published and takes it again to retire the claim. The claim still refuses any build whose source or
  target roots overlap the folder, so only builds elsewhere stop waiting. force-resync and reserve-funded sweeps keep
  the lock. Two collections on one worker no longer wait for each other's removal, so a pressure sweep can measure
  free space before another removal lands and remove one idle cache more than it needed to
  ([`d004d501`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d004d501853810f08f55314b360f3608c04585a0)).
- **A narrow `cargo test -p X` is budgeted from its own package's history** (`bd-e4yxe`). Every narrow Cargo test in a
  project shared one footprint family, so a one-crate filter was charged the heaviest `-p` test the project had ever
  run. On 2026-12-20, `cargo test -p rch-common --lib -- cargo_run_invocation` had no record of its own and a 30.45 GiB
  family high-water, so it reserved 39 GiB of growth (49 GiB free with the 10 GiB floor) and 2 of 19 workers could
  admit it. rchd now also records each narrow Cargo command under a version 6 family keyed by its literal `-p` and
  `--package` set (sorted, duplicates removed), and uses that family instead of the project-wide one once it has a
  sample. Until then, and after a budget stop on the command or on its package family, the project-wide family applies
  as before. At startup rchd builds each missing package family from the samples it already holds for that set's exact
  commands, so the change takes effect with the upgrade instead of after one more oversized build per package set. In
  mac-studio's book of 2026-12-21 that lowers 347 of 905 `cargo test` package sets, from a median of 39 GiB to 10 GiB,
  and leaves the rest unchanged (computed from a copy of the book, not measured on a daemon). The cold estimate stays a
  minimum, so nothing shrinks before a package set has evidence of its own. Wide,
  package-less, `--exclude` and non-literal commands keep the old scope, and a command's own high-water still counts.
  An undersized budget still costs a run stopped with RCH-E330, not a full disk. `rch footprints show --command` lists
  the new row as a version 6 family whose command column shows the `-p` arguments, and project and command-scoped
  forgets remove its samples. The bead stays open until the fleet shows package families funding narrow tests
  ([`73a23479`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/73a2347915b4c0de272656cfd531405b75543f4e),
  [`461612c4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/461612c47a0457dbda94b9f4d64cb568fc76a8f2)).
- **A job pinned with `--worker` reaches a worker drained with `--allow-pinned`** (#156, `bd-rzjgc`). The 2.1.46 client
  sent a one-worker pin as both `worker=X` and `preferred_workers=X`. rchd joins the two into one list, so its
  reservation saw two entries instead of a pin and refused `rch exec --worker X` and `RCH_WORKER=X` on a pinned-only
  worker, while its dry-run preview saw one entry. The client now sends a caller's single pin once. Automatic cold and
  capacity retries keep the two-field form even when one candidate is left, so a retry that narrows to one worker never
  becomes a pin; a retry of the caller's own pin stays one. rchd is unchanged, so a 2.1.47 client fixes this against a
  2.1.46 daemon, and a 2.1.46 client is still refused by either
  ([`a063f6f0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a063f6f0d22e9d46025c1519ba9a95f5d82c6d91)).
- **A saturated dispatcher no longer refuses builds because `rustup show` was slow** (`bd-00ha6`). The client gave
  `rustup show` 2 s to name the active toolchain. On trj at load ~140 it took 0.9-3.7 s (2 of 8 calls over the limit;
  other dispatchers answer in about 50 ms), and admission refused the build as `client_toolchain_unresolved`, blaming
  the caller's pin. A caller that did not require a worker could compile on the busy host instead; an sbh gate from trj
  lost four stage launches this way. The query and its fallback now share a 15 s limit, so a rustup that never answers
  holds the command for up to 15 s, and the refusal adds that the selection may not have resolved in time. The bead
  stays open until a day of trj dispatches shows no such refusal for an installed pin
  ([`2328eb45`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2328eb4579c8ce46264144ef3bb7f35f522ecdb4)).
- **A failed dependency install is reported at once on a busy worker** (`bd-yzv69`). Under the disk supervisor,
  `rch-wkr` prepares Node and Bun dependencies in a small shell wrapper. The wrapper recognized the reply by encoding
  each of 65 possible folder depths for two layouts with `od`, so a failed preparation started 130 processes before it
  was reported. On two busy workers (load 25-35 on 10 CPUs) that took 6-10 s after the install had already failed. The
  wrapper now decodes the reply itself and accepts the same replies as before; a successful preparation starts at least
  two processes fewer
  ([`d0497d09`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d0497d09f27ce3f02d48e730b1c00dfc9016935f)).
- **A dead client's build gives its worker slots back sooner** (`bd-zx43j`). When a client dies, rchd recovers its job
  in the background, and the build keeps its worker slots until that succeeds. After each failed try rchd waited twice
  as long, from 10 minutes up to 6 hours. On 2026-12-21 five tries in a row for one job on trj ended in
  `SSH command timed out after 15s`, which left 4 of trj's 8 slots reserved for more than five hours; the same recovery
  run by hand then took 20 s. A job whose build still holds slots is now retried at most 10 minutes after a failure.
  Other jobs keep the growing delay, and the SSH limit is unchanged
  ([`a4703c1b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a4703c1bada24b28cbc7ce4c75f6821c162fdd88)).
- **An empty leftover source folder no longer blocks a project on a worker** (`bd-an80x`). An isolated build stages its
  source in a folder that must not exist when the build claims it. On mac-mini-max, whose staging folder is a network
  mount, two `mkdir` calls timed out on 2026-12-21 but took effect on the server after the failed builds had given up
  their claims. The next 26 `franken_whisper` builds were refused with `source pair has unretired source`, and nothing
  would have cleared the two folders. A claim now first removes the folder if it is empty and no unfinished job owns
  it. A folder with any content, a file or a symlink still refuses the claim
  ([`91e4bebf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/91e4bebf5c4f09b8f846224facd0d01ea7e136b2)).
- **Worker and fleet maintenance commands require a confirmed daemon reply** (#156, `bd-y3k6t`, `bd-9v31e`).
  `rch workers drain`, `enable` and `disable` could exit 0 after an empty or truncated daemon reply, and a refused
  `drain --allow-pinned` printed a success envelope in JSON mode. They now need HTTP 200 and either the legacy `OK` or
  JSON with `status: ok` whose `worker_id` and `action` match the request. A plain drain must report `draining`,
  `drained` or `disabled`, and `--allow-pinned` must report `pinned_only`. Anything else exits 1 with RCH-E206 and the
  worker, action and daemon message; a lost reply is not retried
  ([`6009b2c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6009b2c993853613eb74e7e5018ce77c74d0bd7b)).
  `rch fleet drain`, `rch fleet deploy --drain-first` and the `rch dashboard` drain and enable keys accepted any reply
  containing `"status":"ok"`: on 2.1.45 a fleet drain reported success for a reply naming another worker with
  `new_status: pinned_only`. They now use the same check. A target missing from daemon status no longer counts as idle;
  the idle wait needs each target listed once and still out of routing. `fleet deploy --drain-first` refuses before
  draining anything when a target is `pinned_only`, missing or listed twice, and reports refusals as structured errors
  ([`f59501f8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f59501f8f6462b874e6b7dd4e1a6d5578d862d77)).
- **An invalid config stops cache, GC and fleet commands instead of falling back to defaults** (#177, `bd-hlwkg`). With
  an invalid setting such as `transfer.verify_artifacts = true`, `rch cache clean` loaded the default config, scanned
  the default staging base instead of the configured `transfer.remote_base` and reported a successful empty plan;
  `--execute` used the same fallback. It now stops before scanning any directory, in preview and with `--execute`.
  `transfer.remote_base` is always scanned and each `--base` adds one more directory
  ([`073a2a2e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/073a2a2e8bec368dea9e9696d2fcdc171a0bc8f2)).
  `rch cache warm`, `cache status`, `gc` and `workers stale-mirror-state` returned RCH-E504, `rch fleet status`
  reported workers as unreachable and succeeded, and `rch fleet verify` returned RCH-E206. All of them now return the
  same config error and remediation as `rch config show` (RCH-E004 for an invalid setting, RCH-E003 for a malformed
  file) before any SSH connection
  ([`621667b0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/621667b03eb7d74e95295e6d1753fe549f4672e8)).
- **Admission previews show the disk budget, and a disk-headroom refusal returns `defer`** (#154, #132, `bd-4x910`).
  `rch --json admit` carried the selected worker's growth allowance and protected floor, but the terminal output showed
  neither. `rch admit` and `rch diagnose` (with or without `--dry-run`) now print a line such as
  `Disk budget: growth 20 GiB, protected floor 10 GiB`, noting a worker cap (`capped from`) or a warm-pool condition
  with the growth a cold retry would need. When no worker is chosen, `rch admit` prints a `Disk:` line for each worker
  refused on disk headroom, with the daemon's code and reason. A daemon summary of `disk_headroom=N` used to leave the
  observation unknown and the recommendation null; it now counts as a hard preflight, so `rch admit` recommends
  `defer`. A request that only waits for other reservations still gets `queue`
  ([`a87aa803`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a87aa803b1fb305d386ea5d87de67f8d362f37e4),
  [`da0d97fe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/da0d97fe14b44f6ed8d4cd590e5616d252d0d9a7)).
  `rch workers list` and `rch workers policy` show a configured `max_build_growth_gib` on its own line and as a JSON
  field; before, only the `max_build_growth_gib:N` tag showed it, and that tag stays in JSON `tags`. The disk-budget
  runbook works through the 20 GiB budget from #154.
- **`rch workers policy <id>` inspects a Linux worker before it is enabled** (#104, `bd-2pwpw`, `bd-m7lpy`). The new
  read-only command takes one exact worker ID from `workers.toml`, even an `enabled = false` entry, and runs from a
  Unix dispatcher. Over SSH it runs the tracked launcher's policy selection without applying it, syncing files,
  refreshing the daemon or starting a build. It reports the policy as `absent`, `configured` (user or system file, nice
  level, slice and manager) or `refused` with the launcher's reason, plus the ordinary mirror root, the staging base
  and the source namespace check. Missing and ambiguous IDs, workers declared as non-Linux and mock workers are refused
  before SSH, and incomplete evidence fails the inspection. `--json` and `rch --schema workers policy` are supported.
  It verifies neither enforcement nor that the mirror is separate from a live checkout
  ([`582251d0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/582251d0b040d3465f9886cdd60d7ff7601498b9)).
  Like `exec`, `diagnose` and `admit`, it places a project outside the canonical root from the current directory, and
  an explicit `RCH_CANONICAL_PROJECT_ROOT` still wins
  ([`073a2a2e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/073a2a2e8bec368dea9e9696d2fcdc171a0bc8f2)).
  `rch workers probe` and `rch doctor` now check each worker's own `remote_base` for off-root layouts. Keeping ordinary
  builds out of developer checkouts on dual-role hosts is still open (`bd-p00ha`).
- **`rch status` breaks down failed test commands by cause** (#160, `bd-zrr5o`). 2.1.46 stored a reason with each test
  run, but nothing reported it: a live `rch status --json` showed 14,908 stored runs, 6,908 failed, with no breakdown.
  `data.daemon.test_stats` now has `failures_by_reason`, summing to `failed_runs`, with `unknown` for rows that
  have no reason (older rows) or an unrecognized one. `rch status` prints a line such as
  `test failures 3, build failures 1, unknown 2` under the test command summary. The hook now reads evidence from the
  command's own tool: Go's `--- FAIL:` and `[build failed]` lines and `go test -json` events, Bun's pass and fail
  summary, and Cargo and nextest JSON events. Go and Bun failures were all `failed` before, and text that looks like
  another tool's failure no longer counts. Older daemons omit the field
  ([`d0a600ee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d0a600eed9bbd96a95e9b4515d0cb6ae84349971)).
- **`rch gc` names the processes that block its open-file check** (#181, `bd-jf6r1`). On Linux workers without the
  dedicated process reader, the native census stopped at the first process it could not read (`/proc/1` on one worker)
  and its error output was discarded, so `rch gc` showed only `gates.open_descriptors: false` and collected nothing
  without saying why. `rch-wkr` now checks every process, retries the unreadable ones together (a 255 ms retry per
  process could use up the snapshot deadline on a multi-user host) and writes one `RCH_GC_CENSUS_BLOCKER` record per
  process it still cannot read. `rch gc --json` adds `gates.open_descriptor_blockers` (`pid`, best-effort `comm`,
  `error`), and `rch gc --dry-run --verbose` prints them. The gate still fails closed: a process name is never
  evidence, so unreadable SSH sessions and `(sd-pam)` still block collection until the worker has the dedicated reader
  described in the worker-recovery runbook
  ([`ba7aecf6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ba7aecf6583b39ef600ed5931f5b0ff905b42ae7)).
- **An OS-gate refusal names the declared workers that are unavailable** (`bd-0yj73`). When every worker it examined
  was excluded by the OS gate, rchd said ``no worker declares `os = "darwin"` in workers.toml`` even when workers.toml
  declared Macs that were unreachable, disabled, circuit-open, pinned-only or outside the requested set. mac-studio
  printed it 6 times in the 6 hours to 09:00Z on 2026-12-20, while mac-mini-max was in bypass recovery and mminiold
  was disabled. The refusal now reads ``every worker that declares `os = "darwin"` is unavailable: mac-mini-max
  (unreachable)``, giving each such worker's status and, where they apply, `not connected`, `circuit <state>`,
  `pinned-only` and `not requested`. The old wording remains when no worker declares the OS
  ([`41627bee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/41627bee5b5eb9502f815b9ac07d4c84a0a132f6)).
- **Pooling and bypass settings in `[remediation]` now take effect** (`bd-88zks`, `bd-ask3h`). `rch config` printed
  `[remediation.pooled_target] pooling_enabled`, but nothing read it. Setting it to `false` now gives each job a unique
  remote target directory, as `RCH_DISABLE_TARGET_REUSE=1` does
  ([`567b571a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/567b571a14cc2064100228519b8e900ed4d2022c)).
  `[remediation.temporary_bypass] backoff_initial_secs` and `backoff_max_secs` and `[remediation.auto_rejoin]
  required_consecutive_passes` and `canary_required` were validated, but every bypass record started from the built-in
  values. rchd now reads them at startup and applies them to each new bypass record and to a record re-armed for a
  changed endpoint. Recovery after a timed disable still needs at least 2 passes and a canary, and records already on
  disk keep their values
  ([`60a1b3ff`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/60a1b3ff894f47b12095008a443f7f7b0519bf72)).
  Every dispatcher sets the defaults today, so nothing changes until someone tunes these keys.
- **Changed output:** `rch workers drain|enable|disable --json` report a refused or unconfirmed change as an error
  envelope with RCH-E206 instead of a success envelope with `data.success: false`. `rch admit` recommends `defer`
  instead of null when every worker failed the disk check. `rch status --json` may carry
  `test_stats.failures_by_reason`, `rch gc --json` always carries `gates.open_descriptor_blockers`, and
  `rch workers list --json` carries `max_build_growth_gib` when a cap is set. With an invalid config, cache, GC,
  mirror-state and fleet commands return the config error instead of RCH-E504, RCH-E206 or success, and
  `rch cache clean` fails. The `client_toolchain_unresolved` refusal reads "missing, invalid or did not resolve in
  time" and names `rustup show`. `rch fleet deploy --drain-first` refusals are structured errors.
- **Tests only:** rchd tests no longer depend on wall-clock timing on a loaded worker. Admission scans and recovery
  probes run on a paused Tokio clock, and a test daemon counts as ready only after a complete `200 OK` health reply
  (#151, `bd-co92z`,
  [`b4c4ecd7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b4c4ecd7153e11d14ac1e85981f8b3752bc0ab6b),
  [`a65d67cc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a65d67cc72f8379cf3284df91777279b510d15e1)).
  Process-exit checks, stub programs and SSH readiness budgets in the client tests no longer race a busy host
  ([`05e8bf4e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/05e8bf4ef01c47e0a20cba82fef7745b193b3b6c)).
  One rabs-sandbox FIFO test runs on Linux only, so that crate's tests compile on macOS; other RABS crates still do not
  build there (`bd-kcix9`,
  [`63759e4a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/63759e4a899233402c5a2f5cb5449ba542363669)).

**Upgrade:** upgrade `rch-wkr` on every worker first, then `rchd`, then `rch`. The finished-receipt fix, the held cache
folders, the empty-folder claim and the GC blocker records need the new `rch-wkr`; against an older worker, `gates.open_descriptor_blockers` is
an empty list. The registry lock is released by whichever binary runs the collection: `rchd` for its sweeps and
project-cache cleanup, `rch` for `rch gc --apply`, and `rch-wkr` for transfer-time collection. Package-family budgets,
the faster retry for dead clients, the OS-gate wording and the configured bypass settings need the new `rchd`, and
rchd reads the bypass settings only at startup, not on `rch daemon reload`. The pinned-drain fix is in the client: a
2.1.47 `rch` works against a 2.1.46 `rchd`, while a 2.1.46 client is still refused by a pinned-only worker. Older
daemons keep the new version 6 rows in `history.footprints.json` but never use, show or forget them; after a downgrade
they age out within 30 days, and a forget run under the old daemon leaves them for the next upgrade. Scripts that read
`rch workers drain|enable|disable --json` must handle an RCH-E206 error envelope. Fully drain a pinned-only worker
before `rch fleet deploy --drain-first`. Check that no config sets `pooling_enabled = false` or non-default bypass keys
by accident, since they now take effect.

**Known issues:** The held cache folders (`bd-4vup3`) and the released registry lock (`bd-mi576`) have not yet been
observed on a live worker. The worker registry folder keeps growing (17,000-29,000 entries on the hosts measured, mostly
activity locks), and pair-mode release waiters still list it under the lock four times a second (`bd-mi576`). Starting
a workload
still runs on the guardian's heartbeat thread, so a slow exec on a stalled disk could still trip the 3 s stop; this has
not been observed (`bd-qs0yy`). The SSDs in hz3 and hz4 stall for seconds to minutes (`bd-idh88`). On Linux workers
without the dedicated process reader, GC still frees nothing while SSH sessions are unreadable (#181). Ordinary builds
on dual-role workers still go to the canonical mirror (`bd-p00ha`). Windows workers still refuse every build
(`bd-wlkkr`). `rch jobs` is still slow on a machine with tens of thousands of old failed jobs (`bd-rqyhi`), the
clean-overlay warm archive cache is still bypassed on the vmi hosts and hz3 (`bd-0m1np`), and workers never retire
rustup toolchains (`bd-39sk8`). Disk budgets for commands outside a `-p` package family are as large as before
(`bd-e4yxe`).

Scope window: `v2.1.46..v2.1.47`.

## 2.1.46 — 2026-12-20

This release makes remote builds behave more like local ones and makes the Codex and Gemini hooks reach their hosts.
A project pinned to a floating Rust channel now builds on the dispatcher's exact release when a worker has it, tool
queries such as `cargo test --help` stay local, and a successful `cargo run` from a Mac keeps its exit status. Workers
can cap each job's disk growth, accept only pinned jobs while drained, and evict idle target pools at the admission
line. A signal exit is retried only with the new `rch-wkr`'s wait evidence, and `transfer.verify_artifacts = true` is
now rejected.

- **A floating toolchain pin builds on the dispatcher's own release** (`bd-g4ho1`). A project pinned to `nightly`,
  `beta` or `stable` sent only the channel name, so each worker used whatever release it had: on 2026-12-18 a nightly
  3 months and a stable 9 months older than css's. The hook now reads the dispatcher's release of that channel from
  its rustup manifest and sends it as the optional `ToolchainInfo.release`. On POSIX workers a short sh chooser uses
  the worker's channel when its `rustc --version` matches, else the exact release if it is installed with Cargo and the
  command's component, else the channel with one `[RCH] warning:` line naming both releases and
  `rch workers sync-toolchain`. It never installs a toolchain and never blocks a build. rchd prefers workers whose
  inventory lists the exact release, and `rch workers sync-toolchain` and `rch workers setup` install it beside the
  channel on non-Windows workers. Windows workers keep the channel name
  ([`9fe7635a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9fe7635a5b6e72cc47e4b99e5465b547b3a8bd70)).
- **Codex and Gemini hooks are written where their hosts read them** (`bd-eh0nw.28`, `bd-eh0nw.29`, `bd-eh0nw.32`).
  On 2.1.44, `rch agents install-hook codex` wrote a scalar `pre_tool_use` entry that Codex CLI 0.179.0 did not
  list, and both `rch` and `rch-hook` answered Gemini's `BeforeTool` event with no output, while `agents status`
  reported both as installed. Codex now gets a Bash `PreToolUse` command in `config.toml` or `hooks.json` under
  `CODEX_HOME` (default `~/.codex`), and an unambiguous old entry is migrated. Gemini gets the Gemini CLI 0.49.0
  `BeforeTool` format for `run_shell_command`, and both hook binaries answer that event with Gemini's `tool_input`
  override ([`a18eebd8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a18eebd81083761a025a0a0afcfe3186ac8315b5)).
  Edits keep peer entries in place, keep disabled state and trailing comments, and refuse multiple RCH registrations
  ([`33a7746e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/33a7746e0e7b5df4fabd1959d78cfe1ea71b1146),
  [`39e184fc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39e184fc6282c76a109c438e32fda320d067881d),
  [`6d958f25`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6d958f250cccdf4051f2c834dde1e7c0f2151f16)).
  New `rch agents status codex --verify` asks one local Codex 0.179.0 app-server, for at most two seconds, which hooks
  it sees; it never approves or runs a hook. Ordinary status and `rch agents list` no longer launch agents
  ([`c4aeaf40`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c4aeaf400419a45418406dd351f7c6d0fbba934f),
  [`92e19f15`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/92e19f151e519ed4bf89764b1c025c2f54c157ef),
  [`8725b46e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8725b46eb46e7c10d53864588fe9738ab2c23c14)).
- **Claude hook installs edit settings in place** (`bd-eh0nw.27`). A settings file that failed to parse was replaced
  with an empty object, and `install.sh`'s jq path rewrote an invalid file and counted any command containing "rch"
  as installed. New `rch hook install --dry-run` previews the edit. A malformed file, duplicate keys or several RCH
  registrations refuse the install and leave the bytes unchanged; so does a settings path that is a symlink or a
  directory. Custom pinned hooks and non-Bash hooks stay byte-for-byte unchanged
  ([`c147214d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c147214d890b53178d82a61c6c366307e30e4bc9),
  [`39e184fc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39e184fc6282c76a109c438e32fda320d067881d)).
  `install.sh` no longer merges with jq or prints a JSON snippet; it previews with `hook install --dry-run`, then
  installs. Because the installer is served from main, that preview made every install of a published release fail
  the hook step (#180); a release without the flag now skips the step with a warning that names `rch hook install`
  ([`84967c98`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/84967c98d35cd4d5983988d612f1a4413e58b335)).
  rchd's startup check and doctor no longer print a hook command's arguments.
- **The macOS hook starts faster** (`bd-62rzs`). The released `rch-hook` linked SystemConfiguration, CoreFoundation,
  Foundation, libobjc and libiconv through unused default features, so macOS loaded all of them on every hook call.
  It now links only libSystem. On an M4 Pro, one hook call dropped from 2.0 to 1.2 ms for an ordinary command and from
  2.1 to 1.3 ms for a compile command
  ([`20fe78e7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/20fe78e74c2e2c2f949740ce7a67540adb5fe601)).
- **Tool queries stay local and verbose compiles go remote** (`bd-eh0nw.24`). The 2.1.44 hook offered `make --help`,
  `cargo test --help` and `rustc --print sysroot` (which names a worker path) to workers, and kept `gcc -v -c hi.c`
  local while offloading `gcc -c hi.c -v`. The classifier now parses help, version and print forms for Cargo, rustc
  without an input, GCC and Clang drivers, make and `bun test`, and treats both `gcc -v` orders as compiles. The
  cargo shim (version 15) runs a Cargo help or version query with the real Cargo locally, even under a remote-only
  policy ([`26f23305`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/26f2330567d7f4d8c51314d50657294f61b7ffc3)).
- **A successful `cargo run` from a Mac to a Linux worker keeps its exit status** (`bd-l6y0x`). The artifact
  preflight correctly refused to copy the worker's Linux executable (RCH-E327), and that refusal replaced the
  program's exit with 102: every successful `cargo run` in one Mac's history (5 of 11 runs) returned 102. For
  `cargo run` the program's status now stands, one line says the executable stayed on the worker, and the summary
  shows artifacts as skipped. Other command kinds keep E327 and exit 102
  ([`f49af85d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f49af85d68898204277e6c4a5b00de6d33a4272e)).
  Recovery records `program_run` in the recipe and no longer requires that executable as a delivery; a live check on
  mmax had still failed with RCH-I015 "incomplete required delivery"
  ([`184feaa5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/184feaa5555aded52e8d96c1af94cdedc8293bd8)).
- **A high exit status is no longer retried as a signal by itself** (`bd-eh0nw.46`). Any non-`--job` command that
  exited above 128 was treated as killed by a signal and retried on another worker, even when a program had simply
  returned that number. `rch-wkr` now adds an optional `wait_v1` record of what its supervised child did. A signal
  retry needs that record to show the child itself was signaled, and only commands that compile without running user
  code qualify (such as `cargo check`, `cargo build`, `cargo test --no-run`, rustc, gcc and clang). Toolchain-failure
  retries have the same command limit. Without `wait_v1`, the only signal case still retried is Cargo's own
  build-script SIGILL diagnostic. SSH status 255 or a missing status leaves completion unconfirmed
  ([`3dc8cbe1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3dc8cbe1c66fa86a5ba6b9fe4f273ba2a99a65ac)).
- **Per-worker cap on a job's disk growth** (#154, `bd-lgus2`). Budgets came from the project's footprint or the cold
  prior with no per-worker limit; #154 described a worker with 60 GiB free and a 10 GiB floor that admitted one 30 GiB
  `cargo test` at a time while its builds grew 2 to 5 GB. `max_build_growth_gib` in a `[[workers]]` entry caps each
  new job after the learned or cold estimate and any `disk_headroom_gib` request, including cold retries; the
  protected floor still applies. `rch daemon reload` applies it to new admissions, `rch --json admit` shows
  `uncapped_growth_bytes` beside the enforced `max_growth_bytes`, and a worker stop names the cap
  ([`f37d4f78`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f37d4f78cf110ff27c75504bed1d819c3fab24e9)).
  A selection made before a cap change is retried instead of reserving under the old limit
  ([`654a60fb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/654a60fb7a8bc849e3bc97bbd9fa00ba347e7bca)).
- **A drained worker can still take pinned jobs** (#156, `bd-em493`). New `rch workers drain <id> --allow-pinned`
  keeps automatic placement and multi-worker lists off the worker but admits jobs that name it with `--worker` or
  `RCH_WORKER`, under the usual health, slot and disk checks. `rch status --workers` shows `pinned only`
  (`pinned_only` in JSON), the state survives daemon restarts, and `rch workers enable <id>` clears it
  ([`56eb8527`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/56eb8527012fae829b1a75d6ee619531198ea03d)),
  also for a worker that left the inventory before its first job
  ([`0abc7249`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0abc724936e286ad6148056fafa8b829ec575857)).
  The client uses a separate daemon route and reports an error if the daemon does not confirm the pinned-only state.
- **Early disk cleanup evicts idle target pools down to the admission line** (#158, `bd-7896d`). A worker already
  below the line for an unmeasured `cargo test` ran only the age prune, so young idle target stores stayed until their
  TTL and the worker kept refusing. After the age pass, rchd's early cleanup now removes `.rch-target-*-pool-*` and
  default `.rch-target` directories idle for at least an hour, oldest first, until free space reaches the trigger.
  Source caches and Cargo homes keep the age policy, and liveness gates, source claims and retention holds still apply
  ([`4ced183e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4ced183ed20833e564e7faf8f89b0de5337f8232)).
  rchd audits these runs like the periodic sweep and counts an incomplete process census or a missing final report as
  an error ([`1e5e28fd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1e5e28fd55faec00cd2611c5bf7b53da6c766798)).
- **Stale-target sweeps no longer abort on vanished or leaked entries** (`bd-putwo`, `bd-rerjg`, `bd-yirm8`). A temp
  entry deleted between `find`'s readdir and stat failed 17 sweeps on 8 workers in 36 hours. The shell walk now passes
  `-ignore_readdir_race` where `find` accepts it
  ([`ac4e315f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ac4e315f3b76c793753959356ecccb927c541cf8),
  [`930dab92`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/930dab927a2c44b7d3d9827e765a8e1e72fdc55b)),
  and `rch-wkr`'s native discovery walk skips a child that vanishes; a vanished root still aborts
  ([`9d2d0a95`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9d2d0a95d0101d505c323d047adf36b9a2b795c0)).
  Two test fixtures left in worker roots made every sweep on vmi1156319 and hz4, and on vmi1153651 from
  2026-12-18 08:21Z, fail with `RCH_GC_DISCOVERY_INVALID_PATH`. New fixtures nest below the walk depth, but the ones
  already on those workers must be removed by hand (commands in `bd-rerjg`). Discovery now negotiates the native walk
  for a single root too, and per-root cap and pressure passes skip roots with no candidate: in a replay of
  vmi1149989's inventory, 1,284 of 1,291 roots skip them. The 600 s sweep timeouts on vmi1149989 are not yet
  confirmed fixed.
- **Disk diagnostics name the filesystem** (#117, `bd-km9ml`). `rch-wkr` now reports the mount point and, where known,
  the filesystem type of each disk sample (`disk_mounts_v1`)
  ([`7a426f40`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7a426f4043265069ae3fc7dfa12b559e45c5df0c)).
  `rch status --workers` and `rch workers list` label the free-space reading and the cause of pressure separately.
  When a small `/tmp` falls below its floor while `/data` has the lowest free percentage, `rch doctor` now suggests
  inspecting `/tmp`. `pressure_mounts_v1` carries `tightest`, `build` and `trigger`. The labels do not change admission
  ([`c871c85f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c871c85f0df3e33d07ffcde8d0f35ee2432d2bb3)).
- **A scoped footprint forget removes the command's family samples** (`bd-14klg`). `rch footprints forget <project>
  --command X` kept everything X had added to its command family, so one misscoped RABS coverage test set every
  narrow `cargo test` of this project to a 39 GiB budget (49 GiB free needed) for 30 days. The forget now also
  removes X's own samples from its current family key and keeps every other command's
  ([`f9855733`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f98557338202382e4a170c5b0851518d5bde46b3)).
- **Exec receipts and retry advice follow the original attempt** (`bd-eh0nw.22`, `bd-eh0nw.23`). `rch capabilities`
  told agents to rerun a 102 and that 103 meant nothing ran, but a completed program can return either. A strict
  refusal's `--json` receipt had only free text. Refusal receipts now carry an optional `refusal` object (source,
  `permanent`/`transient`/`unknown`, start flag, per-attempt history) and the error code; `rch --schema exec`
  describes it ([`0fd201d7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0fd201d7a614a0e78ed205df192982268dfecdad)).
  A CPU or disk refusal counts as transient only when the worker reported capacity contention
  ([`ae03246c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ae03246cc780efc5b51eef6d4fe319618c9545b0)).
  Help, capabilities (now listing 120) and messages tell callers to keep a completed result, preserve
  `payload_exit_code` on `collection_error`, and retry only after the owner confirms every attempt was released
  without starting ([`740d62c3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/740d62c395826fd69e232c5d30e96eb92b8c1bf8)).
  When stderr is full, diagnostics are dropped instead of panicking, and the exit status, the stdout receipt and
  worker release and recovery continue
  ([`145d1419`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/145d1419f11e7fb5655b5d4633d09cc59cc9b40f),
  [`c7c8694e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7c8694e3956e9e2f01e8741715bec10efd46f55)).
- **Job history reports delivery and can check one published file** (`bd-eh0nw.37`, `bd-eh0nw.38`, `bd-eh0nw.40`,
  `bd-eh0nw.48`). `rch jobs show`, `attach` and `recover` add `job_result`, which separates the program's exit, the
  first wrapper decision and the latest delivery state
  ([`47b90e96`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/47b90e96ca903a75e5fb8eb562ab4dd5b8dc3786)).
  New `rch jobs show <wrapper> --verify-result <path>` checks that the retained publication journal records that path
  and that the file still matches its BLAKE3 digest; a failed check exits 1 with RCH-E335. It never starts a job or
  contacts a worker ([`9e63b587`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9e63b58735817d8fcc5da32909afc24087dcf521)).
  A lookup just over an hour after a job finished, past the one-hour history retention, returned the generic
  internal-state code RCH-E504. Single-job lookup errors now use RCH-E004 (bad ID), RCH-E332 (not found), RCH-E333
  (unreadable) or RCH-E334 (invalid) with `error.context.reason`, and a miss says nothing about whether the job ran
  ([`ef078fcd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ef078fcdfb1438737ba41643da9c8e4ce98cdad3)).
  `rch --json jobs prune` gives one reason per retained journal in `retained_by_reason`; an installed preview had
  retained 13,612 of 13,612 journals without saying why. Removal rules are unchanged (#164, `bd-n7359`,
  [`07c1d5f6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/07c1d5f6474f273e199ee0e1a763d31cd7217368)).
- **Uncertain endings keep their evidence.** When a wrapper dies during finalization after the journal confirmed a
  nonzero worker exit, rchd history keeps that exit (for example 101) next to the cancellation details instead of
  130; without that evidence, or for exit 0, it still records 130 (#134, `bd-5vmmz`,
  [`42aecfc5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/42aecfc520a9ee31a1b30c07d80c0ba242415cf4)).
  `rch diagnose` with the original command lists recent RCH-I015 incidents for it with the worker, build ID and the
  `rch jobs show` command (`data.readiness_evidence.ownership_incidents` in JSON) (`bd-j77zi`,
  [`94343df3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/94343df3481aef2f0cb4ebf7f85cd107622291be)).
  rchd answers status, heartbeat and admission preview while a slow `history.jsonl` write is in flight; the write
  moved to its own task
  ([`027e6674`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/027e66745da7e0b14727e2f711171cda829c1017)).
- **Exec timing shows the selector and preparation** (#132, `bd-jufrs`). The installed daemon recorded no classify,
  select or cleanup timing in 7 of 7 recent history records. Receipts now carry `selection_us` and `timing.select`
  from the daemon selector round that won the reservation
  ([`3e5c24df`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3e5c24df015dc25aa5637652406c58bbfb129443)),
  history gets the same measurements
  ([`3755e361`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3755e3612303e4216511b108efd7fa9a37628d80))
  plus `pre_sync` and `pre_exec`, and the `rch dashboard` history detail shows them. On Linux, topology and dependency
  manifest preflights skip login initialization when `nohup`, `flock` and `sha256sum` are already on the SSH PATH
  ([`e5c3386b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e5c3386bd31a517bed7dc74e336c6b863513f67c)).
  A prelaunch cold retry refreshes capacity for its original worker only and logs `refresh_ms`
  ([`ee46555f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ee46555fa3e067346eb4ded26729e3019a58be45)).
  The cause of the repeated selection reported in #132 is still unconfirmed.
- **Test telemetry records why a run failed** (#160, `bd-b9jz2`). Each `test_runs` row gains `reason` (`passed`,
  `tests_failed`, `build_failed`, `worker_refused`, `timed_out`, `killed`, `failed`) and, for a worker refusal,
  `rch_code`. The hook reads them from the returned output (a failed test summary, a compile error, an RCH-E3xx or
  `RCH_SOURCE_*` marker) and never infers them from Cargo's exit 101. Existing databases migrate to schema 2; a newer
  schema is refused. Rows are still written only after a remote result returns
  ([`7b726804`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b72680483f71a63a5684a3c51f24568b71b96aa)).
- **Configuration and client capabilities:** `transfer.verify_artifacts = true` was never wired, yet on 2.1.45
  `rch config validate` called it valid. It is now rejected by validation, config loads, `rch config set` and exec;
  `false` and the default still work (#177, `bd-zot2y`,
  [`e96a3624`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e96a3624bfef3cbc74dd127640e1f75aab706e75)).
  `rch capabilities --json` adds `client-*` entries to `data.features` saying what the installed client can transfer
  and run. On a non-Unix client, `rch admit` answers `defer` for an offload or a job, and a forced cache invalidation
  is refused before any worker is contacted (#176, `bd-o32cw`,
  [`511337e1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/511337e1c0df7b0d7abab1dfd57d7bbf0647a676)).
  Recovered Cargo stderr hides the same internal deadline, setup and disk usage records as the live client, matched
  to the original attempt's marker and its final disk budget (#97, `bd-yht7w`,
  [`127739e1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/127739e14204cfd026d9f1a1fc063c9e428d97ee),
  [`35751acf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/35751acfd3e118b3e7bde0fa376846d5019f1e78)).
- **`rch self-test --smoke --load` claims only what it checks** (#101, `bd-b6ijg`). The load canary ran
  `rustc --version` while reporting artifact verification and a cargo check, and a failed grant lost its identity. It
  now records a rustc version probe, the real admitted slot count and whether release was confirmed
  ([`24eb3aaf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/24eb3aaf9451c44725daeb25eb26530d2e78776d)).
  The version 3 report sets `qualification_scope` to `scheduler_rustc_version_probe`, passes only with a real version
  and confirmed release for every planned probe, and keeps the worker and build ID when a probe fails
  ([`5e661ab0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5e661ab0f7f26d0724f6c6241d1abc1b4befad73)).
- **Clean-overlay archives left by killed clients are reclaimed** (`bd-mzd8p`). `--clean-overlay` writes the source
  archive to the client's temp dir, and a client killed before it finished left the file there: 11 archives, 8.0 GiB on
  one Mac on 2026-12-20, the largest 4.8 GiB. Archive names now carry the owning process ID, and before writing a new
  archive the client removes this user's archives whose owner has exited (checked with `kill -0`), and archives
  without a process ID (from older clients) once they are a day old. Live clients' archives, symlinks, directories
  and other users' files are left alone ([`630cfd4d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/630cfd4db9e35ceeb9c0ae6b85819355664b82c0)).
- **Smaller fixes:** Go query settings are passed through `env`, so macOS `/bin/sh` no longer carries `GOCACHE=off`
  into the guarded `go build`; workers whose `/bin/sh` is dash were not affected
  ([`47d11223`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/47d11223759f35e87603494db73ca050e2b083fe)).
  A source overlap refusal prints `RCH_SOURCE_OVERLAP_OWNER identity=... held_since=... root=...` before the
  unchanged verdict
  ([`66ab7c02`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/66ab7c0221638ea76aefe011eb2c7b0b4252d1e6)).
  A clean-overlay attempt that reports `BypassUnavailable` names
  `rch-wkr git-archive-cache inspect-root <remote_base>`, a new read-only command that reports the first untrusted
  staging ancestor (`bd-0m1np`,
  [`4be82a38`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4be82a38928f0675ad396b62aa616ff984517cfe)).
  Tracing on stderr follows `--color`, `--no-color` and `NO_COLOR` from the first event; `NO_COLOR=1 rch --json
  doctor --runbook-list` had printed a colored INFO line (`bd-eh0nw.31`,
  [`004187f9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/004187f9d1dc6ac774545297f43538dfb456a14f)).
  `rch advise` runs `cargo metadata --frozen`, so it no longer touches the lockfile, and keeps different runners,
  targets, filters and partitions in separate test groups
  ([`a0a118f5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0a118f5b1edfadeb1c52b6abae79fb0ece2d1bc),
  [`c7c8694e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7c8694e3956e9e2f01e8741715bec10efd46f55)).
- **Changed output:** TOON `jobs` reports print build IDs of 2⁵³ and above as quoted decimal strings; 2.1.44 printed
  the same ID for three distinct jobs (`bd-eh0nw.49`,
  [`a0a118f5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0a118f5b1edfadeb1c52b6abae79fb0ece2d1bc)).
  The strict refusal line no longer ends with `— retryable`; it continues `only if the owner confirms every attempt
  was released without starting, policy allows it and retry budget remains`
  ([`c7c8694e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7c8694e3956e9e2f01e8741715bec10efd46f55)).
  `rch capabilities` adds exit code 120 and rewrites the 102 and 103 advice, `rch jobs show` errors use the codes
  above, `rch agents list` reports a null version for PATH detections, and the `--load` report is schema 3.
  `rch --json exec` receipts may carry `refusal`, and `jobs show`, `attach` and `recover` carry `job_result`.
  `install.sh` no longer prints a manual JSON snippet when jq is missing.
- **RABS replay and benchmarks (opt-in):** replay streams stdout and stderr and scans diagnostics as bytes arrive
  instead of keeping whole logs (`bd-z6pok`,
  [`26b733d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/26b733d3f1c0f949b59bbe0cd121fcb41461134e),
  [`b5c21914`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b5c219144d7f029b409c031fbe55954bec93e34c)).
  A corpus row with invalid UTF-8 or more than 64 MiB counts once as malformed and reading continues
  ([`c1eca5d9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c1eca5d969efa0be1677de42394ff28ee5a4496c)).
  Paired benchmarks name the baseline (`arm_kind`), count speculation only within each candidate window, and give each
  arm its own private Cargo intermediate directory (`bd-f5y9n`, `bd-zo1wz`,
  [`4f9f41e2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4f9f41e20a918598953a6102fca00dec875d5019),
  [`c18d95fb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c18d95fb6355cfd80c0910e26dd85d8770cec3ec),
  [`ed051516`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ed05151647176a3a39506bf92046cdc5f0b35910)).
  Invocation records version 2 separate the supervised wait from the wrapper's decision, and uncertain outcomes stay
  out of comparisons
  ([`3dc8cbe1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3dc8cbe1c66fa86a5ba6b9fe4f273ba2a99a65ac)).
- **RABS daemon, CAS and scheduler (opt-in):** rabsd releases its input-cache owner lock on drop, so a restart no
  longer sees `WouldBlock` after the last lease (`bd-9lfd3`,
  [`4f330a2f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4f330a2fe7460bfd721130bdb631ea83048d291a)).
  Authenticated archive (`rlib`) builds go only to workers that offer `durable-result-v1`, and replica grants are bound
  to fresh negotiated worker evidence (#173, #175, `bd-4rdnq`,
  [`2d65480d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2d65480dcd3e2b9fb2ae589f5d5e00b87d75b9a8)).
  The scheduler rejects unqualified isolation proofs, blank filesystem and SDK classes, a coordinator clock that moves
  backward and disk demands that overflow
  ([`ebf601a6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ebf601a6c974a2663d680dae80124cedc79b98c0)).
  A standalone CAS consumer can use FrankenSQLite without linking C SQLite and rejects database paths that are not
  UTF-8 (#174, `bd-tki0o`,
  [`ed1bb3dd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ed1bb3dd7f766a62dc26a9aa7851cc3bfc03b073),
  [`bb94174c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bb94174c5484919b04a7a77b834673cb0d5e5203),
  [`29621148`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/296211485c9ece47ad3ec1410f447b30ebcb2a85),
  [`bfca1f1b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bfca1f1bdfddc3bc342fb8f04f9076531ebca24f)).
  `rabsd --qualify-cas-storage <dir>` (built with `fsqlite`) compares FrankenSQLite offline; live stores still use
  rusqlite (`bd-jl416`,
  [`e27867fe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e27867fe9c74672717c42ffde958e47007bb1faa)).
  The live acceptance runner checks its evidence against the compiled tests (`bd-edpqp`,
  [`f59e2226`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f59e22268e20c2c90f6cfb32269416a0ef17a93c)).
- **Builds and packaging:** `cargo check --target x86_64-pc-windows-gnu -p rch` builds again; non-Unix clients gain no
  execution (`bd-g6r6v`,
  [`242d2fd2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/242d2fd24650200b2f37db535944edef785ad5b7)).
  The DSR recipe sets `COPYFILE_DISABLE=1` so a darwin tarball gets no AppleDouble `._*` members; the published
  v2.1.45 darwin tarball had none
  ([`6887766f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6887766f0aacdf54fa2e706b42f6d40b72292c2e)).
  The never-called `RCH_PROFILE` and `.env` config modules (`bd-okcue`) and the never-compiled Windows
  `source_archive` staging and its workflow (`bd-qorrj`) are removed with no behavior change
  ([`c7949aa8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7949aa85ea5bc75099a08285c47062422d9c514),
  [`867c16ae`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/867c16aec91725e19a97e0a6b3a31ce2d1a7b2e9)).
  A type visibility fix restores workspace clippy with `-D warnings`
  ([`0db050a3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0db050a37d295d1919458534e97ce424f6e559e1)).
- **Tests and docs only:** macOS, host-size and fixture fixes
  ([`258ae667`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/258ae667f681892aa385f93e83813d5732280057),
  [`831bb011`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/831bb011fbca2744b9d5bb093bbd6886072d2530),
  [`f8f88812`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f8f88812155a95a24b26a92cfae80da4f94a378a),
  [`0aba7100`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0aba7100130dff35cfd2b74cb6d0222371182b26),
  [`6a0f8650`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6a0f86500ceaebd2a521adf01c6235a9925aad78),
  [`92be5684`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/92be56840b14f7f5bf708c13f760b8dc30ffefd9),
  [`64866e12`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/64866e12e4092f0c6558b1ed27a19dafef23042c),
  [`f8c57c73`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f8c57c73f616d2bccca8faa71ac48d37adc203fe),
  [`a69e97a8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a69e97a8af5021bf70e138d4e758e79b22442848),
  [`9aad0840`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9aad0840464335e5d595c6cd607cae1dfd2e08d7),
  [`46dd86fa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/46dd86fa52f92509490d699635a856f4bd869d35),
  [`ada5a99f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ada5a99f3787e31dba70baeb2b0a20815a882333),
  [`7e309e79`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7e309e79d19a600e6c03a435d862387a826b955b),
  [`6e99081b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6e99081b0bc04e3d04f3b7f1c20dcc446c2f1eb2),
  [`65bfb02c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/65bfb02cd0370da3e79c46052a7acff1c1ceb7aa),
  [`5e431c96`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5e431c96be6be6f5c026880db49cb3c51df158fc)).
  Plan documents, code comments and tracker updates
  ([`f64ed48d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f64ed48d280979e59c4a9aec61f4fa22f32e9604),
  [`3f65dc6a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3f65dc6a4b81005c6dcf022ff083c86dad32b7d4),
  [`a0e0802d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0e0802da87329b9187d2afd03882d15c8dabca5),
  [`dba44587`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dba44587d5eb8e2c1c305bbd5ac819ae66da66d2),
  [`876e4ed6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/876e4ed6b5c4c7c079122f45c09eba4b307b6dc6),
  [`ad80789c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ad80789c5d76444845e666c1939cf5d870511260),
  [`caf5f7c1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/caf5f7c1c6e50684011e4ba7116cb074df585c30),
  [`eeed4005`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eeed4005677971b5b2071a2e643caf251dc0e7f9),
  [`ea1d98ad`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ea1d98ad8870daaa5403f6ba4a706229360124e5),
  [`45e9e026`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/45e9e026505637693a745eebac73d23fba037ca6),
  [`9ea05819`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9ea05819add83840fa3041e7d9c7a97d6c128e28),
  [`eab4bb2c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eab4bb2c71876b12c84b95efc798c698ca306424),
  [`b1852e8e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b1852e8ebf5c620ba5ea66d1cadc4cb46f634360),
  [`c17b4041`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c17b404179aaec158f1ae6489402dd3595506554)).

**Upgrade:** upgrade `rch-wkr` on every worker first, then `rchd`, then `rch`. A 2.1.46 client retries a signal exit
only with the new worker's `wait_v1` record; against an older worker it retries only Cargo's build-script SIGILL
diagnostic. Mount names, `git-archive-cache inspect-root` and single-root native discovery also need the new
`rch-wkr`. `drain --allow-pinned`, admission-line eviction, selector timing, the exact-release preference, a qualified
`--load` self-test, the scoped family forget and stored test-run reasons need the new `rchd`. Against an older daemon,
`drain --allow-pinned` fails without changing the worker, and the other additions are absent. Clear
pinned-only drains before downgrading `rchd`: their state file uses schema 2, which older daemons refuse. Remove
`transfer.verify_artifacts = true` from configs before upgrading `rch`. Run `rch workers sync-toolchain --all` after
the dispatchers update so floating pins find their exact release. Re-run `rch agents install-hook codex` and
`gemini` to replace the entries older releases wrote, and replace a symlinked Claude settings file before
`rch hook install`. Remove the leaked GC fixtures on vmi1156319, hz4 and vmi1153651 by hand (`bd-rerjg`). With RABS,
upgrade workers to offer `durable-result-v1` before routing authenticated archive builds to them.

**Known issues:** Windows workers still refuse every build (`bd-wlkkr`). `rch jobs` is still slow on a machine with
tens of thousands of old failed jobs (`bd-rqyhi`). The clean-overlay warm archive cache is still bypassed on the vmi
hosts and hz3 (`bd-0m1np`). Disk budgets are typically 6 to 30 times a build's actual growth (`bd-e4yxe`). Workers
never retire rustup toolchains, and exact-release syncs add more (`bd-39sk8`). Clean-overlay archives that older
clients left behind are removed only once they are a day old.

Scope window: `v2.1.45..v2.1.46`.

## 2.1.45 — 2026-12-18

This release removes several ways rch refused or lost builds it could have run. rchd now counts disk other dispatchers
reserved on a worker, a queued build waits for a fresh disk sample, and gate job rows ask for their own measured disk.
On Linux, a deadline or cancel also stops a build's processes in other process groups, which needs the new `rch-wkr`
first. Projects outside the canonical root are offloaded, and fleet rollouts fail when a worker was not updated.

- **A deadline or cancel on Linux stops every process the build started** (`bd-nyfih`). Services a build put in their
  own process groups outlived its exit 137, as in a RABS test suite on 2026-12-14. Linux builds now run under
  `setsid rch-wkr scoped-launch reap-build`, a subreaper that adopts and drains descendants in other groups before it
  returns the build's status. External cancellation no longer reports success while the build's session has a live
  process ([`117d6dd6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/117d6dd656c7b8afd44570e5eb2ecd83418f3e9d)). If the
  worker's `rch-wkr` lacks the reaper, the build is refused before launch with `RCH: Linux build reaper unavailable`.
- **rchd sees disk that other dispatchers have reserved on a worker** (`bd-yl5uv`). The worker admits against a ledger
  shared by every dispatcher using its account, but rchd funded builds from raw free space, so the worker refused them
  after the full source sync: 14 times in 17 minutes on css on 2026-12-16. `rch-wkr capabilities` now reports
  `build_disk_reservations_v1` per build filesystem on Unix, and rchd checks it before upload
  ([`11f3b7a2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/11f3b7a25c8082d7095cfad5c0edd38b8b14e4f9)). After a prelaunch
  refusal rchd also holds, for 10 minutes, the space the refusal proves is taken, which covers older workers
  ([`12a29eaf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/12a29eafb1a7708fe6f76ed987e559dec0296ebc)).
- **A queued build waits for a fresh disk sample instead of being refused** (`bd-cdlw9`, `bd-4h757`). A request pinned
  to trj queued for 1 h 44 min and was then refused because the worker's sample had expired. A queued request now keeps
  waiting while the last sample showed room for it alone, and a stale sample still admits nothing
  ([`b7ed33a7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b7ed33a7f56ccf1afcda08557b677066c7b431ab)). After a prelaunch disk
  refusal rchd now keeps the worker's sample, marked stale, so a pinned request waits for a fresh probe. It used to
  discard the sample, and the pinned request was refused outright: 152 of 156 such refusals in a day on mac-studio came
  within 30 s of a discard ([`5ae359d6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5ae359d69b330225f9cff1ccd0ac7e4dfe3db2ac)).
- **Job rows from gate scripts are funded from their own history.** An `rch exec --job` script or a
  command such as `cargo fmt --check` has no command family, so it asked for the largest such job in the project: 72 GiB
  for a small gate row. Admission now uses the job's own samples
  ([`0766862e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0766862e95254854550df31b3e3696d8d31bc1d3)). A UTC run stamp in a
  path or argument is keyed as `{run}`, so a row keeps its history across gate runs
  ([`3330e445`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3330e44555c4127fcb5fd361deed2c8d0a30e7c4)). A row the worker
  stopped at its budget asks for its family's size next, not 25% more
  ([`30d2e80c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/30d2e80c0aeeea19e86ebe6473631332b6d180c7)).
- **Projects outside the canonical root are offloaded** (`bd-quj8j`). They built on the dispatcher unless
  `RCH_CANONICAL_PROJECT_ROOT` was set: 2,006 of 4,175 local fallbacks in a day on the operator Mac. `rch exec` (which
  the hook delegates to), `rch diagnose` and `rch admit` now root such a project at the parent of its git top level, or
  else of the directory holding its outermost `Cargo.toml`, and workers mirror it under `<remote_base>/offroot/<hash>`.
  It still builds locally when that root would be `/`, the home directory, or a directory containing the home directory
  or the canonical root ([`8fef1414`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8fef141481bfc2dba6de3b669775c185e2b84a45)).
- **Source locks and uploads no longer give up early on busy workers.** The source-lock release gets 120 s on the worker
  instead of 15 s; a release queued behind worker GC used to end the build "completion unconfirmed" (`bd-j77zi`,
  [`7c1741ca`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7c1741ca571698a8f3b8810942f86cefb810f403)). The first source
  admission waits up to 9 s instead of 5 s for the registry lock (`bd-3n1qs`,
  [`6688d39d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6688d39d6d793260a34ba590c877aac7b692245e)). A large, mostly
  unchanged source upload is not killed as stalled during rsync's `--checksum` pass; its silence window grows with the
  selected bytes at 8 MiB/s (#59, `bd-q39ko`,
  [`6e8d5555`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6e8d55559dee0916f2d0eacb5ad62b59641939db)). Clean-overlay builds
  wait up to 60 s for a source pair's previous owner, then try another worker without spending a retry (`bd-d9w5j`,
  [`7611367d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7611367d73d4fc16933144b9f120aa377878e08b),
  [`a4dba5d5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a4dba5d5453b7b0c97b175e93c1ec882eefcdba5)). A Mac's uploads to
  Linux workers whose `/Users/<user>/projects` is a symlink no longer run one root at a time (`bd-eu57x`,
  [`4581b7b0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4581b7b0486087d4da55443decee81b8c2b9f490)).
- **A repository in rch's runtime directories no longer fences a project's mirror** (`bd-t54h4`). A test that ran
  `git init` in its temp directory, or a Cargo git checkout, made the live-checkout guard refuse that project on a
  dual-role worker for good: 5 mirrors on ts1 and 4 on hz2 on 2026-12-16. The guard now skips `.rch-tmp`, `.rch-target*`
  and `.rch-go`, and still refuses a destination named `.git`
  ([`9bf0351b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9bf0351b40390c7012721a8a44d9890dd3b57866)). Those directories stay
  ahead of configured includes and literal `!` rules in the rsync filters (`bd-jkmvi`,
  [`4c06574e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4c06574ec81e38492c0be8be6ea85998b6d836f4)).
- **Worker disk checks:** a running build is not charged for other builds' writes before its last complete output walk
  (`bd-q2po3`, [`18d548e9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/18d548e96c52a09630c286894c39e62d79da2416)). A worker
  that cannot write its disk receipt refuses the build as not started, so another worker is tried; on hz2 every build
  was lost from 2026-12-16 23:14Z (`bd-94p7t`,
  [`58845005`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/58845005aa0c18c98c2b2fd8dd8dcc60ae877340)). On Linux, rchd treats a
  worker as critical while its fresh `full avg60` I/O stall is 50% or more; running builds keep their slots (`bd-satto`,
  [`508177af`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/508177af88b19662e91158c5509faa164b5e5305)).
- **A short gap in process or clock evidence no longer kills a build** (#166). Where each observation is a bounded
  helper call, as on macOS workers, one late answer made the watchdog SIGKILL a healthy build or the supervisor end it
  as `unknown`. It now takes three misses in a row; proof that the leader or supervisor is gone still stops the build at
  once ([`cf0f7de6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cf0f7de685ffe7dc7d57acacee34c83594116fbe)).
- **Refusals of a requested worker say how to drop the request** (`bd-guqxl`). 702 of mac-studio's 880 failed builds in
  a day were refused pins whose advice was to pin another worker. Refusals now end with
  `drop the worker request (RCH_WORKER, --worker or [routing] preferred_workers)`
  ([`45be8d7e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/45be8d7e65192a3fe5b4fb2c0bc449daed2e78f1)). A pin refused by a
  drain names `rch workers enable <id>` (#156,
  [`9160ddb3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9160ddb3d98c2593225464bd852c9db8018ece18)). A topology refusal from
  a worker that reports no roots names `rch workers deploy-binary <id>` (#157,
  [`b4cf1ec3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b4cf1ec38c410c7fc16af4704771dd013ab11bee)). `rch status` drops a
  stale "Circuit opened" alert (#163,
  [`8df2a6a4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8df2a6a464a6316bd7001211a32ce67b55e9be20)).
- **Incidents record refusals that left no trace.** When every remote attempt is refused at worker admission, the hook
  records RCH-I001; on css, 17 of the daemon's last 20 builds on 2026-12-16 ended with exit 120 and no incident
  (`bd-qtz55`, [`bcc41c76`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bcc41c76d5d36519d25cc5b16859781abc572e73)).
  Exhausted-retry incidents begin with `tried workers [...]`
  ([`e49ae8b1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e49ae8b1586a7780e32ce6065e859dac4acc5233)), and a lost completion
  or release acknowledgement records RCH-I015
  ([`09af261f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/09af261f466e6bcbe61e33232f03b1e9f07ef78e)).
- **Fleet commands fail when a worker was not updated** (`bd-dvsjc`, `bd-4gi3f`). `rch fleet deploy` and
  `rch fleet verify` exit 1 with `success=false` when a worker fails, and verify checks the version the active `rch-wkr`
  reports ([`6c24a3df`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6c24a3dfdd3e6509bf8c7dc5e1a3ac0d0a0a2e72)). A worker list
  with an unknown or empty entry is rejected before any worker is contacted
  ([`504f521c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/504f521c82dcd9c77f35cf22581a734a3ab6f463)). `rch update --fleet`
  checks the workers before installing locally, deploys the verified release's `rch-wkr` and names any worker it could
  not confirm ([`bb394e43`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bb394e436ecb2113905a655b3093043472c2bcf8)).
- **`rch update` requires a checksum and a signature** (`bd-utqxw`); `--skip-verify` skips signatures and allows a
  missing checksum, but a published checksum still applies
  ([`a0f51f8f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0f51f8f2a6d2a8b351886d47eff33124489242a)). On Windows,
  `install.sh` installs only `rch-wkr.exe`
  ([`e87e5f72`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e87e5f72ecdb1feec4b6084c74235d7234c98c12)). New
  `install.sh --skip-daemon` stages a fresh install without the service, daemon restart, fleet sync or doctor
  ([`85f47e06`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85f47e06288c5a0cd9656581fa7cdfa006180ad0)).
- **Worker cleanup removes only what rch owns and can show is idle** (`bd-ne9r9`, `bd-2cdie`). `rch-wkr cleanup` treated
  second-level directories under the user's rch cache as disposable, RABS state and retained results included; it now
  requires explicit paths of rch targets or Cargo caches and checks age, use, retention and ownership
  ([`b647fabc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b647fabcffd74d3c8aa24df0e298abce0d63afcd)). On Linux, target GC,
  staging cleanup and scratch pruning need a successful process census; an `lsof` listing that omits other users'
  processes no longer counts
  ([`feaf6d13`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/feaf6d13d5af6ae6708cc5866f48cf4179418594)).
- **GC keeps retained job outputs and copes with large inventories** (`bd-8h2g1`, `bd-jsrlx`). Ordinary GC never
  collects fresh-result siblings (`.rch-job-results-<hex>`) or their contents; `rch gc --retained` lists them
  ([`5b108b2d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5b108b2d9fbdbe738ceb93233b0fc973ba29b9c7),
  [`4788db93`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4788db939721f58c66bf02363f56a9125bea3bcb)). Discovery handles
  workers with more than 1024 live roots and no longer walks nested roots twice
  ([`070083e2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/070083e2bd64d69338366b03616bdcaee8f71f43),
  [`0effeee6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0effeee65b949f1817c3844830cdb767cbb8686b)). New read-only
  `rch workers stale-mirror-state <id>|--all` reports `.ntm`, `.beads-recovery` and `.mtdt` left in Linux mirrors
  (`bd-7442e`, [`f0d7125c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0d7125cb769c9c798919c961e7f625fbba5bf8e)).
- **Daemon:** `rch daemon stop` and `restart` take `--wait-idle <SECONDS>` (with `--drain`), which keeps admission open
  until no build is active, queued or leased and then drains; 540 s drains on busy dispatchers kept timing out
  ([`e6ae5129`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e6ae5129ad90f92d6339dc8deaa72cf1a1cf7025)). When the filesystem
  holding rchd's socket is full, `rch status`, `rch check` and the hook say so, and `rch doctor` stops offering to start
  rchd (`bd-7s51i`, [`b54c35f1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b54c35f1e76b1c5c4b12f475715559424eb3cd12),
  [`2530bcbe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2530bcbe4947529ddde68e24584c9de3ad1b94b2)).
- **Placement and jobs:** a project's `force_local` replaces a user-level `force_remote`, and the reverse, instead of
  logging `invalid config: force_local+force_remote` (`bd-4ni0o`,
  [`7c0d48e0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7c0d48e0de04dcae76cd70fbd9f8f846464294af)). rchd renews a toolchain
  verdict in the background when a selection reuses it after 300 s (`bd-i4koc`,
  [`06072bd7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/06072bd7ff62a9d222590c39ae9cba1b0369cf34)).
  `rch jobs recover --timeout-secs` also bounds removal of a large clean-overlay tree (`bd-xjgfy`,
  [`03a51ae2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/03a51ae2735d303adba407b14c48103740826b62)).
- **Changed output:** `rch self-test` (including `--smoke` and `--load`), `rch init`,
  `rch completions install|uninstall|status` and `rch doctor --runbook <code>` use the standard response envelope under
  `--json`, and `rch workers benchmark --force`, which did nothing, is removed
  ([`7b08e3be`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b08e3be5b3e39eb68bb95b91370473a17332d74)).
  `rch workers discover --yes` requires `--add`
  ([`704edb17`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/704edb17dadca6ce9be17d1b9e41288550a5d606)). The never-recorded
  `rch_transfer_compression_ratio` and six `rch_hook_*` metric families are removed (`bd-fxmox`,
  [`f48a5aa1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f48a5aa1d014b974e55358edc1cc66ae2e3b16cf)).
- **RABS (opt-in):** `rch rabs gc run --physical` deletes eligible payload files from a store whose daemon is drained;
  without `--physical`, `gc run` stays metadata-only
  ([`5fa5f5da`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5fa5f5dae02834ce6da0549aad58eb13a9ab970b)). New read-only
  `rch rabs operation list`, `operation show <id>`, `action show <key>` and `object stat <OBJECT_KEY>`
  ([`a8b9aa9f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a8b9aa9f9112ab5cd14ad8d4c9c2933118157589),
  [`57f08b10`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/57f08b10c96f9fc480eaa3b023c05fda4e2e0999),
  [`abec2c30`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/abec2c309f5687a371b81c34e4afafc47d0d5418)). rabsd and `rch` resolve
  the same store from `RABS_STATE_DIR`, and rabsd stops at startup on an unreadable or invalid config file (`bd-dioqw`,
  [`fafe0179`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fafe01798dd69d04afdea4aa1606433a9f7d013b)). The worker cache
  attaches only to the store mounted by the running rabsd
  ([`0ea06852`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0ea068523aa4958c0f0f608e4691d6a34441ff39)).

**Upgrade:** upgrade `rch-wkr` on every worker before `rch`. On Linux this is required: a 2.1.45 client refuses to build
on a worker without the reaper. The 9 s source admission and `stale-mirror-state` also need the new `rch-wkr`, and the
reservation check needs both new `rch-wkr` and `rchd`. Retire scheduled bare `rch-wkr cleanup` calls; the new worker
requires explicit paths. Scripts must read `.data` from the commands under Changed output and expect exit 1 from a
failed `fleet deploy` or `fleet verify`. With the RABS worker cache, update and restart `rabsd` before the workers.

**Known issues:** Windows workers still refuse every build (`bd-wlkkr`). `rch jobs` is still slow on a machine with tens
of thousands of old failed jobs (`bd-rqyhi`).

Scope window: `v2.1.44..v2.1.45`.

## 2.1.44 — 2026-12-14

This release stops rch from losing builds that were running fine, and gives a refused build a better second try. The
largest cause was the worker's own disk monitor: on four workers it stopped 149 running builds in 14 days because one
of its samples was late, with hundreds of GB free. Builds also start preferring workers that already hold a project's
sibling repositories, and remote test runs default to the CPU slots the daemon actually granted.

- **A late disk sample does not stop a running build** (`bd-q2po3`). A build that has started now gets up to 30 s for a
  late free-space sample and up to 300 s for a late directory scan, as long as the last known free space could absorb
  the fastest plausible writes in that time. The checks made before a build starts are unchanged
  ([`fd315f81`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fd315f81a52278d904df38b9b59de0b1faef5c42)).
- **The retry fits the next worker** (`bd-qtz55`, `bd-1tash`). After a remote fault, rch asked every other worker for
  the build's full core estimate, which small workers must refuse. It now asks each one for what it has. When a worker
  refuses the source and the others are briefly full, the build waits once instead of failing
  ([`083ef4ea`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/083ef4eac63127480490a3ee88e1655d585d9917)). `rch diagnose` no
  longer proposes a worker that holds a live checkout of the project: it probes up to six candidate roots read-only over
  SSH and counts a refusal only on exit 73 with `RCH_SYNC_LIVE_CHECKOUT_REFUSED`
  ([`1c354a88`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1c354a88a6afd65ced73b0e0ea23b9bf224154bc),
  [`1245d111`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1245d111bb54e08157812705566be6250eabd0fb)).
- **A disk refusal before launch moves the build to a worker with room** instead of ending it
  ([`ffc66148`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ffc66148c36675a992054bfe80e71b7eab86f37d)). A pinned build waits
  for the disk check already running on its worker (`bd-wn7n0`,
  [`bd434fe6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bd434fe6c0c3a2a19a7c681b34ca1cd6d05d2fa4)), and disk capacity is
  refreshed in the background after each build (`bd-yeb9u`,
  [`c8afe4fc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c8afe4fcbe0d992cdbbdb089b2ea8b2a49b76142)).
- **Permanent refusals are reported as permanent.** OS, tool and preflight denials, and pins that no worker could ever
  satisfy (`insufficient_capacity`), are no longer reported as a busy fleet; capacity, telemetry and project-lane waits
  stay retryable. Diagnostics report a worker's configured slot ceiling separately from its effective capacity
  ([`5d20099e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5d20099ec12b59fce39d023a7d011f33434c7e78)).
- **A process that exits at the wrong moment does not stop a build** (`bd-3cgr2`, `bd-f4vf9`). Both process censuses on
  the worker read a rejected `/proc` record again first
  ([`57a8e419`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/57a8e4195f774ab5b1d3bec9c700c9c5b9f3a572),
  [`480f1bd6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/480f1bd65370d015a268939d18da14b8f7b5a454)). When a source step is
  refused with `RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED`, the message now says which check failed, and on Linux the
  refusal records the worker's I/O pressure (`bd-satto`,
  [`c48c25ab`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c48c25ab5145a7a9b51ad8c08ab05a115b6e683b)).
- **A busy worker does not refuse Cargo after cache setup** (`bd-yeumf`). The check that setup left nothing running had
  250 ms; it now has 5 s, and the line that says why Cargo was refused no longer gets lost
  ([`480f1bd6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/480f1bd65370d015a268939d18da14b8f7b5a454)). This only affects the
  opt-in worker cache (`RCH_RABS_WORKER_CACHE`).
- **A worker whose default Rust toolchain is broken still takes builds pinned to another toolchain** (#171), such as
  `cargo +nightly` or a `rust-toolchain.toml`. rchd checks the toolchain the build asks for, and `rch-wkr` finds linked
  custom toolchains that rustup cannot list
  ([`3a261a2b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3a261a2bfcdeb35915a9296eb4aa290d5528f421),
  [`9f039c9a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f039c9aa649081f6cf5ca2eb24998aa3f07d530)).
- **Remote test runs use the CPU slots the daemon granted.** libtest and nextest concurrency now default to the
  attempt's admitted slots. `compilation.remote_test_threads` (or `RCH_REMOTE_TEST_THREADS`) takes `"slots"` (the
  default), `"off"`, or a positive count capped by the grant; explicit runner settings are kept
  ([`73fd3bc3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/73fd3bc35b78f737d8ad889af05a7f7931bec5bb)).
- **Builds prefer workers that already have the project's sibling repositories** (`bd-vvmd.3`). After each build, rch
  tells rchd which path-dependency repositories it synced to the worker; when one is known to be missing there, rchd
  sends that project's next build to an idle worker that has them, if there is one, and otherwise still uses this
  worker. Every 30 s rchd re-checks those repositories on idle workers with a read-only probe (at most 8 per pass) and
  raises a `repo_convergence_drift` alert when one stays missing. This never stops a worker from taking builds
  ([`211f0b53`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/211f0b5311c855147e88f97d6ccca42dfbebc4cf),
  [`f7ad1272`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f7ad1272ca066551b21e3b268f19fbd109094eb4),
  [`d0bf20b1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d0bf20b166e7c5de85254ec190c65ca081832346),
  [`dd89ef78`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dd89ef78109426f6e860ba0b56be7d1968edd743)). New
  `rch convergence status [--worker <id>]` shows what rchd knows; `rch convergence dry-run <worker>` previews a repair
  without changing anything; `rch convergence repair <worker>` clears rchd's record for that worker and re-probes it.
  Repair changes nothing on the worker itself and refuses a disabled worker, one with a build running, or a path
  outside the configured roots
  ([`e4af9213`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e4af9213872eaecf0e8e30654ad6fdfb7519086a),
  [`2419d6b2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2419d6b259f9a5a480fdfe93182704bcbbd9d85b),
  [`b2bbd46e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b2bbd46e986d6aea19597f6ac7e867b69cc4ab19)).
- **Sockets, FIFOs and device nodes are not retrieved** (`bd-8o6e7`). One socket left by a test made a whole
  `--result-dir` undeliverable
  ([`80018ce8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/80018ce8261c7e959b267308965016db423b7d47)). A failed output
  delivery is now kept apart from the program's own exit: the build ends with status 102, its receipt carries the
  program's exit and the collection error, and retries and success history no longer confuse the two (`bd-eh0nw.7`,
  [`614e7159`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/614e7159bd26d2dcc06951d3d2244c5b00713c38)); `rch exec` also reports
  the measured admission, pipeline and transfer costs
  ([`4ec165c6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4ec165c60aed66933c24b90c787d748e3fc2ebec)).
- **Hooks:** a daemon run from a Cargo build directory no longer edits `~/.claude/settings.json` (`bd-znqyc`). Running
  rchd's tests could point the real hook at a debug binary; when that was cleaned up, the hook stopped working
  ([`230d4a7e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/230d4a7e0361159afb2fe589ed468d8a8a6dffba)). `rch-hook` is smaller
  and skips work for commands that are not builds (`bd-ejgqv`,
  [`444af809`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/444af80900953354a8b4b9817353234e5deb765c),
  [`c69abc6c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c69abc6cd80aab79db6ff7e3ab98ccacaff1f55f),
  [`08e34f5b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/08e34f5b2f1d7555ef966c58bdd2205177b1f371)).
- **Jobs and cancellation:** a job remembers which daemon admitted it (#172); `attach`, `cancel`, `recover` and `forget`
  go to that daemon even when the shell points at another
  ([`50ba8595`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/50ba8595a04aa68136922d8bbcf0543eaec7485e),
  [`a6dd7577`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a6dd7577570f998eaac1ed1e460e0b3723d6bd32)), and `recover` follows a
  job that moves while it is asking (`bd-9yenl`,
  [`8e8b3a47`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8e8b3a4750f7b5796c07a639723f839341719fc8)). Cancelling a running
  build reports a cancellation, not RCH-E330 (`bd-9upyh`,
  [`b8dc9479`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b8dc9479103bf7be6ae65584d61da63665ef8b40)). Cancelling on a worker
  with 0 bytes free no longer needs temporary files there, and an unconfirmed cancel says
  `cancel blocked: worker 0 bytes free` (`bd-fwc2h`,
  [`0b8b08d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0b8b08d3a9de13042c21c79e78a60a666a3cb98f)). Looking up one job
  reads its own journal without scanning the others, and numeric build IDs resolve in one scan (`bd-rqyhi`,
  [`52ca2815`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/52ca281587ce626cd0c6bad9f56fd2a661ea20c8),
  [`d2ff3ce4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d2ff3ce4c3ed59d802cdfb10ac409cf6db7ae1d6)). Output and journal
  locks are released when their owner finishes
  ([`603d0902`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/603d0902890e0e9f3d0cb8dca099f6747d432eca)).
- **Changed output:** `rch jobs --json` and its subcommands now use the standard response envelope. Scripts must read
  `.data.jobs` and `.data.status` instead of `.jobs` and `.status`
  ([`bf317b05`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bf317b057f630aafe98157eada9d1dc3f015f291)).
- **Worker disk:** mirrors kept only by a marker in the project's own source now expire like any other (`bd-zi8zr`); a
  marker placed on the worker, at the mirror's root or above it, still keeps the mirror
  ([`c1df2b6b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c1df2b6b8a3c6d7ea617f8f26303e71990e02bd7)). Cleanup takes its list
  of open files from the installed census reader where there is one, and refuses if that fails (`bd-2cdie`,
  [`c8085027`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c808502757ddbbccd4d61f1ec65f5726350e0d1d)). Retained source trees,
  including the staging base, are counted in batches
  ([`ff81d1df`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ff81d1df957eea31f86805eb12d1bb2ba547f2d6)), and SBH is told which
  staging trees rch actually removed (`bd-yr2cx`,
  [`77e04d14`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/77e04d14caf6a318bfaa0f0108f91b509f6065bf)). Garbage collection on
  Windows workers keeps completed scans when a later one fails and explains helper refusals (`bd-n9ffd`,
  [`866f1494`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/866f1494d19a6096aaa7975291f30db05f2343b6),
  [`cb13d27f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cb13d27fe4c5a8e5435eb9c87f58db093ae985cc)).
- **macOS dispatchers:** permission for external volumes sticks (`bd-646my`); the SSH guardian shared a file with the
  running daemon, so macOS saw the daemon under a changing name
  ([`ce3b2781`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ce3b27816fc023dd3192972ba4230c36990f6691)). The installer gives
  rchd a normal CPU share; without it, a busy Mac starved the daemon and healthy workers looked unreachable
  ([`60aa07ef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/60aa07efa742561aadb2b85d9aab9e8615ff4476)). `rch daemon restart`
  waits up to 30 s for launchd's answer instead of 5 s
  ([`c03644f6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c03644f6256f6a7bf62bf8b007ab882f94aeae0f)).
- **Daemon:** rchd's admission lease census runs in parallel and batches its cache updates (`bd-sqlbn`,
  [`cc2570eb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cc2570eb9c1091fbd897431aeb5dbcd961dea536)). Where rchd runs as a
  root system service, the daemon that `rch update` starts hands the socket to that service instead of keeping it
  ([`b4cba712`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b4cba712029e4731629eb93757b2f45a8289c618)).
- **Also:** a build command with its own `--capabilities` or `--help-json` argument, such as
  `cargo test -- --capabilities`, now runs instead of printing rch's discovery output
  ([`fc6b7795`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fc6b77959e58f167c2c848eb95a6bf91df03702e)). `rch status --json`
  (schema 1.3.0) gives each worker's last probe time and last successful probe time
  ([`85db8fd9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85db8fd9f0f9a12d25643cad5743bb4d352dde13)). `rch status` and
  readiness checks read free capacity and the daemon's admission barrier together, so an old "ready" result cannot hide
  a maintenance hold; `rch doctor --reliability --json` is now schema 1.2.0
  ([`77df70fc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/77df70fc3d57bd1b9278eb65639460e31defe230)). `rch diagnose` splits
  readiness by command, names the deciding blocker and replays the project's recent incident chain
  ([`62dbb980`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/62dbb980541a3de444923d8b83f6e84898c2b813)). Also new: daemon
  remediation metrics (`bd-vkjgg`), reliability metrics in `rch doctor --watch` (`bd-jmxrp`), TUI log scrolling and
  copy, load self-tests backed by the daemon (`bd-tx1bf`), and minisign verification in the installer (`bd-i8l1s`).
- **RABS (opt-in):** `rch doctor --fleet` checks, read-only, that the RABS schema and protocol versions of the client,
  the configured `rabsd` socket and each worker are compatible, with a per-peer deadline (`--fleet-timeout-ms`,
  default 3000) ([`b48d1066`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b48d10660c0a601eccc3a7963b237c2d9cdcc66b)).
  `rch rabs object verify <OBJECT_KEY>` checks one CAS object's copies within byte and replica bounds without changing
  them ([`517223c2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/517223c26db2eb8a5d30990e62d4390a1e30f7a1)), and the RABS mode,
  canary and rollback operator commands are dispatched through `rch`
  ([`523fb001`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/523fb001c1ea9e78e2be45ef7bf9b2fac2c24424)).

**Upgrade:** upgrade `rch-wkr` on every worker before or together with `rch` and `rchd`; the disk-monitor fix is in
`rch-wkr`. Remote `cargo test` and nextest runs now default to the admitted CPU slots; set
`compilation.remote_test_threads = "off"` to keep the previous behavior. Scripts reading `rch jobs --json` must read
the `.data` envelope. On macOS, existing installs keep their launchd job file: add `ProcessType` = `Interactive` and
reload it. macOS may ask once more for access to an external volume after the upgrade.

**Known issues:** Windows workers still refuse every build (`bd-wlkkr`). Listing jobs with `rch jobs` is slow on a
machine with tens of thousands of old failed jobs, because finished failed-exit journals are still kept (`bd-rqyhi`).

Scope window: `v2.1.43..v2.1.44`.

## 2.1.43 — 2026-12-11

This release finishes the Mac worker fix that 2.1.42 started and ships the lightweight hook frontend, `rch-hook`, as a
fourth binary. The dispatcher's own shell-side group census rejected a `?` process state, so a Mac worker with one
lingering exiting process could never confirm that a build or recovery probe completed; mac-mini-old sat in a recovery
bypass for two days because of one such process. Release archives now also use the workspace's split build profiles.

- **Mac workers confirm completion with a `?` process on the host** (`bd-p8how`). The dispatcher's Darwin census
  (`rch_group_state` in the shell protocol) accepts `?` as a state, and the supervisor re-observes a setup child whose
  first libproc read races its `setsid()` instead of treating that as fatal; cleanup still requires a bound birth. On
  mac-mini-old the exact recovery probe went from 0/3 to 20/20. With 2.1.42's `rch-wkr` fixes (`bd-73pj1`, `bd-jp071`)
  this covers the known Mac worker failures
  ([`39c076bf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39c076bf7c6a79415f545f46b70cfca1991a2f89)).
- **Lightweight hook frontend `rch-hook`.** Every intercepted shell command used to load the full CLI. `rch-hook` is a
  small synchronous PreToolUse executable with bounded stdin and fail-open panic containment that shares the CLI's
  classifier, project configuration, configured job rules and strict remote policy; build commands still rewrite to
  `rch exec`. Hook configuration prefers an executable `rch-hook` beside `rch`; without one, `rch` keeps serving the
  hook. The installer and `rch update` install, back up, roll back and version-check it with the other binaries
  ([`59ccd2ee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/59ccd2ee05ad44e4d83332d553b77ca314ca7b4e),
  [`78d248c3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/78d248c3b734539492a039937fd53210bf9d49c9)).
- **Release archives carry four binaries built with split profiles.** `rch-vX.Y.Z-<triple>.tar.gz` now contains `rch`,
  `rch-hook`, `rchd` and `rch-wkr`. `rch` and `rch-hook` use `wrapper-release` (size-optimized, panic unwinding, built
  in separate Cargo invocations so the CLI's features stay out of the frontend); `rchd` and `rch-wkr` use
  `daemon-release` (opt-level 3, thin LTO, panic unwinding, symbols retained for crash reports). Earlier archives built
  all three binaries with `release` (`panic = "abort"`, stripped)
  ([`609db9c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/609db9c9f1562cbe384f51dec63e0d0adb0592c1)).
- **Admission metrics:** every `admission_total` outcome and the queue remediation metrics are wired (`bd-vw8ld`,
  [`77dd6df3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/77dd6df390dc53c4949f2d6441f1d2671e012cf0)).
- **CLI:** operator hints and error remediations name commands that exist (`bd-89ta0`,
  [`baaaf8b9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/baaaf8b93181e5cb249705b9f7d9b1513324fe2b),
  [`96dcceff`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/96dcceff984c2da1821e6262156f18f7cf03d2de));
  a failed config-cache rename no longer leaves a temp file
  ([`e04b7bf4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e04b7bf46cffb412ad2a99291468ff618d935cd6));
  the capabilities document lists Go, Nix and Zig
  ([`7f413726`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7f413726c9b8b2fe998688c18aae6441217b4609));
  `rch update` reads an interactive confirmation and still honors `--yes`
  ([`5ff9742a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5ff9742a1b2b2fb75788815f068f1389d3638601)).
- **RABS:** native links bind executable lookup routes and the compiler-selected linker/collect2 route
  ([`ac304748`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ac304748af8befab5b5f3c2b05ddacb95ca4d484),
  [`3f691efe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3f691efee83e885631a56750f72e4660d5eb2bf3)).
- **Tests:** fixtures pin journal modes under umask 002 and heal permission-locked fixtures from killed runs
  ([`658b4329`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/658b432940f4b0eee467af5ab60301e46e3216ad),
  [`6ca97ad9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6ca97ad900a07a0f4209754f286434a6df1aa686));
  test fixtures no longer carry production fleet addresses (`bd-n1h4k`,
  [`e76442c4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e76442c4a814a35139633b5a650fbfee94946874)).

**Upgrade:** upgrade `rch-wkr` on every worker before or together with `rch` and `rchd`. The Mac worker fix takes
effect when the dispatcher's `rch` and `rchd` are 2.1.43. To adopt `rch-hook`, install it beside `rch` (the 2.1.43
installer and `rch update` do this); an older `rch update` only knows three binaries, so use the current installer or
place the sibling once and run `rch hook install`, which upgrades ordinary legacy hook entries while preserving custom
arguments. The daemon's hook self-healing also upgrades legacy registrations once the sibling is present.

**Known issues:** Windows workers still refuse every build (`bd-wlkkr`). On busy dispatchers, worker selection can wait
0.2-2.4 s on a disk-capacity re-probe after build completions (`bd-yeb9u`; present since before 2.1.42).
mac-mini-max refuses builds until its `/data` is fixed (`bd-226ed`).

Scope window: `v2.1.42..v2.1.43`.

## 2.1.42 — 2026-12-11

`rch-wkr` failed disk-supervised builds on Mac workers in two ways. One process in the `?` state anywhere on the host
failed the guardian's process census before the payload started, and a build that did start failed after its payload
succeeded, because the guardian treated the scoped launch's own watchdog as a background writer it cannot stop on macOS.
This release fixes both in `rch-wkr`; two dispatcher-side fixes Mac workers also need are on `main` but not in this
release (see Known issues). It also stops worker selection from paying SSH round trips one by one, fixes a clean-overlay
delivery refusal under Cargo's new build-dir layout, and ships the GC, admission and status fixes that landed after
2.1.41 was gated.

(This section was corrected on `main` after the `v2.1.42` tag: the tagged text said Mac workers run disk-supervised
builds again, which needs the dispatcher-side fixes listed under Known issues as well.)

- **`rch-wkr` no longer fails Mac builds on a `?` process or on the launch watchdog** (`bd-73pj1`, `bd-jp071`).
  - macOS `ps` prints `?` as the first state character for a process that is still forking or already exiting (`?E`).
    Both Darwin process censuses, the disk guardian's and source control's, rejected the whole census on such a line,
    so one such process anywhere on a Mac worker failed every disk-supervised build with `monitor_unavailable`
    (exit 120) before it started. `?` is now a valid state, and such a process still holds its build group open
    ([`aaebc8f2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aaebc8f215857215c1865ead350b82b8b4b6a582)).
  - After the payload exits, the guardian stops every other live member of the build's process group. macOS has no
    race-free way to stop one process, so the scoped launch's lifecycle watchdog made every successful build end as
    `monitor_unavailable` (exit 137). Launcher scaffolding that existed before the workload started is no longer
    treated as a writer; a real background writer the workload leaves behind is still refused. Linux is unchanged
    ([`88c03e75`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/88c03e759a520fd0568edbc8071e6cc8ce75dc3a)).
  - Measured on mac-studio: the census repro went from 4/4 refused to 4/4 passing, and the scoped-launch repro from
    3/3 refused to 5/5 passing, while a planted appending writer was still refused 3/3.
- **Worker selection stops paying SSH round trips one by one** (`bd-vw8ld`, `bd-i4koc`).
  - Every 30 s heartbeat discarded the cached toolchain verdicts, so selections re-ran pooled-SSH toolchain checks.
    Verdicts now survive a heartbeat whose rustc/rustup inventory is unchanged
    ([`eab54d90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eab54d9069fb7fa17e19772f756d72c54dc35a6f)).
  - Checks that are still cold (first use of a toolchain or target, the 600 s verdict lifetime) now run concurrently
    for every candidate, so a selection costs its slowest round trip instead of their sum. One selection with 8 cold
    probes had taken 4.1 s
    ([`832c77d9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/832c77d95dfff446ec71962f00150de91715e1eb)).
- **Clean-overlay builds deliver under Cargo's new build-dir layout** (`bd-8hb65`). A dependency's `rlib` in the target
  root's `build/<pkg>/<hash>/out/` cache counted as a required output that retrieval deliberately never returns, so a
  successful `--clean-overlay` build failed with RCH-E309 (exit 102). Such dependency intermediates are now treated
  like the separate build-dir intermediates the contract already skipped; on hz4 the same command went from E309 to
  exit 0 with its artifacts delivered
  ([`a579d9a2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a579d9a272b75a2e9fb606db7ababf826720d62c)).
- **Exact build IDs and admission state in status** (`bd-7hk0a`). The daemon and `rch status --json` carry active
  build IDs as exact decimal text (`id_text`), so a JavaScript consumer such as the fleet dashboard cannot round a
  cancellation target. Closed admission, build-disk versus `/tmp` provenance, remediation, administrative disables and
  topology diagnostics now reach the dashboard
  ([`f416f375`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f416f3755baf3e3303ccd7050d6d5efdbdcd2622)).
- **GC root inventories are no longer cut short** (`bd-a7lp5`). Root lists stream through the recovery reserve and the
  SSH transport instead of an expanded command line that hit "Argument list too long"
  ([`69490b2e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/69490b2e4c0670b70b0d637e8baf3ef835d3b41b)),
  and a full 1,024-root worker inventory is no longer discarded when configured roots are present
  ([`a3badacd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a3badacd2d88a44fa9b87c1c5b19b92856a794e0)).
- **Admission:** busy undersized workers queue for degraded admission instead of refusing when every worker is smaller
  than the estimate and currently full (`bd-7lyue`,
  [`9e1b8689`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9e1b8689026f201084ba4ecec8f9fca3acd5f9a0)),
  and non-owning admission previews fit default job estimates the way execution does (`bd-2xq3a`,
  [`470d8688`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/470d8688712af8ff1a5fd0ded6cd07e837c844b9)).
- **Other fixes:** the Cargo shim resolves symlinked managed wrappers
  ([`167b0b80`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/167b0b801acff3700028af1546d9875d3606dfc7));
  fleet verify rejects a deploy whose new `rch-wkr` is shadowed by an older `/usr/local/bin/rch-wkr`
  ([`e87e6a10`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e87e6a108f491228f763c980436aa37110e69a52));
  Windows cache inventory runs through a native `rch-wkr` helper (`bd-n9ffd`,
  [`44e79d6b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/44e79d6b073d79afbede4a37a4e5c1a55e3a0b19)).
- **Release process:** `scripts/release_target_gate.sh` builds `rch`, `rchd` and `rch-wkr` for all three release
  targets at the exact commit before it is tagged (`bd-kvki4`,
  [`7d22042c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7d22042c64fdfc621c0d99f91ebeb6b634af6771)).

**Upgrade:** as before, upgrade `rch-wkr` on every worker before or together with `rch` and `rchd`. The Mac worker
fixes take effect when the Mac worker runs the 2.1.42 `rch-wkr`, the selection fixes when the dispatcher's `rchd` is
2.1.42, and the delivery and status fixes when the client is 2.1.42. On non-root workers, rebuild the optional setcap
census reader from this release.

**Known issues:**
- Mac workers need two more fixes that are on `main` but not in this release
  ([`39c076bf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39c076bf7c6a79415f545f46b70cfca1991a2f89)):
  the dispatcher's shell-side group census (`rch_group_state`) also rejects a `?` state, and the supervisor's first
  observation of its setup child can race the child's `setsid()`. Until a release carries them, a Mac worker with a
  lingering `?` process still cannot confirm that a build or probe completed (mac-mini-old: 0/3 probes before both
  fixes, 20/20 after).
- No Darwin worker is currently admissible in this fleet (mac-mini-old is at critical disk pressure; mac-mini-max's
  `/data` dangles, `bd-226ed`), so the `rch-wkr` Mac fixes are proven against mac-studio's own processes, not yet by a
  fleet build.
- Windows workers still refuse every build (`bd-wlkkr`).

Scope window: `v2.1.41..v2.1.42`.

## 2.1.41 — 2026-12-10

2.1.40 made disk GC discovery fail closed: one directory the GC login could not list or enter aborted the whole walk
with `RCH_GC_DISCOVERY_INCOMPLETE`. Root can enter everything, but on non-root workers (hz2, hz3, hz4, ovh-a, ts1 and
trj in this fleet) every `rch gc` and every periodic `rchd` stale-target sweep since the 2.1.40 roll removed nothing,
so their disks filled until the dispatcher refused builds on them for disk headroom. This release fixes that and three
other problems: a dispatcher with a long job-lease history could not finish a drained restart, a reboot could make a
worker refuse its own recovery reserve, and the GC claims census refused while a busy process reused descriptor numbers.

- **GC reclaims disk on non-root workers again** (`bd-8wgjb`). With GNU `find`, the three discovery walks now skip a
  directory the GC login can neither list nor search, since nothing under it could be measured or removed by that
  login anyway; an unlistable scan root, any other `find` failure and BSD `find` (macOS workers) still abort the run
  ([`b921de80`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b921de8000286f2ece8dc5dc41f29a42700b99c6),
  [`53c7b5ef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/53c7b5efdceef141cdcf9a049bf2136b8ca714b3)).
  The walks are generated by the dispatcher, so this takes effect once its `rch` and `rchd` are 2.1.41.
- **Drained restarts finish on a dispatcher with a long lease history** (`bd-rjxo0`). Every poll of
  `rch daemon restart --drain` reread every client lease journal; with about 56,000 journals that took 22-36 s against a
  3 s bound, so the drain stayed at "quiescence is unknown" and only `--force` restarted `rchd`. `rchd` now keeps the
  verdicts of settled journals whose bytes cannot change and rereads only new and live ones, and lease maintenance
  removes up to 1,024 orphaned empty recovery-lock files per pass
  ([`614db45d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/614db45db3ce610bcb4c433a21ada05cf92e9cd8)).
- **A reboot no longer makes a worker refuse its own recovery reserve** (`bd-pz6t4`). The reserve header records the
  filesystem's device number, which macOS and some Linux filesystems (btrfs subvolumes) renumber at mount, so after
  such a reboot `rch-wkr` refused the reserve with `reserve header identity mismatch` and dispatchers stopped using the
  worker. A header that differs only by one uniform device number, with every inode, the uid and the capacity
  unchanged, is now accepted; any other difference is still refused
  ([`a9ca5fb5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a9ca5fb586e49a34342ee7b6ac54aa369dd31fcf)).
- **The GC claims census no longer refuses when a descriptor number is reused** (`bd-vajtd`). When a process closed a
  descriptor and reopened its number between the census's `readlink` and `lstat`, the census rescanned the whole
  process; on a busy many-threaded process every rescan met another reuse, so the census refused with
  `/proc/<pid>: No such file or directory` and retired no abandoned GC claims. Such a descriptor is now read again, up
  to 8 times, and one that never settles still refuses
  ([`5022e498`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5022e4985c3c9e3779234b1cf68cc1ee15247430)).

**Upgrade:** as with 2.1.40, upgrade `rch-wkr` on every worker before or together with `rch` and `rchd`. The reserve
and census fixes take effect when the worker runs the 2.1.41 `rch-wkr`; on non-root workers the optional setcap census
reader (`/usr/local/libexec/rch/gc-proc-references-v1`) must also be rebuilt from this release. The running daemon
performs the drain, so a 2.1.40 `rchd` with a large lease directory still needs one `--force` restart to reach 2.1.41.

**Known issue:** `bd-vajtd` stays open: a non-root Linux worker without the census reader still keeps its abandoned GC
claims.

Scope window: `v2.1.40..v2.1.41`.

## 2.1.40 — 2026-12-09

`v2.1.38` and `v2.1.39` were tagged but never released. `v2.1.38`, at
[`53ac9629`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/53ac96296cc84551e3c5c4d6230338349867f897),
could not be released because `rch-wkr` did not build for macOS. `v2.1.39`, at
[`939d9692`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/939d9692391e9ae9f839198effdfa4c6bcba965f),
was stopped by its release canary, which found that a pinned `rch exec --job` was sized wrongly and refused, and that
in a mixed-version fleet a worker running an older dispatcher's build refused every new build. 2.1.40 is the release:
2.1.39 plus the fixes listed under "Fixed before release". No 2.1.38 or 2.1.39 binaries were published, so this section
describes everything since 2.1.36 as 2.1.40.

The first release cut from main since 2.1.36 (2026-11-05), about 700 commits later. 2.1.37 (2026-11-20) was a one-fix
release cut from the `v2.1.36` tag on a side branch, so nearly everything below reaches the fleet for the first time.
2.1.37's one fix is included: a job script that runs Cargo is admitted again (`bd-ea631`). 2.1.37 shipped it as
`d9a5702f`, a cherry-pick of
[`23b85fd8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/23b85fd88711ace3dff9a5857a5c084e0af1f679),
which is on main, and main adds two later fixes to the same Cargo cache-scope parsing
([`e61ec72f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e61ec72f10177b1cd570d5a59ebdf51c997557f7),
[`d17cfab7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d17cfab73773ca528a6f414179ba3bb42a097751)).

The change operators will notice first moves worker-side control code out of embedded shell and Python programs into
`rch-wkr` subcommands, which is why the upgrade order below matters. The release also continues the work of 2.1.35 and
2.1.36 on letting a shared fleet recover by itself from full disks, dead wrappers, leaked SSH masters and stale project
mirrors. It stops remote builds from reusing a stale binary after an edit, makes `rch` exit codes and `rchd` metrics
report what happened, and returns complete outputs for more build families (Go, C/C++, direct `rustc`). About 260 of
the commits are RABS work, which stays opt-in.

**Upgrade order (required): upgrade `rch-wkr` on every worker before, or together with, `rch` and `rchd` on the
dispatchers.** The 2.1.40 client and daemon run cancellation, scoped launches, control capture, source custody, staging
cleanup and disk supervision through new `rch-wkr` subcommands (`scoped-launch`, `control-capture`, `control-clock`,
`source-control`, `source-pair`, `source-upload`, `source-settlement`, `staging-gc`, `disk-supervise` and others). No
earlier `rch-wkr` has them, and an old or missing worker binary is refused; there is no fallback to the old embedded
programs
([`77236f1a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/77236f1ada1a752da0ec6babedc8031d0beab033),
[`6b216f08`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6b216f0843fb72a7c2cd1afd6f87527ca023e455),
[`bbba6200`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bbba6200f3bdfe874fd803bf111bdb39ec7a1acd),
[`503e154b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/503e154bc68491813046f6bcd9c6af32f3e80ff9),
[`37b1eb09`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/37b1eb096ee4ebb459853490529d92387e581cd1),
[`83f082f6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83f082f6642295be91db428ca09f060ee4abc1d0)).
Against a 2.1.37 `rch-wkr`:

- a tracked `rch exec` job exits 255 with `RCH_SCOPED_COMPLETION_UNCONFIRMED` (`bd-xh2i1`);
- other worker scripts fail with `unrecognized subcommand 'scoped-launch'` or `'staging-gc'` (`bd-dsdo9`);
- a 2.1.40 `rchd` keeps abandoned reservations it cannot prove released. Cancellation now accepts a missing process
  record only with proof from `rch-wkr scoped-launch path-absent`
  ([`f630b1a5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f630b1a5ae32342e353bd50354067067d535ad51)),
  which 2.1.37 lacks, so the build and its reservations stay held for retry until the worker runs the 2.1.40
  `rch-wkr`.

**Replace every copy of `rch-wkr` on a worker.** Scripts run the first of `RCH_WKR_BIN`, `/usr/local/bin/rch-wkr` and
`~/.local/bin/rch-wkr` (or `rch-wkr.exe`) that exists, where `~` is the home of the user the dispatcher logs in as.
`rch fleet deploy` and `install.sh` write only `~/.local/bin/rch-wkr`, so on a host that also has
`/usr/local/bin/rch-wkr`, the old copy there keeps running after a deploy that reports success. Replace that copy as
well, then check the version of the copy the scripts will pick
([`bbba6200`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bbba6200f3bdfe874fd803bf111bdb39ec7a1acd)).

### Operational changes

- **Exit codes match the outcome** (`bd-4zldt`, `bd-evw3j`, `bd-tx1bf`). `rch daemon status` exits 1 when no daemon is
  running; 2.1.37 exited 0, so `rch daemon status || rch daemon start` never started one. `rch daemon reload` exits 1
  unless the daemon confirms the reload. In `--json` mode both report `RCH-E502` (no socket) or `RCH-E500` (a socket
  nothing answers on). `rch capabilities --json` now lists the codes rch exits with: 0, 1 and 2, and for `rch exec` 101
  (the command's own failure, passed through), 102 (artifacts never came back, `RCH-E309`; re-running is the recovery)
  and 103 (remote execution required but refused). 2.1.37 listed 100 as "network or SSH failure" and 101 as "worker
  error"; rch never exited with either meaning
  ([`3ce6f119`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3ce6f119580097bcad696e117fbccb1fa5712e9e),
  [`4979200e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4979200e04d91c63d6eee8494e42565315acac8e),
  [`715e36a5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/715e36a52cc618de30b30c079bd4610384051984)).
- **Source uploads compare bytes, and the worker stamps the files they rewrite** (`bd-4ct7g`, `bd-x6v60`). `rsync -a`
  copied the dispatcher's mtime onto every rewritten file, so an edit saved while an earlier remote build was compiling
  arrived older than that build's dep-info, and the next build reused the stale binary: tests ran old code. Every source
  upload now passes `--checksum --no-times`. The cost is a checksum read of the selected tree at both ends; for this
  repository (77 MB, 2,155 files) that took an upload from 0.08 s to about 0.13 s on a worker, and from 0.10 s to 0.15 s
  (0.62 s cold) on a Mac dispatcher. A `touch` that leaves the bytes unchanged no longer forces a remote rebuild
  ([`327ebde9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/327ebde933d6d5beb2344a27f2e8f0741310e4b6),
  [`3076f4bf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3076f4bfd0115954779362e1da67bb7ba25c3270)).
- **Windows workers need GNU `tar`, `sha256sum` and `xargs`** (`bd-cq4h0`). A Windows upload streamed the whole tree
  with dispatcher mtimes, the same stale-binary race. Now the dispatcher hashes the selected files, the worker reports
  its digests in one shell (`sha256sum --binary --zero` behind one `xargs`), and only missing or changed files are sent
  and unpacked with `tar -m`. An upload with no changes sends nothing. All three tools ship in Git for Windows'
  `usr/bin`; their presence was checked on one Windows worker, and the upload itself was tested with real tools on Linux
  ([`4ebd0e55`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4ebd0e554b42400b158337b0c862d141fca0abbd)).
  Two more Windows fixes: the health probe creates a missing `/var/tmp` (Git for Windows ships none, and every probe of
  one Windows worker failed with `RCH_SOURCE_REGISTRY_UNWRITABLE` for four days), and the daemon's periodic sweep and
  manual cleanup no longer run POSIX garbage collection on Windows workers (`bd-n9ffd`)
  ([`550591aa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/550591aae3b32def641764143107b4da3e72e377),
  [`152cf563`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/152cf563699bda185e273c66f44fd40259f5470c),
  [`23ddc1b6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/23ddc1b6f8db6c32be2851c7793a8131ad7c97b3)).
- **Cache cleanup starts before a worker refuses ordinary tests** (`bd-j49mw`). In 2.1.37 cleanup started only below
  10 GiB free, while disk admission refused a cold `cargo test` below about 40 GiB, so a worker in between refused test
  jobs and nothing reclaimed space until the hourly sweep. The 60-second pressure pass now runs age-only cleanup once
  free build disk falls to that admission level: 40 GiB with defaults (`[selection] min_free_gb` 10 plus a 30 GiB cold
  growth budget), or the disk-warning floor or `[cache_cleanup] min_free_gb` if either is higher. What cleanup may
  remove is unchanged: idle caches older than `max_cache_age_hours`; younger caches still go only below
  `[cache_cleanup] min_free_gb`, and source directories are never touched
  ([`2a993aa8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2a993aa8f31428fcab54075b6e16d917273a7aeb),
  [`7733943c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7733943cf532679e17d554e9c6ac4380c0dd2cff)).
- **Disk-warning thresholds are configurable** (#136). `[selection] disk_warning_free_ratio` and
  `disk_warning_ratio_cap_gb` (defaults: 12%, uncapped, as before) reload with the configuration. The disk-warning
  thresholds come only from `[selection]`, not from `warning_avail_pct`
  ([`ec39d023`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ec39d02386f3b934dd411edb8a8ac7658249aa39),
  [`a0bf502f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0bf502febf26cd070781a374eba276d632226e3)).
- **Swap residue alone no longer makes a worker memory-critical** (`bd-g7r56`). The swap-occupancy penalty is dropped
  when every memory PSI window is below 1% and at least 16 GiB is available. ts1, with 33 of 72 GiB swap resident and
  nothing paging, was refused as critical (score 92) with 36-53 GB available; at 36 GiB available it now scores 83 on
  RAM alone. A stall of 1% or more in any window, a malformed PSI sample, or less than 16 GiB available keeps the
  penalty
  ([`1561ed63`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1561ed63630259254ff9f27e0bf599c0646e5979),
  [`9b9fd7d1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9b9fd7d1bb984735650130d50a4555de1135e40f)).
- **One setting scales every control timeout** (#132). `[timeouts] scale` (or `RCH_TIMING_SCALE`, 1.0 to 10.0)
  multiplies SSH, probe, telemetry, cancellation and worker-control budgets, and fixed retry counts became elapsed-time
  budgets. Workload time limits are not scaled. `rchd` reads the setting at startup, so restart it after a change
  ([`1f80f964`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1f80f9643071d8593ec9116143d17a71dc60c298),
  [`3c2db53a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3c2db53ac93805f45a2a09d63f7dcde88acc8b38)).
- **A queued batch build waits as long as it asked** (#159). A requested wait such as a 1500-second response timeout
  was cut off at the daemon's 300-second cap. Explicit batch waits are now honored up to 24 hours
  ([`b136322a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b136322ac9a0397836df865a47bd5614b0736629)).
- **Cargo shim version 12: reinstall the shims** (`rch shim status` flags older ones). A build-like `cargo` run where
  neither the directory nor any ancestor has a `Cargo.toml` now runs the real cargo locally. Before, it reserved a
  worker and failed 30-90 s later with a retryable `RCH-E415` (`bd-y6jtw`). Single-file Cargo scripts (#145, including
  the `-m` spellings), `cargo clippy --fix` and `cargo doc --open` also stay local
  ([`e83974d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e83974d34eab5e9916b677fed107e1ea06c96448),
  [`e8dc7f90`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e8dc7f9097b2895726159a2213dc3254140d7e72),
  [`e4995deb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e4995deb77931c1fe06e2e87be87feebaa55ebae),
  [`7982e2d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7982e2d3391606172b936ae5ff2a5f8aecf3c050)).
- **Non-root Linux workers need an optional reader to retire abandoned GC claims** (`bd-vajtd`, still open). The GC
  claims census now requires complete process and handle evidence before it retires anything. A non-root worker cannot
  read other users' `/proc/<pid>/fd`, so unless the single-purpose setcap reader is installed at
  `/usr/local/libexec/rch/gc-proc-references-v1` (build and install steps are in `docs/runbooks/worker-recovery.md`),
  its abandoned claims stay held. Nothing is deleted on incomplete evidence. Process churn during the census no longer
  makes it refuse
  ([`fb84eaf2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fb84eaf28b320f61129330fc5b4eed8da81cfcc9),
  [`da05bec8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/da05bec8f39b33d5713cf3fbb3b51eaf1916aa22),
  [`efe1a5fd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/efe1a5fd3ada69295e285c54d71b6043fdd4620e),
  [`65c9ea8e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/65c9ea8e7367fc3d75a006ec83df71ad5672015f),
  [`52336fe9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/52336fe9afdb723fb226311ea264938e76aff0d4)).
- **Metrics report real values; re-import the dashboard** (`bd-ejd3e`, `bd-50j5k`, `bd-feaao`, `bd-bjk4l`,
  `bd-yh7eh`). rchd registered 13 Prometheus families it never recorded: a daemon up for 20 hours exported uptime 0.
  It now records build and transfer durations, circuit failures, trips and recoveries, uptime, active connections,
  transfer bytes and files by direction, and the real classification latency (2.1.37 recorded only zeros). The
  classification-tier families are removed. `docs/observability/grafana-dashboard.json` and `prometheus-alerts.yaml`
  changed to match, and an alert that could never fire is gone
  ([`40c88d44`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/40c88d44b8fb2103abe384a66ab4fde926d7271c),
  [`b9147b6f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b9147b6f4febb440e67a9e0c75e74473cd05fc88),
  [`17477785`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/174777858c1b492b66e2fdbf5f841ed625f6fe6e)).
- **`daemon.toml` `log_level` is honored** (`bd-bnuko`), as the base level under `RCH_LOG_LEVEL`, `--verbose` and
  `RUST_LOG`. `daemon.toml` `socket_path` and `max_jobs_per_slot` are still not read, and the docs now say so
  ([`c7a2515e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7a2515e47b477f01ff56db325cb21cc62d76fa2)).
- **Signal handling on workers.** SIGBUS is no longer treated as a CPU-capability fault; only SIGILL is. A SIGILL no
  longer persists an administrative disable that kept the worker out of the recovery loop: the worker returns after a
  fresh compile-and-run probe (`rch-wkr runtime-probe`), the usual two recovery passes and a canary
  ([`6387e40d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6387e40d74fb5130a9e789b9184037af761e8a8f),
  [`97e2c90d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/97e2c90db839b69e022f6c5799c0d42159ded4c1)).

### New commands and options

- `rch jobs forget <build-id>` drops a phantom build whose wrapper died on a worker that can no longer answer, so
  `rch daemon restart --drain` and the nightly update restart stop waiting on it. It is refused while the wrapper runs
  and before 15 minutes of silence, needs 24 hours of silence when the worker cannot confirm, never penalizes the
  worker, and records exit 130 with reason `phantom_build_forgotten`
  ([`03321f02`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/03321f025cf60bba0d3249156bf710bbe24a2c5b)).
- `rch workers disable --for DURATION` sets a timed disable that survives restart; expiry still needs fresh probes and
  a canary. Administrative holds and their reasons and ages show in daemon status, worker inventory and probes
  ([`5cb0b97e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5cb0b97eb2c99e8c1d69a31b0db1f177c1cf8f5a),
  [`e36f4c16`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e36f4c16946cb05ba4a30ddd7f547b2be0dec42e)).
- `rch footprints show|forget PROJECT [COMMAND]` inspects or resets learned disk footprints through the running daemon
  (`bd-xezm9`)
  ([`0a150b53`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0a150b538edc4a9fa2c97e699727895e00968a10)).
- `rch exec --sync-only -- <build command>` prepares and uploads the exact source closure without running the command
  ([`9c2f87be`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9c2f87be38b35a496ad09f30842888806916606e)).
- `rch exec --job --result-dest ROOT` publishes declared results into a caller-owned directory.
  `--fresh-result-dirs` (Linux workers) moves a job's previous outputs aside on the worker and runs it in empty result
  directories. Opt-in `[jobs] rules` (off by default) let the hook rewrite matching gate commands to `rch exec --job`
  ([`fdc66260`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fdc66260d0fad82b3b6410969833dc5ea37472ca),
  [`f50bdb1b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f50bdb1bca7a4b907fc660d385ca422c201bcb32),
  [`5fdf9e87`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5fdf9e873599ddd9e9b14052aa2240180ff02af7),
  [`cc97d498`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cc97d498c298606045bb5cf130ad6befbac59953)).
- `rch advise` prices crate-architecture advice by measured compiler time from Cargo `--timings` reports
  ([`9d7ab758`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9d7ab7582e80ccb979446e7129fe3fc61c352143)).
- `cargo_retrieval_exclude_dirs` (#148) names target-relative directories to leave on the worker; a collision with a
  required output is refused rather than publishing an incomplete build
  ([`046b4a95`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/046b4a95a9d3a0138d8e10b74c7a0ca34c0d90ad),
  [`d60b83f9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d60b83f9d240553c85b67595e219c8c5e28a49d8)).
- `rch cache status` scans workers concurrently, with `--worker-timeout` (default 900 s), and keeps partial results
  ([`597e7c76`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/597e7c7673320ac7d009f4441fe8ce80d4a73384)).
- With a positive `ssh_control_persist_secs` and daemon connection pooling, a dispatch borrows the daemon's warm SSH
  master instead of opening its own
  ([`c3c34f69`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c3c34f690a467f700f678124557347985d873efa)).
- An optional per-worker `remote_base` gives isolated jobs their own staging root, and admission checks that
  filesystem's free space
  ([`8c717e54`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8c717e548d70af121814d02074905661694fa7d7),
  [`3de1c974`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3de1c9749e0d937514c5c5fe04d7235309882b1e)).
- `rch workers setup` and `rch workers sync-toolchain` install the targets a project's `rust-toolchain` file declares
  ([`c2aa5b04`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c2aa5b04d32799b998e44fe003d57b714c16626a)).

### Recovery and cleanup

These address problems seen on the fleet since the 2.1.36 rollout. None of the fixes has run on the fleet yet.

- **A full worker can be cancelled** (`bd-fwc2h`). Cancellation and source settlement no longer write temporary files,
  and a private 64 MiB reserve on the source-registry filesystem lets them finish after a build has filled the disk
  ([`864e3ff5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/864e3ff5da398a9dccc155f7f90e662bebb13084),
  [`11792b82`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/11792b82adbb92836682ce83d48b7c894430ceae),
  [`8076a5be`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8076a5be4a18c57f85747ede58f1a35e5f3d65c4),
  [`62d085da`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/62d085da3b134b8ec9de935a5936538bbbac6070),
  [`a7108c2b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a7108c2b48f33ab26db7d6061efb04e380c3ca4b)).
- **SSH ControlMasters no longer outlive their owner** (`bd-wqr0x`). Each master gets a guardian that reaps it when its
  owner disappears, and masters left by older daemons are drained after a restart
  ([`bbb2cf76`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bbb2cf76cf6f75385753ec201bd285d3bbd62af5),
  [`8a352f8e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8a352f8e4b43d5fd5eb80e4d882792111b056869),
  [`36bf8394`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/36bf839447a49fd8aecee9baaf793c078940e51d)).
- **Old project mirrors are found and collected** (`bd-t0gc7`). `rch gc`, `rch cache status` and the daemon's periodic
  reaper read the project roots recorded on each worker, including ones outside the configured scan bases
  ([`02d11e3c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/02d11e3c83d8d798c058369cedcaa03ed7a82ee5),
  [`2ee0d25e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ee0d25e06b385e5bcfcd9c1af1451bcd56c5f42),
  [`17427511`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/174275113396874866eee1c143257a24ab82b37b)).
- **Finished job leases are reaped** (`bd-q4403`). rchd reaps released client evidence every minute, including
  successful `rch exec --job` runs without a result directory, which were 10% of one dispatcher's successful journals.
  Failed-exit leases are still kept (`bd-rqyhi`)
  ([`2b7458e1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2b7458e11a03fbe46dd17e56af52c8eb7781c7ed),
  [`ace1694b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ace1694b446a66452f2f924d9ab721e170852b01),
  [`1203f7d6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1203f7d69086dc0af95417e62d8223b411af95f2)).
- **Dead wrappers settle promptly.** A wrapper proven to have exited no longer waits out the 15-minute silence policy,
  and abandoned pre-admission journals settle by themselves
  ([`9183fbd7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9183fbd7f9e6f0f156fcefa1145dcc2f15570f65),
  [`b7416835`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b7416835e735200d65cbcbfe8ced869fa7a1e5ca),
  [`3ab60593`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3ab6059356d442b444e979b6ac75aeeb4deead0e),
  [`4ab7bd20`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4ab7bd2019aa05913d9449ac74a81467d833041f)).
- **A completed payload keeps its exit status** when its process-group leader exits before the supervisor looks;
  before, the result became 137
  ([`12940b1a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/12940b1ae48c517c5f0782a36fd3e7d8ceabb1d2)).
- **Recovered workers rejoin on time** (#152). A healthy worker is confirmed on the configured cadence instead of after
  up to another 15 minutes of failure backoff, recovery scans keep moving past stalled peers, and the status view names
  the quarantine when a bypassed worker reads DOWN
  ([`ff4fc637`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ff4fc6375dda68cfb71083dc06751eab6100d02d),
  [`3aef2366`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3aef2366fab5b577cffbba78f6eddec5c31ffe93),
  [`0b8c9749`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0b8c97497e130c0b27d69eb5534a067b389bcfdc)).
- **One stuck cancellation is one reliability incident**, not one per retry, so it can no longer degrade its worker
  indefinitely (`bd-styed`)
  ([`0aa72c32`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0aa72c32f024df09461370afb49fa122d1e0aa73),
  [`a4ea6bea`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a4ea6bea86fb8d61b9cbf899d46ad755c009d302)).
- **Learned cold footprints stop ratcheting** (`bd-xezm9`). One stale 81 GiB pool-total sample had budgeted every job
  of one project at 102 GiB for 30 days. Estimates are now attributed to the exact command, and the old mixed estimates
  are retired
  ([`9db49267`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9db492679793fb95fda284635f8ae565b6df6201),
  [`799223e8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/799223e8c913ac27aa9e1c788d7a119df81732f0),
  [`76826803`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/76826803b2fda7ab1718e01851ebc27ecae12cd6)).
- **Remote tests no longer die on unreadable files.** A permission-denied descendant aborted the output scan and killed
  the test. Job lease journals also stay private under the fleet's default umask 002 (`bd-t19ig`)
  ([`ea889c2d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ea889c2dd2bd648d1d572a439e61c1d9611ac94c),
  [`b31e8832`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b31e883273e197a782ad2b2e92ce6e479607f836)).

### Fixed before release

The release gate, the first release build and the release canary found these problems before anything was published.
Most are in code that is new since 2.1.37; the deadline gap is also in 2.1.37. All of them are fixed here.

- **Publications work under umask 002** (`bd-03vwh`). 2.1.40 writes each publication journal next to its job lease and
  refuses a directory that group or others can write
  ([`aa4fa6d8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aa4fa6d8590f4ff62213642ce74e7d5477c6d085)).
  The lease directory was created with the caller's umask, so under the fleet's default umask 002
  `~/.local/state/rch/job-leases` is 0775, and every publication from such a dispatcher would have failed after the
  remote build with "unsafe publication journal directory". Recovery would have failed the same way. rch now clears
  group and other write on that directory when the current user owns it; a directory owned by another user is left
  alone and still refused
  ([`ced0c25e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ced0c25e071425d0c1ccd6c867634ab5e5c3ceac)).
- **Openers of the recovery reserve no longer refuse each other** (`bd-ntjj7`). Every admission, readiness probe and GC
  run that opened the reserve
  ([`62d085da`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/62d085da3b134b8ec9de935a5936538bbbac6070))
  held an exclusive lock until it had read the header, even when the reserve already existed, so two of them could
  refuse each other with `RCH_RECOVERY_RESERVE_UNSAFE ... reserve initialization busy` (exit 74). On one worker, 15 of
  80 concurrent admissions of disjoint closures were refused. Openers of an existing reserve now share that lock, and
  only creating or repairing the file takes it exclusively. A reserve whose first setup was interrupted (a crash,
  `EFBIG` or `ENOSPC` before both header slots were written) used to be refused by every later opener; the next opener
  now repairs it in place and prints `RCH_RECOVERY_RESERVE_REPAIRED`. A reserve that was ever provisioned or spent is
  never rewritten. In `rchd`, a health probe whose only refusal is reserve-lock contention is now a retryable
  `RCH_RECOVERY_RESERVE_BUSY` that leaves the worker Degraded; before, it counted as an unwritable source registry and
  marked the worker Unreachable at once. The lock and repair changes are in `rch-wkr` and take effect once a worker
  runs the 2.1.40 `rch-wkr`
  ([`21b2b66c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/21b2b66cf237b20b1780dad711244295714efa79)).
- **A large standalone command stops with all its children at its deadline.** Since
  [`ccf6c81d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ccf6c81d9bb0dfb6f125ade7a81be62d33285cf2),
  a standalone program over 64 KiB runs under `timeout --signal=KILL` so that `timeout` kills its whole process group.
  That needs GNU `timeout`. The fleet's `/usr/bin/timeout` is uutils 0.10.0, which kills only the direct child, so
  nested children ran past the deadline. rch now prefers `gnutimeout`, then `gtimeout`, then `timeout` on this path, the
  order its group timeout already used. A host with only uutils `timeout` still kills just the direct child
  ([`b2ede0a3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b2ede0a354ebbc1452d53ed475d05fe3672087cd)).
- **A job's own SIGILL no longer takes its worker out of placement** (`bd-qlxhh`). Since
  [`97e2c90d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/97e2c90db839b69e022f6c5799c0d42159ded4c1) a remote SIGILL is
  reported to `rchd` as a possible worker runtime fault, which puts the worker under a recovery obligation until a
  probe passes. That report also went out for `rch exec --job`, so a job whose own program crashed with SIGILL kept the
  worker from taking builds, against the rule that a job's crash never quarantines its worker. Jobs no longer send it;
  builds still do
  ([`686d069d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/686d069d298f744d0f996c7981810170dbd83a18)).
- **A capability refresh during a toolchain preflight re-runs the preflight instead of refusing the worker**
  (`bd-i9x3f`). Every successful health probe publishes the worker's capabilities, and a publication cancels any
  toolchain preflight in flight, so a stale result is never trusted. The selection that ran that preflight then
  refused the worker as a preflight failure (`all_workers_failed_preflight`), so on a slow host a toolchain-pinned
  build could fall back locally or exit 103 although the worker was healthy. A superseded preflight now re-runs against
  the new capabilities, at most three attempts within the selection's original deadline; real preflight failures,
  lifecycle changes and timeouts still refuse at once
  ([`96659d58`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/96659d58f909ca88edc79bc59adbf93ebd8d93a9)).
- **Windows uploads refuse names that would collide on NTFS** (`bd-qorrj`). The whole Windows source selection is
  checked before anything is hashed or sent: Win32 device names, names that differ only in ASCII case, trailing dots or
  spaces, duplicate members and file/link parent collisions are refused, and rsync's filename escapes are decoded once
  so Unicode names bind the real source bytes
  ([`5359e880`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5359e8801e249e5a1f4091509871c514c0f6d90b)).
  It has not yet run against a live Windows worker.
- **`rch-wkr` builds for macOS again.** Found after the `v2.1.38` tag: control capture
  ([`6b216f08`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6b216f0843fb72a7c2cd1afd6f87527ca023e455)),
  the disk supervisor's guardian
  ([`e5de4682`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e5de4682d24fedf620960a69d5cdcf9388f03fef))
  and the source-lock observer
  ([`d5a3bbb5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d5a3bbb541ab71948b8940e126b4127015f4dc7a))
  created their pipes with `pipe2`, which macOS does not have, so `rch-wkr` did not compile for `aarch64-apple-darwin`
  and no 2.1.38 release could be built. The three now share one helper: on Linux it is the same single
  `pipe2(O_CLOEXEC[|O_NONBLOCK])` call as before; on macOS it is `pipe()` followed by `fcntl` on both ends, as Rust's
  standard library does there
  ([`83db49df`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83db49df385225c7dc883810e52307df0decb3d8)).
- **A pinned `rch exec --job` runs on a smaller worker again** (`bd-8csrs`). Found by the 2.1.39 release canary. Since
  [`1baf41db`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1baf41db70ff843c351701e1622c549b5785b687)
  a job count is read only from a real Cargo argv, so a job whose shell payload ran `cargo test -j 1` was estimated at
  the default `build_slots` (4) and refused with `RCH-I003` on every pinned worker with 3 or fewer slots, advising a
  `-j` that a job cannot pass. 2.1.37 ran the same job on 1 slot. `rch` now marks a job whose estimate is only that
  default, and `rchd` caps it at the pinned worker's slots, so the job reserves the whole smaller worker; a stated
  Cargo job count and compilations keep the refusal. Both `rch` and `rchd` must be 2.1.40 for this to take effect
  ([`bc8482c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bc8482c9a1256a3fb97c29c35f5ac24572215934)).
- **A worker running a 2.1.36 or 2.1.37 dispatcher's build no longer refuses every new build** (`bd-9sekc`). Found by
  the 2.1.39 release canary. Older dispatchers record their builds in the worker's shared ledger without CPU slots, and
  the worker's CPU admission
  ([`4a664536`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4a664536df38d263c2a898e98e0501b1e8da5674))
  charged each one as the whole worker. So while an older build ran there, every new build was refused, and the client
  exited 120 after three workers (at once when pinned). In the canary, 37 of 45 pinned admissions were refused. Such a
  build is now charged 8 slots, the older clients' default `CARGO_BUILD_JOBS` ceiling. A worker with 8 or fewer CPUs
  still refuses new builds while one runs there
  ([`cc318015`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cc318015a5096771c08889290ff5902abed47df1)).

### More builds run remotely and return complete outputs

- **Go:** implicit executables, `go test -c` with or without `-o`, `-coverprofile`, module and workspace closures
  (including sibling modules named by a nested `go.work`), and library or multi-package build gates. The worker's
  `go env` is checked against the dispatcher's before the payload starts
  ([`89148e7e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/89148e7e06083849e145f4d73c7c16bcd783f9d9),
  [`5c049e55`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5c049e551f092bbb427952599cf4f4a5e6a4a15c),
  [`dbd8bc55`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dbd8bc559c0223421f29097e02a69ecb44b1314f),
  [`dff53362`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dff53362fb0534f5f2f868f1055d2d57d70dc17d),
  [`8a1cb981`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8a1cb981c3fd435e9401e9b9d9aa79404d69f506),
  [`6bf1207d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6bf1207dfd5e4a349ad03012ce738f1f1f414fa6),
  [`8f7475c4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8f7475c46efc18de892d74fcd1a6927e00b813e6),
  [`f4e11fb0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f4e11fb0bf0fe4d8d2923e36bed48c04941f1ff9)).
- **C and C++:** a worker is chosen only with probed evidence that the invoked tool exists (gcc, g++, cc, c++, clang,
  clang++, make, cmake, ninja, meson). Outputs come back from Ninja build graphs, CMake Unix Makefiles, debug and
  split-DWARF sidecars, depfiles, and `-E`/`-M` runs. A build in a repository subdirectory syncs the enclosing
  repository, and native schedulers use only the slots rch reserved
  ([`6012f126`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6012f126e7f00396c9566440fb55ef43d5f6738c),
  [`a86826ba`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a86826ba515c5ffa9447ba36e442ee7648c545bd),
  [`174f02e5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/174f02e5f071a62869ba9db39c70c347090754ed),
  [`09e0ca72`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/09e0ca728d1da1da0cc3d9cd13eebca066436628),
  [`991847aa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/991847aa9c7b887d1838a309fa8844fb5cbd95e3),
  [`46cbb377`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/46cbb377b139336c3b63ef4799ba92d0697df035),
  [`11ed2c09`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/11ed2c090704b32aa1191fbe76923db8b962ea1e),
  [`8c0e4063`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8c0e4063b11b554e5f549f13abae06f27b365fa5)).
- **Direct `rustc`:** implicit outputs, explicit targets (19 GNU and musl Linux targets) and embedded debug info
  ([`f6c72c63`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f6c72c63185a3f2dd3fac54075e2fe630bf04158),
  [`317629ee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/317629ee4d60dc0951f53d3dee9d5ef828115af3),
  [`ad640a11`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ad640a11c625277f7c6d585497f5ff8b59e69795)).
- **Cargo:** on Unix, a default build validates every selected output before publishing it (Windows keeps its
  named-output behavior). Rustdoc trees, declared test executables and same-named targets from different packages come
  back. `cargo +toolchain` and `RUSTUP_TOOLCHAIN` pins win over the project default, and any installed toolchain the
  worker has probed can be admitted, not only its default. A `--target` build (or a literal `CARGO_BUILD_TARGET`
  prefix) goes only to a worker whose probe found that target for the selected toolchain
  ([`d0631c15`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d0631c152f900a934d0ce493bcfe28a4b3e7cbb2),
  [`b3c61e2c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b3c61e2ccca19ddd217520d07fe4f97c824dbf68),
  [`483a2052`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/483a205255cc3be1e1fe425788d635bb3ea2b08e),
  [`5b24968d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5b24968d6bcfeb09ecbbba7ebc5632958b421157),
  [`bc741c04`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bc741c04089a4dd6cca66906ef09c125bb46a468),
  [`7246153f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7246153f47d05db1ee895d75d288f3c49bf65268),
  [`87587b80`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/87587b808ade12420855d6c7ea250c6766091fd1),
  [`dfb51c14`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dfb51c14513e331e2655e841005880e94c374c4a)).
- **Node, Bun and Yarn:** reuse of prepared dependencies is bound to the exact install inputs, package-manager
  configuration and runtime launchers; declared workspaces are prepared at their owning root; Yarn PnP typechecks run
  remotely
  ([`e78a5936`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e78a59368f58c2151cb7b4d93c5e5df887dbd864),
  [`a0b2dd1d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a0b2dd1db95db1b956f033ad56b5d7b03d9d5fe8),
  [`8351a277`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8351a277deb9e06efadcf543a185bbcf7e3b1a82),
  [`1c34b0a0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1c34b0a027ccd15477be317b8830fc4c93c80f13),
  [`c5c69bfa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c5c69bfa40ef6e308fd5192af68c904ef00dc477)).
- **Large generated programs no longer hit argument-size limits** (`E2BIG`, `MAX_ARG_STRLEN`)
  ([`378727dc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/378727dc75633c64bce7bfe603030dadad7ce3ad),
  [`33da1149`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/33da1149060fc0153bb1a5bb698b1a2bd354bd3c)).

### Scheduling

- Each worker keeps one CPU-slot ledger shared by every dispatcher, checked before a payload launches
  ([`4a664536`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4a664536df38d263c2a898e98e0501b1e8da5674),
  [`e2789d15`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e2789d15e42feae41ba9a853eb7b2e471629e435)).
- A busy worker that could not take the job anyway no longer holds the queue, affinity fallback respects exclusions,
  and stale capacity is refreshed for queued work and rechecked at reservation
  ([`5f1ec0a6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5f1ec0a6f696325b3dc71f86654f9ab28dd72407),
  [`24a35d91`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/24a35d916e2468e871869a292bbb4f224c939b1a),
  [`5a3d6fb3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5a3d6fb355c33105a1c1f8e7931979410bba5d4c),
  [`0898862d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0898862d21bcf7a0a4e20325afd5e67bcd54c04a),
  [`8226f78f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8226f78f55efb863d90dad7bc04f2121c20d41c3)).

### RABS, docs and site

RABS remains opt-in and changes nothing unless you enable it. About 260 commits touched it: a shared remote Cargo
coordinator over pinned mutual TLS, native `rabs-cargo` and `cargo rabs` frontends, nextest, resumable source, SDK and
artifact transfer, native C/C++, archive and link caching, a native installer (`rabs-install`) and recovery operator
(`rabs-recover`), an opt-in Landlock profile (`RABS_REQUIRE_LANDLOCK=1`) and an opt-in whole-command `cargo check`
cache. FrankenSQLite is now an explicit opt-in CAS backend, and the legacy RABS Python files are gone. The portable
incremental-state benchmark's verdict was to defer that feature
([`4e9b144a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e9b144a17361df4cd9c0517dd135a915da0573b),
[`34b4bead`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/34b4bead1377a491f5d41e856a4a2aa893779ffc),
[`b05f9027`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b05f9027c8005392745abd41570a29063404a0c2),
[`4421f65d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4421f65da2a4b1542ee9bd937a2ae3c8886b99ba),
[`48ebf09c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/48ebf09c0f0d16b47240114dc4e11e6da2d9bc9e),
[`8f767b27`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8f767b27fa5b47d045b074f4c54ccde5615eee7f),
[`745855ce`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/745855ce41afbedb7e1f29931546afd413e2e03f),
[`2df2a81f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2df2a81f4b7dfc049fd4a5548fb64c509229f30d),
[`fe6025a5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fe6025a5fdc3ba903bfc0cb6ba4f263a60cb5557),
[`4a005c0f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4a005c0f14717eb4bd73ea3d6bb59812df566ffb),
[`86e55b2b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/86e55b2b0ca05099e3545a04191e6acf3f405df9),
[`40bbcdbf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/40bbcdbf86aabbae6e50b7980c4e1defc807176e)).

Docs that described hook sections, worker-selection strategies, config keys and profiles the code never had now
describe what exists, and the rch skill no longer tells agents to set the shim bypass themselves (#138)
([`e0310a36`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e0310a3686f6c16cabd412c5ab4e8f87fcc01891),
[`f22741bb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f22741bb2c2e174bab2d9b909e7d78715bd23be6),
[`21031b25`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/21031b25622f5e7f2010cf7def6eed43fdcc904e),
[`a7b4f56e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a7b4f56efe29e6fa15d2a64c143d7d2a54c253f6)).
`site/` holds the rch-tool.com website, whose figures are read from this repository's source at build time; it is not
part of the release archives
([`2c335265`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2c335265e8e738ad962a334af272029878a9836c)).

**Known issues:**

- `bd-vajtd`: a non-root Linux worker without the optional census reader keeps abandoned GC claims (see above).
- `bd-rqyhi`: failed-exit and pre-receipt job leases are still kept forever; only successful ones are reaped.
- `bd-styed`: an unconfirmable cancel of a finished build can quarantine its worker for up to 6 hours;
  `rch jobs recover` reconciles it at once.
- `bd-0m1np`: the clean-overlay Git archive cache is still bypassed when a parent of the worker's source pool is owned
  by another user or is group-writable without the sticky bit (`/data` on root logins, `/data/tmp/rch` at 0775). Jobs
  on those workers upload the full archive every time; results are unaffected.
- Much of this release was committed with `[skip ci]`, and most of it has not yet run on the fleet. `bd-t0gc7`,
  `bd-wqr0x`, `bd-fwc2h` and `bd-n9ffd` stay open until the fleet re-check.

Scope window: `v2.1.36..v2.1.40`.

## 2.1.37 — 2026-11-20

A one-fix release cut from `v2.1.36`, not from main: it is 2.1.36 plus one commit. The 270-odd commits on main since
2.1.36 are not in it and wait for the next release from main, which will be numbered 2.1.38 or later.

- **A job script that runs Cargo is admitted again** (`bd-ea631`). 2.1.36 resolved the Cargo cache scope only for a
  literal `cargo` command, so every `rch exec --job` whose command is a script and whose arguments spell `cargo` (for
  example `bash scripts/gate_of_record_job.sh <stage> <row> cargo -j 2 test -p <crate>`) was marked unresolved, and
  the worker refused it before it started: `RCH-E330 remote_build_disk_budget_exceeded: monitor_unavailable`, free 0
  bytes, "Cargo cache scope is unresolved". Job mode now resolves only the job's own top-level env prefix and keeps
  accounting for the isolated cache the script creates. An unbounded, relative or opaque `CARGO_HOME` is still
  refused, and the worker's disk budget and protected floor are enforced as before
  ([`23b85fd8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/23b85fd88711ace3dff9a5857a5c084e0af1f679)).
  Measured on 2026-11-20 with a probe job script on hz3 and ovh-a: 2.1.36 is refused with free 0 bytes, and this
  change reads the worker's real free space (110 GB and 45 GB).

**Compatibility:** the change is in the client (`rch`). `rchd` and `rch-wkr` are rebuilt only to carry the version;
their code and protocol are 2.1.36's, so a 2.1.37 client works with 2.1.36 workers.

Scope window: `v2.1.36..v2.1.37`.

## 2.1.36 — 2026-11-05

A short release, about 95 commits after 2.1.35, that fixes what that version's fleet rollout exposed. Builds were
failing after they had already succeeded, clean-overlay jobs died before Cargo on most workers, locks and leases left behind
by older versions could strand a worker or block a restart, and cancellation failed on full disks.

**Operational change:** the default 5% critical-disk rule now has a 25 GiB absolute cap (`bd-lnbuz`). A worker with a large
disk no longer counts as critical at 45 GiB free on a 900 GiB volume, so expect such workers to take jobs they used to
refuse. The absolute floor, per-build storage admission and explicit `disk_critical_ratio_cap_gb` settings are unchanged.

- **A finished build no longer fails on an old directory mode.** Artifact staging runs after the remote build, and 2.1.35
  refused a default retrieval directory that an older client had left group-writable. The caller saw "completion is
  unconfirmed" with exit 1 although Cargo had succeeded, and only a later recovery delivered the artifacts. Journals show 82
  such jobs in the 48 hours before the fix. rch now repairs its own directory. A writable `transfer.retrieval_staging_dir`
  chosen by an operator keeps its mode and is refused by name, before anything is created under it
  ([`1d404d0e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1d404d0e4f390463e45b22d330d6fe69459f27bb)).
- **Clean-overlay jobs reach Cargo again.** The Git archive cache in 2.1.35 refused any parent directory it could not fully
  trust, and the transfer treated that refusal as fatal. That covered a group-writable `/data/tmp/rch` and a root login under
  a directory owned by another user, so 4 of 4 sampled workers failed before Cargo started. Reuse is optional, so the job now
  skips the cache and uses the ordinary upload
  ([`d7d5f595`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d7d5f595d63e2bf49885a54497651421b4263df4)).
- **Old locks and leases no longer strand a worker** (`bd-8xuus`, `bd-byuxs`). Cancel locks that an older version left
  group-writable are healed, and a separate explicit-owner migration, dry-run by default, clears the same bits through
  verified descriptors. An empty lease journal left by an old disk-full event no longer makes restart readiness permanently
  unknown, which had blocked every drained restart. Neither path deletes anything
  ([`d133ae12`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d133ae1257a0e549a92865b2e56f3ca60b1d9e19),
  [`be6af239`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/be6af2398a7e11a585237b536cb196b4af2b4655)).
- **Upgrades drain with the client that speaks the running daemon's protocol** (`bd-306ep`). The installer places the new
  daemon and worker first, drains with the installed client, then replaces the client, and it stops if the drain fails. It
  also checks a release archive is complete before changing any installed binary
  ([`1f21cff0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1f21cff0501f66a2af6d739e75b96f141b87e094),
  [`5d97a23e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5d97a23ec0fee1aa5eaab96873737f292a60b562),
  [`2a7224d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2a7224d34dd4264e9725d37543ad2c4dc2627db5)).
- **Cancellation needs far less disk** (`bd-fwc2h`). Control capture stays in memory when Python is available, and
  cancellation reuses durable records instead of allocating new ones. Commands run through that in-memory path see the
  same inherited descriptors as the file-backed one. Source-ownership calls in this release still create a scratch
  directory under `TMPDIR`, so a worker with no room left there can still refuse them until some space is freed
  ([`ef0d2261`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ef0d226131b228ec88d34049db37fdf17380396d),
  [`8a8f58b8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8a8f58b84ee33de3085af0e0264610ca64d37cbb),
  [`8f2c13c7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8f2c13c77d3f33e413e60cf10cba0e727a5f423d)).
- **A missing project root is restored, not doubled** (`bd-r2gcc`). When a worker's canonical root is gone but its alias is
  still a symlink to the real tree, the name comes back as a link. Before, preflight created a second real directory, and
  the worker then refused that project permanently until someone repaired it by hand. A real directory at the alias keeps
  its old refusal and is never linked to. macOS workers need GNU `ln` (`gln`) for this repair; without it they refuse as
  before
  ([`3d50a044`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3d50a044c2cf71629e52ac82518b77d0c3e17acb),
  [`6000c2af`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6000c2afe3ec9992655c6b4be9d5b9cc0e4d2bf6),
  [`93bf8e11`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/93bf8e11cf55a8e90b9e314832e2a9cc420830b7)).
- **`rch workers probe` and `rch doctor` check the dispatcher's real source namespace** (`bd-r2gcc`). They report the exact
  canonical and alias roots this dispatcher uses
  ([`f78a856e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f78a856ecbfd0dc0d866c737ca042843c2a32a02)).
- **An incompatible worker no longer uses up a build's retries** (`bd-r2gcc`). A source-topology refusal stays on the current
  attempt, so the build can still reach a compatible worker
  ([`44ef74bb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/44ef74bbd4f29355e3dc6ac781783fe1c3a76d8a)).
- **Disk admission is stricter about stale evidence and kinder to warm builds** (`bd-lnbuz`, #132). Capacity from before a
  transport failure is revoked, verified warm Cargo pools are admitted on their additional space, and feasible requests
  queue behind owned reservations instead of failing. Cargo cache writes now count toward a build, except that a shared cache
  past 25,000 entries stays out of each build's two-second output walk: it keeps reservation and floor protection, and
  downloads into it are bounded by the free-space floor rather than the growth budget
  ([`d2339e33`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d2339e336b15886919dbb52052f2a76ec37ea312),
  [`d8f2a060`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d8f2a060e8b4573d989759e4f213fa8bed35d087),
  [`69437908`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6943790888290c2a16e1de19bba0d1782e8393f3),
  [`e371a687`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e371a6876c8748a082906376e4257403f69bb735)).
- **Output directories are proven writable before remote work starts** (`bd-0xuvl`). The probe now writes, syncs and reads
  back real data instead of creating an empty file
  ([`f6b30954`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f6b30954607c9f6924c71fd749a9ae9d633a1371)).
- **Fewer SSH round trips per job** (#132). Preflight checks share one bounded channel, empty artifact pulls are skipped, and
  completion probes no longer block progress
  ([`9f0302f2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f0302f2647094292c85b7af6eba289b4104d1f1),
  [`366f4a89`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/366f4a89004dfccc605d5d0b4fe40fa3ef046911)).
- **Pure workers stop logging a reload ERROR at startup** (`bd-madif`)
  ([`27074221`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/270742214c90ec9190d2465585ac99eb37e676a2)).

RABS remains opt-in; this release carries its ongoing work and changes nothing unless you enable it.

**Known issues:** none of the Darwin-worker limitations noted in earlier releases were retested end to end for this one.

Scope window: `v2.1.35..v2.1.36`.

## 2.1.35 — 2026-11-04

The first release since 2.1.34 on 2026-10-16, about 660 commits later. Most of it helps a shared worker
fleet recover by itself from full disks, a full `/tmp`, incompatible workers, interrupted builds and
restarted daemons.

**Operational change:** rchd's automatic cache cleanup now runs on workers whose ssh user is not root.
It never completed there before, so expect it to start removing idle build data under the worker's
remote base (`/data/tmp/rch` by default): data older than a day, and more when a worker is low on disk.
`.sbh-protect` and `.rch-retention-v1` markers still hold a directory, and `/data/projects` is not scanned.

- **Cache cleanup on non-root workers** (`bd-4x4qa`). The activity guard gave up on the first process
  whose working directory it could not read, which as a non-root user is nearly every process. One
  dispatcher logged low-disk cleanup failing 70, 51 and 44 times on three workers over 3 days, removing
  nothing, with free space down to 0.0-0.6 GB. It now rescans through `sudo -n`. Only a scan that finished
  proves a directory idle, and a refused or missing sudo stays unknown
  ([`45636413`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4563641360bb4c31445ac5d5ad900781587b7861)).
- **Full `/tmp` no longer takes a worker out of the pool** (`bd-3n17z`). The worker source registry moved
  from `/tmp` to `/var/tmp` with retention and headroom checks. A health probe's scratch write in a full
  tmpfs used to mark the worker unreachable
  ([`757aa3c1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/757aa3c1b7349818a8f196744798f44656b8269f)).
- **Incompatible source topology is classified and excluded** (#130). A worker whose project root conflicts
  with the requested alias stays excluded from selection across restarts, separately from temporary source
  contention. A pinned or exhausted request gets a permanent refusal naming the worker and path, and does
  not run locally
  ([`11142f95`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/11142f95d2f4aea525c1585bc31085efa0e8fbfc),
  [`4511b1fe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4511b1fe419dfa7c569d36155410fa353128a6ff)).
- **Source pairs are released when they should be.** A platform rejection (RCH-E327) no longer leaves a
  project fenced on the worker for about 25 minutes (`bd-dxsx5`,
  [`283d636a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/283d636afe63f5be5883c9701d3e1657b830bbc4)). Interrupted
  and cancelled source pairs recover without losing their release proof (#111,
  [`358f0c60`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/358f0c60d7f635cd58ded9a7a022b4fcb4fc7390),
  [`7e67a097`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7e67a097f1d32ca14e3060c72660d9ad91c17500),
  [`af1d7a20`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/af1d7a20dd5ef7844c0fbd6026ca178917feefab)).
- **Retained jobs stop duplicating delivered output** (`bd-ra5aw`). The local staging copy goes away once
  delivery has finished, and verified copy-on-write publication is allowed before duplicate-space admission
  ([`d8be96b3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d8be96b3357934881bafa86628111541240dd058),
  [`846de71c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/846de71cea4bfb9a0ab2748d39d703c803507f98),
  [`f70e4fb5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f70e4fb5deefdb2a95b0ecc8718ef9a866c14ab2)).
- **Disk budgets are enforced, not assumed.** Project build budgets and protected worker headroom are checked
  at admission, and a build's completion requires a fresh capacity reading
  ([`ea4ed66e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ea4ed66e644d084c9553b046bbfc198d24876d16),
  [`f90d1469`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f90d1469c5c7b690ce3e1b73f4c3dd932dd0731c),
  [`52fff122`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/52fff122bef99deb36a675dbdc14496d6f966fd8)).
- **`rch admit` asks the daemon.** A typed, read-only placement preview answers over HTTP and the Unix socket,
  so the recommendation reflects live admission
  ([`a29aa1e6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a29aa1e67383cbfa67a793abef0f712ccaf972b3),
  [`0a0afdda`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0a0afdda0560c58187126764c39dfd41f751c382),
  [`2a36aac5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2a36aac53e2838e66cfb4536014a999ad97ef048)).
- **Restarts keep ownership.** Leases use a durable owner identity across restart and recovery, old-boot
  owners are recognized before reserved PID checks, and admin disable state survives inventory changes and
  worker replacement (#118,
  [`7c3cd6d2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7c3cd6d289fbc0ed5490ddb4a46561e217fa7d66),
  [`1a7a390d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1a7a390dc9095b31fa03e47a34707055abdb24f7),
  [`4f3ba69a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4f3ba69afd66f91cca1bc7e59661e2376c49c76d),
  [`e2d6d7ee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e2d6d7eef6ee6c82d603cacfe02645fa1c20bc7b)).
- **Clean overlays do more.** Selected deletions and renames, pinned Git submodules, runs from repository
  subdirectories, verified warm Git archives, source-content receipts, and managed Nextest, Zigbuild and xwin
  ([`0f64cd7e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0f64cd7ea4cf6f030fc31244185a454aba5e8fce),
  [`e9d7019a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e9d7019a7b8e972a9ff7e539c9cb6e1b90f3891b),
  [`1d82150d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1d82150d0291c1d45c54ea8d28de718c440cc2f5),
  [`6fc27713`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6fc27713cf2ebdaaf921c8cb519435b7646b8393),
  [`c78bd939`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c78bd9398918d55c3134831728fa0059d20cde26),
  [`5ca053c2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5ca053c2c1e98d83fd720044b1d65e1d6bb360a0),
  [`d711b990`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d711b9908d50c3032639087346eec6853d16d5d9)).
- **Smaller additions.** One project can use several sibling build lanes on a worker
  ([`c74a4dfa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c74a4dfa6a90a633524e255577bcd39eb4c2ffdf)); `rch exec
  --require-remote` refuses local fallback per call (#123,
  [`3c7d1b37`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3c7d1b37fab9b3ced0f264fee757f89ef933b7b8)); `rch diagnose`
  lists every considered worker and why it lost (#125,
  [`a1e3558c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a1e3558ca674e8709ed62904f5031051dca5cc20)); root packages
  resolve workspace inheritance (#131,
  [`c58c17ad`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c58c17ad46e3d642af5d02151c310317955221f3)); macOS inode
  columns and btrfs's zero inode counts read correctly (#126,
  [`6f1558ff`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6f1558ffa4b55484e5e99e51f0f3e83d353dc882),
  [`568d684d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/568d684dfad707cc9dbd99d9807cb412fdee9a92)); the installer
  reports every failed check and no longer aborts under macOS `/bin/bash`
  ([`f6b960d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f6b960d3afbecfd4578688bc1d75b2a7165c4ba2),
  [`d7252239`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d72522393079c4e98432c13706516ee65104e121)).

Known issues are tracked as `bd-satto` (namespace setup refusing with `Killed` while a worker's disk stalls),
`bd-t19ig` (test fixtures sensitive to umask 002) and `bd-p56r0` (socket tests under rch's deep worker `TMPDIR`).

## 2.1.34 — 2026-10-16

Dead job leases settle instead of being retried forever. Worker capability probes no longer leave
core dumps behind, and admin-disabled workers are no longer probed at all.

- **Dead leases settle** (`bd-ey7fr`, `bd-rhhs4`). Two recovery dead ends are closed. A worker grant
  that was cancelled after execution is retired as failed instead of being reattached, which the
  registry always refused. A lease whose build the daemon has forgotten is acknowledged without a
  release once its last heartbeat is more than 24 hours old; that covers terminal receipts evicted by
  the 500-receipt cap. One dispatcher held 14 such leases, 1.5 to 8 days old
  ([`39ce991b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39ce991be00a9ec9602a5b1f8442ab69676eefc1)).
- **Retiring a Go module cache.** Tree retirement removed trees with a plain `rm -rf`, which fails on
  Go's read-only module cache when the worker user is not root. It now makes the tree's own
  directories writable, without following symlinks, and retries
  ([`351dfd30`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/351dfd309f715124e5787420a7272fd1b69df6a5)).
- **No core dump when the reader is gone.** `rch-wkr` exits 141, like a SIGPIPE death, when it prints
  to a caller that already gave up. Before, the release profile aborted and apport wrote a ~288 MB
  core for every capability probe that outlived rchd's 25 s timeout
  ([`0da943b5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0da943b5d0cc38b8701f571ad7891b3140735707)).
- **Admin-disabled workers are not capability-probed.** They receive no work, so the probe had no
  consumer; the first health cycle after re-enable refreshes the facts
  ([`156cbfed`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/156cbfed7def2ca20f2d73ce819d6a5f6cd559a8)).
- `rch status` and `rch doctor` no longer report local-build detection as unavailable when a
  process exits mid-scan ([`930c10ec`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/930c10ece889840abc7b679f57439da6649c5331)).
- The pre-download artifact header check (#110) traverses by descriptor and refuses directory
  symlinks ([`d52bff08`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d52bff0867f08ae3083741193e370dd07ab7d6fc)).
  Cancellation witness scans are bounded across the whole process group (#115)
  ([`04e24aea`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/04e24aeaafb4d3f6ff2db765dcc8184f8080c3b3)).

## 2.1.33 — 2026-10-16

A worker whose source another owner holds no longer absorbs a project's builds one refusal at
a time. Foreign-platform Cargo artifacts are rejected from their headers before any payload is
downloaded. Publication runs off the hook's reactor, and Darwin workers get sturdier process
supervision.

- **Busy-source fence** (`bd-p3kuz`). A stopped client (here, SIGSTOPped by a disk guard) keeps its
  worker's source lock until it resumes, but rchd retires its build and kept placing the same
  project there. Each placement waited 60 s for the lock and was refused: about 290 times in five
  hours on one dispatcher. A lock wait that times out, or an overlapping claim that never retires,
  is now reported with the release, and rchd keeps that project off that worker for 15 minutes
  ([`c69c60e8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c69c60e818500b44896e56a7a72f8019401d7699)).
- **Foreign artifacts rejected before download** (#110). Retrieval first reads only the headers of
  the rsync-selected executables (at most 64 bytes each) and refuses a target or CPU mismatch with
  E327, without replacing local outputs or downloading the test suite. Explicit cross targets and
  the foreign-artifact opt-in are unchanged, and detached recovery applies the same check
  ([`cd3fe4d2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cd3fe4d2309730a8253cd884931171a96eefedad), [`984c94f5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/984c94f5a8047b37d4959830d318c47ae161a85d)).
- **Publication off the reactor** (#112). Artifact publication runs on a blocking worker with
  cancellation-safe ownership, and preparation no longer re-hashes reused output trees
  ([`c38bdba3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c38bdba376bfc7d7388a46cfb94f96d27bb2ddb6), [`ff8774c6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ff8774c624140b48bd5960ddf74e064976a71fc6)).
- **Darwin worker supervision** (#115). Owned-group supervision works on Darwin, jobs complete
  through verified group completion, leader-crash orphans are reaped, failed boot evidence is
  rejected, and lifecycle helpers run Python isolated from site hooks
  ([`732a2927`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/732a2927e36aab578cf8bd21c70dc6335c5049fe), [`85fd4b5c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85fd4b5c4aaaa100b0759c813deab3e4373329e8), [`c37b5078`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c37b507834d02c2f8e5d359250beee9624f9ccbb), [`37a99dfc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/37a99dfc48966c2dfb02b013c057cb9f4af8923e)).
- Hook tests keep the temporary directories they chdir into, which removes a recovery-staging
  rsync flake ([`34f53a16`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/34f53a16b19964253211646246d83c15a3a24f61)).

## 2.1.32 — 2026-10-15

Linux ARM64 gets a prebuilt release. Publication no longer stalls build heartbeats. A dual-role
worker's live checkout now fences the project for every refusal path, and tracked inputs under
`build/`, `dist/` and `coverage/` reach workers.

- **Linux ARM64 release** (#96). `rch-v2.1.32-aarch64-unknown-linux-gnu.tar.gz` is built with
  cargo-zigbuild against glibc 2.28, signed like the other archives, and picked up by `install.sh` and
  `rch update` on aarch64 Linux.
- **Heartbeats during publication** (#112). Build heartbeats run independently of synchronous
  artifact publication, and publication does less copy I/O without relaxing its recovery checks
  ([`37d488cb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/37d488cb9be884944e77a9564e866cbd698b3219), [`f1fd5ec1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f1fd5ec1369bf5396e81f5927155d6c6a466d3fe), [`cd4e8631`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cd4e8631b112ccb9abda7ee6405da9cc8a779ddb)). With 2.1.31's detector change, a slow
  delivery is no longer mistaken for a stuck build from either side.
- **Live-checkout fence covers the pre-sync check** (`bd-fbtws`). The destination safety check
  refuses a declared live checkout before rsync runs, and its refusal never set the release flag. The
  6 h fence therefore never fired: one dispatcher re-selected the same worker for one project 1,148
  times in two hours ([`da6f200f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/da6f200fb14cf716dcdbbc6a23614236effb1bcc)).
- **Tracked inputs are never build output** (`bd-xmgez`). A `build/`, `dist/` or `coverage/`
  directory holding any tracked file is synced (a fresh clone has it); untracked generated output
  stays excluded, and `target/` is readmitted only as a Cargo package. Rust modules named `build`
  and `coverage`, npm fixtures under `dist/`, and `include_str!` data under `coverage/` were being
  dropped ([`e58921fd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e58921fd6bb1a42eacd1397eae47ea70c2a96ea2)). Windows archives keep the same exceptions ([`962f31ff`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/962f31ff33a54dc745cfd7281cd9933dbfe74421)).
- **macOS worker process identity** (#115). Remote process identity uses native Darwin birth
  identities, accounts for kernel tasks in the cleanup census, and bounds its probes without GNU
  coreutils ([`e123a60b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e123a60b1babe44ccb13850bdbac848d7c8f4206), [`d18ae6d1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d18ae6d1ae2db232332aa5be010ac84716f818f2), [`fed9e8a5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fed9e8a5cd97faea1ac655b5d9d18fe81cf53981), [`f0f6ba31`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0f6ba311cb4633282a73dcd4bc6c55a4c30474a)). Darwin workers
  still need the `/data`/`/dp` layout fix (`bd-226ed`).
- Windows source selection is unified with bounded tar transport, and Windows source namespace
  collisions are rejected before archiving ([`5413f95b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5413f95b50696e69b7de157a1ae4a7bb5dedaf5d), [`1bc937c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1bc937c9e1f21cefa5f88645d573c4db27559e3e)).
- Opt-in: `RCH_RABS_WORKER_CACHE=1` prepares the RABS worker-local cache before running the
  unchanged Cargo command. It is off by default ([`ad3107f5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ad3107f5c4fb231c4d35e512271518b719ea5c4b)).

## 2.1.31 — 2026-10-15

Namespace setup no longer dies on workers with a busy disk, and a successful build is no longer
killed while it delivers. Two reported correctness bugs are fixed: a crate in a directory named
`build/` no longer drops out of syncs, and `allow_local_fallback = false` now covers every
remote-failure exit.

- **Namespace setup on busy disks** (#111). Every worker namespace setup re-confirmed the topology
  with four `sync -f` (syncfs) calls on the worker's data filesystem while holding the claim registry
  lock. Each one first flushed every concurrent build's dirty pages. On hz3 and hz4 (one
  saturated SATA SSD each) setups queued past their 15 s budget and were killed: about 150 failed
  job starts in two days. The roots now get a directory fdatasync instead (0.02-0.04 s measured,
  against seconds for syncfs) ([`caaf6d9e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/caaf6d9ee93a9485c05807f920d31a6cc04e3162)).
- **Delivering builds are not stuck builds** (#112). In SyncDown and Finalize the remote command
  has already exited, so the stuck detector no longer SIGTERMs a live hook after 120 s of heartbeat
  silence. Large artifact publication blocks the client's heartbeat. A live hook there now gets
  30 min, while a dead hook is still reaped on the 20 s limit ([`fe04629b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fe04629bed3102fb5b2e2b594bfd26812ea34a5e)).
- **Cargo packages named like build output** (#113). The default excludes `build/`, `dist/`,
  `coverage/` and `target/` match at any depth, so a workspace member at `crates/build` never
  reached the worker and dependency preflight failed with RCH-E410. The rsync filter now emits a
  root-anchored directory include for every tracked package directory those patterns would cut off.
  Files inside still pass through every other rule, so secrets stay excluded ([`160ba613`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/160ba613995fedd3aeff3a8f1218459f83a01c33)).
- **`allow_local_fallback = false` is honoured everywhere** (#114). Daemon unavailable, dependency
  preflight failure, transfer skip and an unrequested worker ran the build locally anyway; they now
  refuse like the other remote-failure exits ([`732bfa69`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/732bfa69c93887c83bdb672d54b2c5f326bfc5d6)).
- Docs: the minisign key `69B3955C` signs releases since 2.1.0, not 2.0.0 (#89).

## 2.1.30 — 2026-10-15

Agent session state no longer rides along with source syncs, and queue polls no longer trip the
fleet-degraded alarm.

- **Agent state stays off workers** (#109). `.ntm/` and `.beads-recovery/` directories are excluded
  from default rsync sources at every depth (`.beads/` already covered `.beads/.br_recovery/`). Up
  to 15 GB of such state had accumulated in single worker mirrors. Files with those names, and
  explicit exclusion lists, behave as before; copies already on workers are left in place
  ([`952a986d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/952a986da5efcd75dd9a7dad2db9b851573d41ba)).
- **Queue polls are not local fallbacks.** Every 1 s queue poll counted as "got NO worker", so the
  "RCH FLEET DEGRADED … falling back to LOCAL" alarm fired whenever a few jobs queued (8 times in
  48 h on one dispatcher) and `rch_local_fallback_reason_total{reason="all_workers_busy"}` climbed.
  Busy rounds now record only the reliability decision; a queue timeout counts as
  `queue_timeout` ([`46c58b8b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/46c58b8b7b469617d80712e482dbaa414b97db99)).

## 2.1.29 — 2026-10-15

Queued `--job` requests that need several slots are no longer starved by single-slot work, and a
job waits for a worker instead of being refused every five minutes. The `[layer0]` knobs are
visible to `rch config`, and `rch diagnose` reports a dispatcher's fail-closed policy.

- **Queue fairness for multi-slot jobs** (`bd-decdd`). css logged 8,470 queue timeouts in 24 h. Its
  3-slot gate-of-record jobs waited for hours: every waiter re-ran selection each second and fresh
  requests selected at once, so any freed slot went to a 1-slot request. Every wait was also capped
  at `[queue] timeout_secs` (300 s). A job never falls back to local, so the cap only produced a
  retryable refusal, and the resubmission started over. Now:
  - `rch exec --job` waits up to 6 h for admission, and the daemon honours a job's wait up to
    24 h. `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS` still overrides. Compilations keep the 300 s cap.
  - The oldest job waiter that needs more than one slot, once it has waited 2 min, holds one
    worker that refused it only for lack of free slots. Younger requests that would land there go
    elsewhere or queue, and the worker drains until the job fits. There is one hold at a time; it
    moves if the worker stops qualifying and is released when the waiter leaves the queue
    ([`005b0e32`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/005b0e32b498d2e41c0d2026459f627657ab69dd)).
- **`[layer0]` in `rch config`.** `rch config get/set/reset/diff` and text `rch config show` know
  the four `layer0.*` keys; 2.1.28 answered "unknown configuration key"
  ([`94af021c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/94af021c2c00ba6ef4ffcc7fed9ae2a5fc32c7ec)). `rch config show --json` includes the
  section ([`5e1ca374`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5e1ca374fd83ff6a40c70ed255c6f08fb3681515)).
- **`rch diagnose` honours `general.role`.** On a dispatcher it reported "remote not required"
  while the hook enforced fail-closed; it now uses the same role-aware placement as the hook
  ([`1836ffa9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1836ffa908ebd2320e83787a743212c22aae976c)).
- Docs: the config keys that currently do nothing are marked as such
  (`transfer.verify_artifacts`, `fleet.max_load_average`, `self_healing.self_healing_log_level`,
  and four `daemon.toml` keys) ([`cc65587d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cc65587df5db59d6b2f3d0f6962887c8eaa43ea9),
  [`027c3819`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/027c3819febbb76663c84f25e2441629cd447c54)). The skill's advice to raise
  `RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS` for a longer compile wait was corrected: the daemon caps
  it at `[queue] timeout_secs`.

## 2.1.28 — 2026-10-14

The Layer 0 pack no longer overrides a profile setting the project declares itself, which makes
the `debug_line_tables_only` knob safe to enable fleet-wide.

- **Declared profile settings win** (`bd-hoxgn`). The pack is delivered as `CARGO_PROFILE_*` env,
  which beats the manifest, so `debug_line_tables_only` would have raised a deliberate `debug = 0`
  and erased a deliberate full `debug` (11 of 89 fleet workspaces declare one), and
  `release_lto_thin` would have replaced an explicit `lto = "fat"`. The hook now drops any pack pair
  whose profile setting is declared in the workspace root manifest or in a `.cargo/config.toml` from
  the invocation directory up to that root; a declared dev value also covers test, which inherits
  it. Measured for the knob: a cold `cargo test --no-run -p rch-common -p rchd` target is 10.6 GB
  with full debuginfo and 5.1 GB with line tables only, and builds 8% faster
  ([`914aeb30`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/914aeb3076042168ef2b8fc4d47d4b0c452316e9)).
- Tests: an rchd recovery test runs its fake `rch` through a shared shim, so a concurrent fork can no
  longer make its exec fail with ETXTBSY ([`81dad67f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/81dad67f0142c6e32eee9fa20eddad4865fac6c3)).

## 2.1.27 — 2026-10-14

The Layer 0 profile pack now reaches the command it was meant for, with a new opt-in knob that
makes worker debug/test targets much smaller. A Mac daemon no longer wedges on its ownership
snapshot. `rch daemon restart` reopens admission when its barrier verdict is lost. Recovery can
move a retained staging area to a fresh location.

- **Layer 0 pack wiring** (`bd-hoxgn`, `bd-bqu38`). Since its introduction the pack's
  `CARGO_PROFILE_*` env was attached only to workspace-metadata roots, which sync manifests and
  never run the command, so `[layer0] enabled = true` changed no remote build. It now rides on the
  root that runs the command; a mock test fails without the change. Verification lanes
  (`--clean-overlay`, `--source-content-receipt`) never receive the pack. New knob
  `debug_line_tables_only` sets `debug = "line-tables-only"` for the dev and test profiles. Full
  DWARF was about 77% of fleet debug/test binary bytes, and a host-level `.cargo/config.toml`
  cannot carry the setting because clean-overlay builds refuse ancestor Cargo config (RCH-E413).
  Backtraces keep file and line; debuggers lose locals. Every knob stays off by default
  ([`845ada34`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/845ada34eb19d74f5d4a1b8986b92db50fb7552c)).
- **rchd ownership snapshots are buffered.** The snapshot was serialized token by token onto an
  unbuffered file (about 50k `write(2)` calls for 280 KB) while holding the `active` lock, and a
  loaded Mac dispatcher stopped answering ([`21f1ce9f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/21f1ce9fdeb7c06b19e9f1b326b3f48ee28233d8)).
- **Restart barrier.** `rch daemon restart` closes the admission barrier through
  `/restart-admission`; a late, lost or garbled reply used to leave it closed. Any failure to read
  the verdict now releases it, and the reply may take up to 60 s ([`5da664a0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5da664a00abd68cf891af60e7cb9d42906ccd5ec)).
- **Recovery staging relocation** (#107). `RCH_RECOVERY_RELOCATE_STAGING=<wrapper-id>` moves a
  retained job's controller staging to a fresh location without resetting publication or replaying
  the command; the prepared directories stay bound by descriptor through journal publication, and
  free-space reserves are checked before anything is recorded
  ([`9a669b67`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9a669b674274c32c27b7cb6cd5395dda34c146b8), [`a2a18360`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a2a183605fc7213c621f0ab89b8969ca26ea76cc)).
- **Self-test on Windows workers.** The canary is POSIX-only; `rch self-test --all` now leaves
  Windows workers out, and naming one returns at once instead of after a 600 s deadline
  ([`bb5c4c89`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bb5c4c897f7b30eb7bf808f8a1db18320cf83f6a)).
- A queued waiter that resumes its recovered row after a daemon restart now logs one INFO line
  (`bd-w2qrp`, [`063991a6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/063991a6f551c9f18b52a786af093f6e69254f39)).
- Tests: four lock and pipe tests no longer depend on concurrent forks
  ([`ea79d089`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ea79d089fabf69f166d75bcf87577fd746d7540b)).

## 2.1.26 — 2026-10-14

A project stops being placed on a worker whose live checkout of it refuses source syncs, a worker
whose source registry cannot persist records is quarantined instead of staying selectable, and the
disk-pressure log rate limit from 2.1.25 now actually holds. Agent-facing text no longer presents
re-enabling an operator-disabled worker as the fix.

- **Live-checkout selection fence** (`bd-fbtws`). A dual-role worker refuses every source sync into
  its declared live checkout of a project, but selection kept choosing it: each build paid a
  reservation and a refused sync before failing over, and the refusal (which rsync reports as
  "connection unexpectedly closed") was retried in place as a transport drop. The refusal is now
  non-retryable, the hook reports it on its release, and rchd keeps that (project, worker) pair out
  of selection for 6 h ([`accfc2c8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/accfc2c8106a5717ebc4c14ee637c83c34cdea76)).
- **A full or quota-exhausted source registry quarantines its worker** (`bd-5ojmb`). On fmd the
  worker user's /tmp quota filled and every registry write failed, while builds kept being routed
  there. A source-authority failure reporting `RCH_SOURCE_CLAIM_WRITE_FAILED` now carries the worker's
  storage fault, so the existing disk-fault path holds the worker out until probes measure headroom
  ([`5d944bf2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5d944bf2a17b680d781219e3ed632e43f85cd803)).
- **Disk-pressure logging, completed.** 2.1.25's limit compared against the worker's stored
  assessment, which capability refreshes rewrite every poll, so css still logged every 30 s. The
  monitor now compares with the verdict it last logged ([`831dc01a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/831dc01a4fadfe1ca38abbfdfbc86611c45f3ff8)).
- **Operator-disabled workers.** A pinned request answered "re-enable with `rch workers enable`" and
  `rch status` printed it as the fix; an agent did exactly that to a production worker on 10-14. The
  refusal now points at another worker and names re-enabling as the operator's decision
  ([`df4e1574`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/df4e157475610c8cbc39829f9151245bf70da9c2)).
- **Recovery** (#107): a successful journal's delivery is validated before source retirement and
  the terminal shortcut, and live `returned(0)` gets the implicit Make and declared-report checks
  ([`897a6f75`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/897a6f7570e2daff16f4abed725c36a078495201), [`2b5a3b76`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2b5a3b76f937197358a33545d85bf2bcb6f271ca)).
- **RABS Layer-0 pack:** lld is rejected where rust-lld is already the target default (x86_64 Linux,
  Rust 1.90+), where the knob measured ~20% slower (`bd-k9wg8`, [`b0ee6cac`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b0ee6cacc1d71a0d50f7ab209c85c8322f416f19)); RABS fixture updates
  ([`f9fc9d68`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f9fc9d6809dcadb35d8b90f23d7a909e0d7da9c9), [`585a0ae7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/585a0ae70e2ceb322e13bd6e8ae040bc7a02bfde), [`d8dd08d2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d8dd08d27473446a9ccd35d80f8a06745d64349e)).
- **Correction to 2.1.25:** its disk-pressure entry did not hold on css (see above).

## 2.1.25 — 2026-10-14

Offloaded `cargo nextest run` works again, `rch daemon restart` on a Mac only restarts the daemon it
was pointed at, dispatcher logs stop repeating unchanged disk-pressure verdicts, and staged artifact
publication refuses subtrees that vanish mid-inventory (#107).

- **`cargo nextest run` through rch no longer exits 96 before building** (`bd-k90ud`). The hook binds
  the build-source stamp with two Cargo `--config` arguments, and cargo-nextest deserializes each one
  as a whole `[env]` entry, so the lone `env.RCH_BUILD_SOURCE.force=true` was rejected ("data did not
  match any variant of untagged enum CargoConfigEnv"); Cargo refuses the single inline-table form.
  For nextest the hook now passes only the value and runs Cargo under `env RCH_BUILD_SOURCE=<stamp>`,
  which is all `force` overrode. A test runs the bound command under real cargo-nextest
  ([`1dda8141`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1dda814152a0109961f4dc099b501bcff1f39f02)).
- **`rch daemon restart` on macOS kickstarts launchd only for its own daemon.** With `com.rch.daemon`
  loaded, every restart ran `launchctl kickstart -k` whatever socket was configured, so a sandboxed
  restart (a test, a second daemon) restarted the user's real rchd and skipped that daemon's own
  restart admission. launchd is used now only when the job's pid holds the configured socket
  ([`83cdfdde`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83cdfddea853f15774dd404c393ad46aad1a5b67)).
- **Disk-pressure verdicts log on change.** An unchanged non-healthy verdict repeats at most every
  10 minutes per worker; six Critical workers wrote ~480 WARN lines an hour on css ([`fa964a7a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fa964a7a9a47bedb571651b1ea2327b139434f7a)).
- **Staged publication refuses disappearing subtrees** (#107): staging is enumerated
  descriptor-relative and nofollow, with before/after identity checks, so a descendant that vanishes
  or is replaced between classification and descent is an error rather than an empty output set
  ([`b8379cde`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b8379cde7ea4bece7e226af0688a0c36909b419a), [`1707447f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1707447ff15c3ba53e687d3c0a81333607d0ba8e)).
- **Source registry on BSD awk:** a held claim record corrupted with a NUL byte was read as a valid
  root on macOS workers; record files are now read through `tr` so every awk refuses it
  ([`8e7d38f9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8e7d38f99c6edc4c2747df156d0dfb42537b06ed)).
- **`rch update` retries a just-staged binary that is briefly busy** (ETXTBSY from a concurrent fork)
  for up to half a second during its installation preflight (`bd-p7auy`, [`e892ee9a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e892ee9ace8551ac6c3e2c49686f909f7365bdb1)).
- **Job admission** merges the project's configured `[jobs] required_tools` into the preflight, and
  the capability display lists every required field ([`3293c7c2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3293c7c2037ba1bdc212ca2ecf5edd36619b8002)).
- **RABS sidecar:** live compiler outputs stream into pinned CAS; captured empty build-script and
  directory-source dependency outputs are reused across worktrees; toolchain hashing is bounded and
  parallel, verified file generations are reused across toolchain warms, and live identity probes
  are bounded; the live Cargo runner keeps inherited jobserver pipes; expired leases are retired
  under active authority ([`41c0beed`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/41c0beed58059a4cf83c69483a08366fc5dc8ab2), [`0cba97ca`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0cba97ca65fa22604d760ded3380e9391d4ebb87), [`7e938495`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7e938495415a8703a5d87fd923bc97531b64d92d), [`89e8d41f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/89e8d41f1b551f08b7d27ce7e1634b52d10e147b), [`d3967fdb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d3967fdb16727d9a8f3b3b7402f3fed037b6e69c), [`7b3daef3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b3daef320da8f9afb0d24f9e9123a0eedd100f1), [`86fc7615`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/86fc76156aa2a86aae349f51959d987a23c02478), [`06a062e9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/06a062e9bd14e61649f835f29aa687e15f05d043), [`475c8b7c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/475c8b7c14e05b3049f15c0a06ae8ec09da15e5f), [`a97362e8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a97362e88a55b2f395fc8fdb727dafe6b294502f), [`ccfd5630`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ccfd5630389fd524b6bcef56866e7fc10cbf0aa5), [`dd89ee4c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dd89ee4cdc2e1a697a61b637d85eef54d6e9133e), [`9131e879`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9131e8790f46494d7bd8e03077e52c5bdafde4a3), [`34d9eb54`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/34d9eb544e42ffdf234900cd776dabc877d8301b)).
- **Tests:** the rchd suite passes on macOS, and the cancellation observation probes use a fake `ps`
  on PATH, which the bounded census (14aea498) actually runs, on Linux too (`bd-ql5bu`,
  [`85b197b3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85b197b3da618afc9a25ae38572bd0dd03d82b77)); the source-registry suite runs under Homebrew's flock and grealpath
  ([`8e7d38f9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8e7d38f99c6edc4c2747df156d0dfb42537b06ed)); delivery and recovery tests cover partial interruptions and cancellation versus
  lease expiry ([`85bfb3b0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85bfb3b00d4ff7a58ebf3fa49072de86fd8edcc7), [`0d62751e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0d62751e77119f1af5d1dae84443fd8a7c37fbbb)).

## 2.1.24 — 2026-10-14

Large workers stop being zeroed by the 5% free-disk rule when they still have plenty of absolute
headroom, once an operator sets the new cap. Artifact retrieval sizes its budget from the selected
files again. SSH helpers and cancellation are full duplex and bounded, exact Node and Bun runtime
requirements are enforced at selection, and retrieval and recovery are hardened further (#107).

- **Optional absolute cap on the critical disk ratio** (`bd-xxck3`). rchd gives a worker no slots
  at 5% free, which is 39-45 GB on this fleet's 774-906 GB worker disks; workers sat zeroed at
  29-35 GB free while the space above the line was synced project mirrors. Two `[selection]` keys,
  read by rchd at startup: `disk_critical_free_ratio` (default `0.05`) and
  `disk_critical_ratio_cap_gb` (default unset; when set, the ratio rule applies only at or below
  that many free GB). With neither key set placement is unchanged. Placement, the pressure
  monitor, the benchmark gate and the cache sweep now share one installed policy ([`b575ab89`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b575ab8937420d809d2571f5de2317f5a5ac2b84)).
- **The artifact retrieval estimate works again.** Its `rsync --dry-run --stats` command never had
  its output piped: on the controlled path every build uses it failed with "retrieval stdout
  missing", so the retrieval budget always fell back to the configured value and durable retrieval
  staging (#107) refused every retrieval; on the plain path the dry-run listing went to the hook's
  stdout. Present since the estimate was added ([`98e9c6c2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/98e9c6c2b1ecd7b98ab07113708485ae95507ce1)).
- **Full-duplex SSH helpers and bounded cancellation.** Script upload and output draining run
  concurrently under one deadline, so a large remote script cannot stall against a full output
  pipe ([`075c4631`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/075c46313515ccc08c3ea54f820887017635c0f0), [`a97bc5b1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a97bc5b1d05f3f3b7dddce495413bf96351748dc), [`e1edc5b8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e1edc5b82fb76dba2462612902251d33a39ae9c0)); the process census and control exchanges are
  bounded by the control deadline ([`14aea498`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/14aea4989ee6f76b3f7282722d5e7a6f5fdf30b6)).
- **Bounded same-worker source admission** (#105): an overlapping source claim on the chosen worker
  is retried within a bound instead of failing at once ([`a41edf07`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a41edf0787af77925ced39cd0709ac41345cfc4c), [`0f5694ce`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0f5694ceeb7e4cfc9ceee4c495938b181d7e8d24)).
- **Exact runtime admission** (#106): `--require-toolchain node@VERSION` / `bun@VERSION` (an alias
  of `--require-tool`) is validated by the shared grammar, enforced against reported versions
  before ranking, and rechecked on the cache-affinity fallback
  ([`63e564e8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/63e564e8fb1dbd5fb87f2e13c1e11df6c88805e5), [`4e8fb2d9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e8fb2d99e28b0d657357a3561e8461732f85213), [`6895750b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6895750bc6a8b193bfb42ea44b1fcbe54060a913), [`13659e58`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/13659e58570866c172dd8823da31613517d720a4), [`60b078fc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/60b078fcab4c9a00afaf6d7436d573d91a62c461)).
- **Retrieval and recovery** (#107): staged outputs are checksummed so same-size, same-mtime
  corruption is not accepted, and free-space credit budgets whole replaced files
  ([`9347cb05`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9347cb051f23c6d2c30e41d0fa772dc24259a14f)); an interrupted ENOSPC publication copy resumes after verifying the retained
  prefix, and a vanished or symlinked stage is refused ([`96ca9bf3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/96ca9bf33e4f02a765eb502d06c232cfb1cfefb2)).
- **Supervisor robustness:** terminal refusal messages cannot block on an abandoned stderr pipe
  while holding source locks ([`181b61ef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/181b61efa8c318529d936ea00eafeba9337f5e2d)); systemd and bus control output is captured as raw
  bytes before parsing, so NUL-injected output is refused ([`2be8b599`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2be8b59902b73f4322fd2b792eeff65478e8af9b)).
- **Cargo path dependencies honor `workspace.exclude`** (#72, [`37dba8eb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/37dba8eb26bda0cb17f005cc48c3406cd28a40f5)).
- **Quieter dispatcher logs:** decision-latency budget and panic-threshold violations log at most
  once a minute per kind, with a suppressed count; the Prometheus counters stay exact. css logged
  1,245 such ERROR lines in two hours ([`ad7add8d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ad7add8dc2c285b6aa9362aaca4a819c3d1eb72e)).
- **RABS sidecar:** dependency hashing is bound to the observed file generation, and warm
  dependency inventories are admitted without background deferral
  ([`4a3f0f2a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4a3f0f2a022b891a0e365a0c6d25c4c3aa82af6e), [`d0670654`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d067065404474b360a44283d856075524ba1d45b), [`7950fcf4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7950fcf421a2c69b860f0a3a670689cd8e4bf9e5), [`7b435e56`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b435e56c78a814aebb832503e391ec1aa109b5f), [`4c3e5558`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4c3e5558c78f616a493f0d0f36c78a4ad3d21581), [`42747f21`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/42747f2136f0ef0cc5037ed92681957fbd74249d)).
- **Tests:** a cancellation transport fixture no longer races a loaded Mac ([`cdcab831`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cdcab8314a7742967af4770861ce4260fe09989f)), and
  two over-escaped control-capture assertions are fixed ([`ae17d5db`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ae17d5db94dc1151350f06cb0c703781b4613d59)).

## 2.1.23 — 2026-10-14

Selection stops sending a project back to a worker that still holds its failed build's source,
workers stop falling out of rotation for good, the worker sweep reads the disk once instead of
once per pass, and automatic cancellation stops hammering workers over SSH. Worker shell
protocols work with the uutils coreutils every fleet host now runs. Updates stream and resume
their downloads. Linux builds run under an owned-group supervisor, and worker dependency
preparation, source ownership (#105) and recovery delivery (#107) received a large batch of
hardening.

- **Selection skips a worker whose failed build still owns the project's source** (`bd-jqhno`).
  After exit 102 (artifacts not retrieved) or 130 (interrupted) the client lease keeps the
  worker's source claim for recovery, but the daemon released the slot and with it the
  same-project exclusion. css re-picked that worker for the project's next job for 15-21 min,
  and the worker's registry refused each attempt: 424 refusals in a day, each holding a slot
  and a sync. A failed remote build now fences (project, worker) until the dispatcher's lease
  no longer owns unretired source, at most 25 min ([`2a8f44bd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2a8f44bde2a0d12663fe4b5122eb06dc8fea0d0b)).
- **Worker shell protocols run under uutils coreutils.** `/usr/bin/{ln,timeout}` on every
  fleet host is uutils 0.10.0. It refuses a repeated flag, so the alias-namespace topology
  wrapper's `ln -T -sT` failed every initialization ([`d9951475`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d9951475468b4a267a6ba58fa3596529219afb8b)). Its `timeout
  --kill-after` kills only the direct child, not the process group, so TERM-resistant namespace
  and control-exchange descendants survived their deadlines holding locks or pipes. Both
  timers now prefer GNU's `gnutimeout` ([`0f2a111a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0f2a111a90ccd8db16d564b51ab5915554691924), [`29b1c7c9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/29b1c7c906da2296b59413790c7b1702a02b34f6)).
- **An E104 quarantine clears once the worker-side record is gone** (`bd-sh0tr`). It cleared
  only on a `verified_dead` probe, which needs the worker's process record; the orphan
  watchdog, a build's own completion or a reboot removes that record, after which the worker
  stayed disabled on that dispatcher for good (vmi1156319: 41 h on csd). The kill probe now
  reports `RCH_E104_KILL=record_absent`, and rchd clears the quarantine on it once the
  quarantine is older than 6 h, logging which evidence cleared it ([`0a58a503`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0a58a5038c98b93bafb6e761df90d7a6e7bd4af2)).
- **`rch self-test --all` works** (`bd-57nk9`). Every worker ran against one project tree and
  overwrote the others' marker, so each test failed its hash comparison and slept into a
  timeout. Each worker now gets a private canary project; with an operator `--project` the
  workers run one at a time. "All" skips disabled and draining workers unless named, and a
  bare `rch self-test` picks the first worker that is not admin-disabled ([`bd3bf5a5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bd3bf5a594136782da7462654e59790fcee98895)).
- **The worker sweep walks the mirror root once** (`bd-2bsz0`). Each pass (per-job TTL,
  pooled TTL, byte cap, pressure) walked `/data/projects` to depth 8 again: 350-440 s per
  walk with a cold dentry cache on a worker with 684 mirrors, and sweeps hit the 1800 s limit
  8 times in 14 h. One walk now feeds every pass, which selects its names from the list;
  `rch gc --dry-run` uses the same walk ([`124620de`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/124620de8bff51a3303ecf329769cfca8ec00322)).
- **A sweep survives another dispatcher's removal** (`bd-o9voz`). A candidate that vanished
  while the sweep waited for the registry lock made the whole sweep exit before its pressure
  pass. It is now skipped ([`02c8fa0b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/02c8fa0b80e21e6f6e3cbe47dc9e218cf9e33c6e)).
- **Workers with an unwritable source registry are excluded** (`bd-5ojmb`). Health checks
  probe create, write, rename, read-back and cleanup in the real ownership registry instead
  of trusting an SSH echo, and a confirmed write failure (EDQUOT, ENOSPC) takes the worker
  out of selection immediately ([`36e5cbb5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/36e5cbb586cf820ac94cd4e6c5990610d8699f62), [`a6df23de`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a6df23de2726b522c1d4c21d896995febb3189d2)).
- **Automatic cancellation backs off** (`bd-r1kcc`, `bd-5ojmb`). The stuck detector
  re-cancelled lease-fenced builds every 5 s tick, about 2,000 SSH round trips an hour from
  css. A cancellation that has no process-group record skips the SSH it cannot use
  ([`fdddb7ea`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fdddb7ea4a9b86b9ef013ac13adf96ad8ab2feb4)); unconfirmed retries wait 30 s doubling to 300 s ([`0cc77eeb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0cc77eeb3f5e18fa75df02e6cfe0f3adefeebdfc)); at
  most four cancellation waits run at once, one per worker, without stalling observation
  ([`0fdc1477`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0fdc1477e11fe6b2328639e914560987f1397b01)); and a change to the build's client lease wakes a retry early
  ([`523f4f75`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/523f4f758b2d6ddeaf39d2a3781b1648a165e4bc)).
- **Updates stream and resume downloads.** Release assets are streamed rather than buffered,
  and an interrupted download resumes with an HTTP range only under a strong ETag and exact
  size ([`19b7c542`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/19b7c5423d12514c0f25452a8e2169663f3ae519), [`cc66e6da`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cc66e6da09cb58dee6ba971059b758793329bcc8)). Files are flushed before checksum and signature checks
  read them (#108, [`006d8212`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/006d8212f800640efa2b033465c930cc0fc8771c)). Minisign verification streams in 64 KiB chunks, and
  Cosign is bounded to 120 s and 1 MiB per stream ([`07fe6c47`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/07fe6c475726c8cf8623f4c77506fecc6d73f34a)).
- **Worker dependency preparation.** Node and Bun preparation runs inside the owned workload's
  environment, timeout and process group ([`6ed0182a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6ed0182a2e1e2fcaa79d50ea06a5509d64d744c0), [`f9b53b63`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f9b53b63c35e5f79613f97695ef8f963e87806d4)). npm/Bun workspace
  member manifests ([`be6e788b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/be6e788b4b7100225fdbb381369a3c82e1b2dad3), [`b5771189`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b5771189282d63e7705d0cfb28c03c44796eb397)) and pnpm workspace declarations, member
  locks and `.npmrc` ([`409175b6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/409175b6e89615355668e80c8615754ab4d8ad27), [`8cc2c7cc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8cc2c7ccb572d9d52b60bdec71a7546521260243)) are part of the dependency cache identity,
  so a member edit cannot reuse a root-only stamp.
- **Linux build supervision.** Ordinary Linux build groups are supervised through confirmed
  teardown without a systemd slice ([`02f769a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/02f769a94027043a703c2370e32c52703cbce743)); a record is launched at most once
  ([`062b3698`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/062b36981363eb044ca616de174b9b0d75b59e25)), and a claim that cannot be created reports a never-started refusal rather
  than "already owned" ([`137e3f36`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/137e3f36e66e11bd87b07ae08791525aff1be1f6)); a deadline kill is confirmed by census when the
  group's own watchdog got there first, instead of being reported as an unconfirmed
  completion ([`335b65fe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/335b65fea25d3ba8695d4ef969db8e667a9c5620)); cleanup authority survives receipt loss
  ([`a3cd3ad6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a3cd3ad6a2435bc4b81d6ff504d0337798c6ac25)) and census failures ([`df9f8758`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/df9f87586ecca91fb822e058549ffaea0b5d0576)); workload stdin survives owned
  background launches ([`48a4a925`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/48a4a925d439b245d484bf810a699c910abb49c0)); scoped execution fits nested shell argument limits
  ([`0dbfe957`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0dbfe95799d601a731833ef4f4d971c862a5eb8b)). The wrapper bounds post-compile output completion to five seconds and
  refuses lost stdout/stderr delivery with exit 122 ([`0db65415`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0db65415be495929bf29eb3bdcac7842916c0b4a)).
- **Source ownership** (#105). Namespace admission gets its own 15 s worker deadline
  ([`129c19b5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/129c19b52a1c6a2ff1e960d5453529b04237059f)), alias namespaces stay out of durable build roots ([`03d95f16`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/03d95f16048d89144798f5255ac4db7a097fa964)),
  alias writes cannot race ([`3ef75937`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3ef759377db38dc035232ef462653687b825047b)), and namespace process groups are retired and
  their ownership verified before readiness or teardown ([`31c97a60`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/31c97a6021dde462de4ca7038061d62693172b1f), [`be2d753d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/be2d753d4e5eab6ed5985543ee78d4fb9b5f07ac)).
- **Recovery and retrieval** (#107). Retrieval staging is space-aware with durable timeout
  extensions ([`4a07a91f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4a07a91f32b1fb95cd08a7f172126daf6bbbe4ac)); Windows retrieval archives spool on the staging filesystem
  ([`60cf5196`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/60cf519658d528f5f273a01f10e2521c0fb273f0)); retained Make artifacts can be refined with
  `RCH_RECOVERY_ARTIFACT_EXCLUSIONS` ([`3b4eab3e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3b4eab3ed954407d459a6c6fd32e2a8fabb541b2), [`b5d53692`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b5d53692242462c4866fc6e295a3fe5acbae8569)); delivery checkpoints are
  validated before terminal handoff ([`61ce6cdf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/61ce6cdf0e7de3829d3b3d0db07e1c177e909e2c)); zero-valued adaptive transfer budgets
  survive an extension ([`078e82cc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/078e82cc1c1ac61c2879b29bc71e60f111aa6b58)); a record from before a worker reboot settles as gone
  without signalling a reused process group ([`812d6a97`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/812d6a977802041537c3748e83a14e88a333481a)).
- **Exact Node and Bun runtime requirements** (#106) are part of capability assessment
  ([`8764f2c1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8764f2c14ad3b05d1c8816d3ee6bbe6772e460e9), [`48b53be5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/48b53be5f0b71ae4891d293597846f5007b21acd)).
- **`rch fleet deploy` reports another platform's worker as skipped, not failed**
  (`bd-ztpbq`), so nightly installer runs stop counting macOS and Windows workers as failed
  deploys on Linux controllers ([`36d166a7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/36d166a7a7a63a80f402f89d25d4f3fa42104508)).
- **The owned-source Cargo config guard matches by physical path** (`bd-ql5bu`). A remote
  root reached through a symlink (macOS `/tmp`, `/var`) refused every captured
  `.cargo/config.toml` with RCH-E413 ([`8261899d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8261899d0690b571f40b4bcec48dc3cc22d76b04)).
- **Benchmarks** (`bd-uerk9`): the daemon ingests complete worker benchmark evidence and
  refuses truncated or invalid reports ([`5f1f9072`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5f1f9072652dc6635b10d207647dfd27590a988d)).
- **RABS sidecar:** installed-output memo identities are bound to verified bytes, compiler
  captures stay pinned through acknowledgment and publication ([`2d68f7b2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2d68f7b2347969f3e151ed374a62e3d3ad667c2c), [`14897b83`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/14897b83ca6e5b6c818a77d011faca1f840ce0c0)),
  and a self-starting cargo subcommand serves the live dependency cache, waiting for cold live
  facts before bypassing a first build ([`83639d5b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83639d5bc4a4a4e43f0f6585b8816cdc6eacb594), [`0b1d206b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0b1d206b452acaad584379071a5ef04d27229e5e), [`a16a9039`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a16a9039515d21133cdc175257ebe4d11f39c3bb)).
- **Tests.** The Python harnesses tolerate ananicy (process aliases, default scheduling under
  cargo) (`bd-gjcnk`, [`5cc7085c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5cc7085cd6c5167a016c3a28d3a83c542c19a06c), [`e21703cf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e21703cf54cb7a25292c3da3b5a3ffe23ff46944)), and `cargo test -p rch --bin rch` passes
  on macOS (`bd-ql5bu`, [`0afc8cd3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0afc8cd3b2a48678029bac83505d57aaee73f9e6)). Fixtures that predated the boot check follow it
  ([`025ef543`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/025ef543dd919782402f3e02a4b8903bcd021b56), [`9c54d025`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9c54d025a303ef6fa0bfebf718f7852a45570cf2)).

## 2.1.22 — 2026-10-13

Starved workers are now actually reclaimed: the cache sweep reaches a worker that placement has
zeroed even while its last builds drain, and the worker-wide reaper evicts idle target
directories under disk pressure, including each project's default `.rch-target`. Worker-side
scripts parse under macOS `sh`, though Darwin workers still cannot launch a build.

- **Disk-starved workers are swept while they drain** (`bd-20ka9`). The cache sweep required
  a worker with no used slots and an idle interval. A worker that placement has zeroed for
  free space still runs the builds it already had, so the sweep never reached it: an hour
  after 2.1.21 reached every dispatcher, one cycle checked 15 workers, cleaned three idle
  ones and freed nothing, while two starved workers held 51-53 GB under the sweep's base. A
  worker whose pressure is Critical for free space is now swept regardless of used slots.
  Critical for I/O saturation, memory or stale telemetry still waits for idle ([`f0f9966e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0f9966e3e19aa76e52f909d870e81cb6fa8f9d7)).
- **The worker-wide reaper evicts under disk pressure** (`bd-20ka9`). It had only TTL
  windows (hours per job, days per pool). While the sweep root's filesystem is below the
  placement line (critical ratio plus two points), it now evicts target directories oldest
  first until the worker is back above it. It re-measures free space before each removal,
  takes candidates on the root's own filesystem only, and applies the 1 h idle floor rather
  than the TTL window (one starved worker held 67 GB idle for an hour or more but 7 GB idle
  for six). Both liveness gates and the source registry still apply, and removals log with
  the `pressure` trigger. It acts where the reaper is enabled
  (`RCH_WORKER_REAP_ENABLE=1`) ([`ec3d8a0c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ec3d8a0c30f3478a1f722bebf3289aef24a07dee), [`f0f9966e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0f9966e3e19aa76e52f909d870e81cb6fa8f9d7)).
- **The default `.rch-target` is collected as a pooled directory** (`bd-20ka9`). The hook
  builds into `<mirror>/.rch-target` whenever the caller forwards no `CARGO_TARGET_DIR`.
  No sweep matched that name, and workers held up to 50 GB of them each. It is now
  classified as pooled: the pooled TTL pass, the pressure pass and `rch gc` cover it
  ([`ec3d8a0c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ec3d8a0c30f3478a1f722bebf3289aef24a07dee)).
- **Worker-side scripts run under macOS `sh`** (`bd-nat0c`). bash 3.2 misparsed a `case`
  arm inside `$(...)` in the source registry and a heredoc inside `$(...)` in the
  process-identity protocol, which every remote launch, cancellation, recovery and cleanup
  script embeds. BSD awk cannot hold NUL, so the registry's overlap check refused every
  root. `realpath -m`, `mv -T` and the `/proc` uuid have portable paths (GNU coreutils'
  g-prefixed tools when installed, `uuidgen`). Linux behaviour is unchanged
  ([`6c7e3879`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6c7e38795da4e1dcb86861ed1f235cd4e031e28a), [`ee50e11d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ee50e11def10b66628adc75910a49b265f428257), [`d901a6f5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d901a6f508415b1a6845eb7fd1b799ddc5ac25fb)).
  **Darwin workers still cannot run a build:** the launch needs `setsid` and Linux `/proc`
  process identity.
- **Recovery keeps process ownership it cannot disprove.** A zombie group leader with live
  threads still owns its lease ([`e7a18a05`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e7a18a05120b9eb56df11af879843afd8313b4d1)), release needs kernel evidence of absence
  rather than a missing stat ([`82781afa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/82781afa1ecf6d93b2bc8a03e2354751dea5f579)), and an authenticated cgroup scope is still
  stopped when the process census fails ([`9427ec21`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9427ec21bb14da354910ec5cea4bae5de5df6a9a)).
- **Source recovery completes interrupted claim transitions** on retry and refuses
  contradictory terminal records before acknowledging anything ([`89d47f07`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/89d47f0728819808b658ff307f5f072768d2b5d9),
  [`56b5f378`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/56b5f378fc835cf42e682b1b59c53a2646b84286)).
- **Worker dependency preparation is coordinated.** Bun/Node preparation is serialized
  across processes under a private lock, bound to the manifest and lockfile bytes it
  observed, and uses the installer the lockfile selects ([`78e99ad0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/78e99ad07364a46a302ae22dba324e3d60c77a46), [`9dfa7abc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9dfa7abc0a8a2c046e551820f845bfd69f1b601b),
  [`998f97e6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/998f97e61ce058817f54f7c27fe08d76bca7d9a0)).
- **Scoped builds** (the opt-in receiver execution policy): cancellation and recovery are
  bound to the whole cgroup, and a scope-aware supervisor carries deadlines and complete
  cleanup ([`fa064a64`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fa064a64c08780d465e8d944def0c5192a763e1a), [`6e802394`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6e802394b98adcbb78c41b5f58176a8632978b45)). Its systemd exchanges are bounded and reject
  failed responses ([`849846b0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/849846b06f7fc1e6894a998babcd07f7bac8bf2d)).
- **Worker output completion is bounded.** After the foreground command exits, the worker
  waits five seconds for pipe EOF instead of forever when a descendant inherited the pipe
  ([`ceb2f858`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ceb2f85885f2262d8cea82bd93f68bcb6cd7c765)).
- **Temporary DNS failures are retried** for SSH and rsync; permanent resolver, authentication
  and configuration refusals are not ([`2a8a897b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2a8a897b13357fc9addb5a3c0d7b8b2677343115)).
- **Benchmarks** (`bd-uerk9`): automatic Cargo measurements run in fresh private projects
  instead of `cargo clean` on shared state ([`ad47b90f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ad47b90f87336c6e21a37204e682aecc266b5aa9)), and a paired serial/parallel
  rustc workload with an `rch-parallel-benchmark` CLI is available. It does not change
  placement ([`055e5cdb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/055e5cdb6acd9e7dae252aaaa6bf9fbbe53daa07), [`61dce9d5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/61dce9d51d1a677c6e470385a4cdb8928345b018)). The worker emits the complete benchmark
  evidence its score was computed from ([`3f3ba961`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3f3ba9614fb38a1c660c2081b0554483dd0811f2)).
- **Source ownership** (#105, opt-in): a pre-grant contention verdict with a retry driver
  that drops its descriptors before waiting, and create-only topology initialization under
  the registry mutex ([`335f5614`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/335f56149cc1967207ad87a31ea46d33153536ed)).
- **Remote-command futures are small again** (`bd-uz82c`). An inline 16 KiB read buffer made
  every future that runs a remote command about 33 KB, and in debug builds the pipeline's
  poll frame reached 1.76 MB and overflowed the 2 MiB test-thread stack, aborting the whole
  rch test binary. The read buffers are heap allocations now ([`eaf19dac`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eaf19dacdff4d8b64a377e0a8c9dfad7e3835945)).
- **Tests.** The source-lock holder suite, red since 2.1.21, is ported to the
  release-while-waiting acquisition it tests (`bd-n0bu8`, [`ab96f771`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ab96f771d0d47792f366caab238ba8dbebbda6d7)).

## 2.1.21 — 2026-10-13

Workers that dropped below the disk-pressure line now reclaim their own caches, remote build
deadlines and orphan cleanup work again, and builds refused before admission no longer leave
dead leases. Workers now refuse a build whose requested toolchain they cannot run, instead of
compiling it with the default compiler.

- **Workers starved of slots reclaim their caches** (`bd-xxck3`). rchd gives a worker zero
  slots at or below 5% free. The cache sweep escalated to oldest-first eviction only below
  10 GB, and otherwise kept everything younger than 72 h. On 387-906 GB worker disks that
  left a 10-45 GB dead zone: a worker took no builds, so nothing replaced its caches, and the
  sweep reclaimed nothing (css queue-timed-out ~466 builds/h on 2026-10-13). The sweep now
  evicts inactive caches until the critical ratio plus two points (7%) is free. Placement
  thresholds are unchanged ([`e8cbf0af`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e8cbf0afcb2a67130758e430c638797311cf22b8)).
- **The cleanup retention guard tolerates busy temp dirs.** It now looks up each ancestor's
  `.rch-retention-v1` marker directly. It used to list every ancestor with `find`, and a sibling
  deleted between `readdir` and `lstat` in a busy `/data/tmp` failed the candidate closed, so
  the sweep reclaimed nothing on exactly the workers it must reclaim ([`bb2aa0f4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bb2aa0f46cdd0d361ed518ee6fabf72ab9f0bbab)).
- **A build refused before admission retires its lease.** When the daemon answers without a
  worker (queue timeout, no admissible worker, restart barrier still closed), the hook now
  records `failed_before_admission` and acknowledges the lease before the local run. The
  open lease used to block `rch daemon restart --drain` for the whole local fallback and then
  stayed a dead "queued" journal; `rch jobs attach/cancel` report the new state ([`0409582b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0409582b235fb3730472dd68dbcd0b177399b8c4)).
- **Remote process cleanup is fenced and thread-complete.**
  - Observations are fenced to the active PID namespace ([`aded4fba`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aded4fba0e91a830f45625e5caa9ac63130e63eb)), including from
    subshells such as the build watchdog's timer ([`e8b0b19e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e8b0b19e928c7ca1b969ccdebde662506cb525cd), [`84a060fb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/84a060fb97ad18e1249dac6b5f227455a107941a),
    `bd-bv202`).
  - Cleanup evidence covers every live thread, not just process leaders, so a zombie main
    thread cannot hide a running compiler ([`be002dc0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/be002dc0656982ee875a765afa2a550d3f7d60dc)).
  - Cancellation keeps authenticated group authority through TERM escalation when TERM
    removes the recorded leader ([`3f47eb68`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3f47eb6835854c9d17e5630bc59b9db507c09f42)).
- **Workers refuse an unavailable toolchain.** The worker's default-compiler fallback after
  a failed toolchain preparation is gone, and an installation only counts once a fresh
  `rustc` probe runs. The caller retries elsewhere or falls back with the requested
  compiler ([`3d79aa0c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3d79aa0cba3f9b800ad716db7cb9648a58cbde40), [`6d545d52`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6d545d522bd55316dc604b51d35e909983cb92c2)).
- **Optional receiver-side execution policy for tracked Linux payloads** (GH #104, partial).
  `/etc/rch/worker-execution.conf` or `~/.config/rch/worker-execution.conf` (`version=1`,
  `nice`, `systemd_slice`, `systemd_manager`) is enforced before the launcher records process
  authority; any failure refuses the launch. No policy file keeps the old behavior
  ([`4e55351d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e55351d1375f73924ebab7e0e374db0ef0adb66)).
- **Staging backend for GH #104 (not wired yet):** an invocation-owned, journal-roundtrippable
  source layout and a guarded rsync receiver. No build route uses it ([`7bb0f130`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7bb0f1309e212c35699c263daadc8e6cfea5d684)).
- **SpeedScore tells machines apart again** (`bd-uerk9`). Normalization no longer saturates,
  CPU is scored from measured throughput, missing measurements are excluded, and rchd
  recomputes scores from raw reports. Scores from the old algorithm are invalidated and
  re-benchmarked after upgrade ([`ad0d0d9c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ad0d0d9c5e303bbe24844f16a93cd8adf27b03a1), [`cef5b73e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cef5b73ef1e4a08384cfeac5eb010191a06644ef), [`9e12ef41`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9e12ef41aed2356cd09641508a8100f16c2bfc85)).
- **Speed gate hardening** (#103): it fails closed under macOS compressor or load pressure
  ([`7ac61b15`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7ac61b15fa9afc45ddfb7f0fadb76dde156f66cf)); explicit remote placement, worker pins and `require_remote` always win
  over local timing ([`39572fe8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39572fe896448588e539227b74b3642e5aa7fcee), [`5eebd8ba`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5eebd8ba7ee84a43f74798d46753e985972f80b3), [`5c986bd9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5c986bd9c7a9857be0ccb40cfdff82becfc1a424)); shim v7 marks only its own
  fail-closed default ([`af141ee6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/af141ee6a65a9b4a5542ff3ec7d678fff391c43c)).
- **Source locks no longer convoy.** Native and GNU lock plans release a partially acquired
  closure before waiting ([`53a85a3e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/53a85a3e14aab577f4721d0e94d655cd769e2bc0), [`8b475843`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8b475843bbf6c37a480d44ea67a304c8b5500c42)).
- **Recovery and journals.**
  - The live wrapper owns its job journal for its lifetime ([`ed3cc816`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ed3cc816b44d6cd2238f0c977eaf04cfe99d6ba7)).
  - `rch jobs` trusts job status only from an HTTP 200 reply.
  - Cache cleanup honours checked source retirement ([`13da097f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/13da097f5ea47fd9ad8cea43a82dc11aa856b362)).
  - Homebrew rsync file-flags directory metadata passes the source barrier ([`7a2a0702`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7a2a07021b42095f6525447f5a58e31acd83d72d)).
  - macOS rchd retires recovered queue rows whose dead owner's PID was reused
    ([`ad0b11c1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ad0b11c170a12c26cbbfb558fda607bf8283e43c), `bd-21h25`).
  - A wrapper that waited out a restart drain returns to phase `admission`
    ([`382ca376`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/382ca37639684bf0044fd7706f044bef92a58760), `bd-d7f8q`).
- Gate and test fixes: the unix clippy gate ([`62542741`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6254274174f44ef41a6650787a1071cdd5088fe1)), ananicy `SCHED_IDLE` in the
  receiver-policy harness ([`75b9defe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/75b9defe30acb471b753cbc2c3a5a56416fb7362)), and macOS-only fixtures ([`437137d8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/437137d8b292648fa8bb5096d3a39e39edc5bf73),
  [`203c03f0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/203c03f078db3e4a30adb03a08d599803552d723)).

- **Known at release:** `rch/tests/source_lock_holder.rs`, the pre-53a85a3e holder suite, is
  red against the new release-while-waiting lock semantics. The new `source_lock_admission`
  suite passes (`bd-n0bu8`).

## 2.1.20 — 2026-10-13

Daemon restarts no longer fail the builds that arrive during them, Macs get a draining
restart path, and scratch clones offload with only `RCH_CANONICAL_PROJECT_ROOT`.

- **Builds wait out a daemon restart instead of failing.**
  - `rch daemon restart --drain` closes admission for its drain window. Every build that
    arrived then failed outright. The 2.1.19 rollout failed about 30 builds on one
    dispatcher alone.
  - `rch exec` now waits, polling once a second for up to 600 s
    (`RCH_RESTART_ADMISSION_WAIT_SECS`; 0 restores fail-fast). It rides out the moment the
    daemon is gone between processes, refreshes the job lease, and prints one waiting line
    (`bd-o6kdp`, [`fae0a9e9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fae0a9e9e41a044a58a2b92e9bf330eb0d324c30)).
  - A build refused because the barrier closed just after its check, or while it waited in
    the daemon's queue, now re-queries once admission reopens instead of failing or
    building locally (`bd-5pmwm`, [`93b7e104`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/93b7e1049fb4f79d3892aa4972daa0d3435952d5)).
- **Macs can drain a restart** (`bd-5pmwm`). On macOS, `rch daemon restart` now restarts a
  launchd-managed rchd with `launchctl kickstart -k` after the drain, instead of the manual
  stop-and-spawn that fought launchd's KeepAlive. It then waits up to 20 s for the
  re-adopting daemon. Mac rollouts can use `rch daemon restart --drain` like Linux
  ([`7f18af79`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7f18af79207154ea17fd50a823fbb7b92bb0ed2f)).
- **Scratch clones offload with only `RCH_CANONICAL_PROJECT_ROOT`** (`bd-xz7at`). The override
  kept the `/dp` alias, which is `/data/projects` on workers. Worker topology setup then
  claimed all of `/data/projects`, and every worker refused the build as an "unfinished
  overlapping physical source owner". Without `RCH_ALIAS_PROJECT_ROOT` the alias is now
  `<canonical>.rch-alias` ([`ff1d34c7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ff1d34c7285affe165072351c57bcf259960a21b)).
- Tests no longer write fake projects into the operator's real timing history, which the
  2.1.19 speed gate learns from ([`4c62cb8c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4c62cb8c64561738cbb6f37fe98fc14b1368c16b)).

## 2.1.19 — 2026-10-13

A dispatcher that is faster than its workers can now keep builds local, bounded by local
slots and free memory, instead of always offloading. Also: interrupted recoveries retain and
verify complete Cargo artifact evidence, and the test suite and `cargo fmt --check` are green
again.

- **Opt-in speed gate: run a build locally when this machine's measured history says
  offloading is slower** (`bd-2spi4`). `compilation.remote_speedup_threshold` and
  `compilation.min_local_time_ms` were parsed and displayed but never consulted. On
  mac-studio (M5 Ultra) a cold `cargo check -p rch-common --lib` took 12.4 s locally and 143 s
  on a worker, yet every build was offloaded.
  - **Enable it** with `compilation.local_slots = N`, `RCH_LOCAL_SLOTS`, or `rch config set
    compilation.local_slots N`. The default 0 leaves behaviour unchanged.
  - **How it decides:** for each project and command kind, it measures one local run and one
    remote run. After that, a build runs locally when the local median is below
    `min_local_time_ms`, or when remote is less than `remote_speedup_threshold` times faster.
    A side whose samples are over a week old is measured again.
  - **When it runs locally:** only with a free local slot (lock files the kernel releases if
    the process dies) and at least 25% free memory. Otherwise the build offloads as before.
  - **Precedence:** like `general.force_local`, the gate outranks the shim's blanket
    `RCH_REQUIRE_REMOTE=1` and the dispatcher-role default. `RCH_FORCE_REMOTE`, a configured
    `force_remote`, `--job`, `--worker`, required tools, clean overlays, source receipts and
    Cargo JSON stdout all disable it.
  - **Inspect it:** `rch diagnose` reports the gate's medians, threshold and decision.
  - **Why not SpeedScore:** it cannot rank a dispatcher against its workers. Every host scores
    cpu ≈ 70 (`bd-uerk9`).
  - Timing samples are now merged across concurrent `rch exec` processes instead of being
    overwritten
    ([`de5ffdc5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/de5ffdc584dad80eee7b60b90bc2329ce38f6ee2)).
- **Recovery keeps complete Cargo artifact evidence across attempts.** An interrupted
  recovery re-reads the same attempt's retained Cargo stdout, remote root and remote project
  root instead of downgrading to glob policy. Corrupt or missing producer bytes refuse to
  re-baseline, and a worker's path spelling (for example a Windows drive root) is kept
  verbatim
  ([`21043623`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/21043623608a18a224aa3856faca486813129718)).
- **Tests and formatting are green again.** Three retained-Cargo fixtures used unnamed
  `--bins`, which output capture deliberately refuses, so they failed their own setup
  assertion. They now name `--bin app --bin helper`. Twelve unformatted hunks in
  `retrieval_recovery.rs` are rustfmt'd
  ([`95e07e1c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/95e07e1c55f21ec11f9be97891fc50faca4843e8)).

## 2.1.18 — 2026-10-12

Stranded-slot fixes from the 2026-10-11..12 fleet sweeps: three more ways a dead build kept
its dispatcher slots or worker source rights forever are closed. Also exact-worker pins and
verified compiler tools for `rch exec`, Go and `cargo xwin` offload sizing, and isolated
staging for source-content receipt builds. The test suite and clippy gate compile again.

- **Dead builds started under 2.1.16 give their slots back** (`bd-ilds6`). 2.1.16 did not
  record the address of the worker that admitted a build. After an upgrade, such a build
  reloaded from durable ownership with no endpoint. The stuck detector decided to cancel it
  every 5 seconds, but cancellation needed that endpoint, so the build was kept forever
  with four warnings per tick (two builds on ts1, held 34 and 37 h; an rchd restart does
  not clear them). When such a build is already proven abandoned, rchd now asks the
  worker at its current address whether the build's process record still exists. That
  probe never sends a signal. If the record is gone, the slots are released.
  `rch jobs cancel` now names the missing lease instead of printing a bare
  "No such file or directory"
  ([`ffcdb15f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ffcdb15f686644365eed63eb49692dbe48d94ae8)).
- **An empty `.cancelling` record left by 2.1.16 no longer blocks a worker** (`bd-t5c8p`).
  2.1.16 created the record before writing it, so a full `/tmp` could leave it empty. 2.1.17
  rejected every later claim operation for that identity as "invalid claim record", so
  `rch jobs recover` and `rch jobs cancel` could never retire the dead lease (two builds on
  ts1 and one on css, 44 h, 2026-10-12). For the cancel operation only, an empty record
  with no claim, pending, receipt or quarantine record of its identity is rewritten
  atomically with the content its filename binds and is then tombstoned as unowned
  ([`2f61575e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2f61575e51583a80b9f65754b32c7f45bb3e3e85)).
- **A remote supervisor that exits without a completion receipt no longer strands its
  stream followers** (`bd-t5c8p`). The outer shell polled forever while the followers held
  the inherited activity lock, which kept the worker's source fenced (ovh-b, 27 h,
  2026-10-11). The shell now waits for the supervisor, reaps the followers, keeps the start
  claim and logs, and exits 255 so the outcome stays unconfirmed instead of looking like a
  compiler failure. The diagnostic goes to the saved stderr log, so an abandoned SSH stream
  cannot block the cleanup. A workload descendant that is still alive keeps fencing
  recovery
  ([`dbb1123f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dbb1123fc49af1ffcdf4269cee641ccf1bec1995),
  [`9866736a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9866736a9bfe7602669324c67ad43e678c66b3fc),
  [`1a1ea1ff`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1a1ea1ffafeaa1c4fdc8b52b93dffeafaa4fa106)).
- **Terminal lease acknowledgement needs an observed result.** A lease is acknowledged as
  terminal only with an observed wrapper exit code or a durable recovery receipt. A
  repeated exit record with the same code is a no-op and a conflicting one is an error, so a
  daemon completion can no longer overwrite a command or delivery failure. Detached
  recovery keeps the opened journal directory and its lock through terminal reporting, and
  initial attach and recovery loads use the same no-follow, non-blocking regular-file
  reader as `rch jobs`
  ([`9af40089`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9af40089f150d69f77b423e436b2bfc21c5725e6),
  [`eef55b4b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eef55b4b148e3cba6650296353163846a62cb2e9)).
- **`rch exec --worker ID` pins a build to one worker.** The pin replaces project and
  environment worker preferences, implies remote-required execution, and survives
  recovery and capacity retries; if that worker cannot take the build, rch refuses
  instead of running locally or elsewhere. Not supported on Windows dispatchers
  ([`f600ba6e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f600ba6ea6855e37c9109f89f0ed9338231cf7fa)).
- **`--require-tool` applies to compilations, not just jobs.** A required tool narrows
  admission without changing the build's classification, Rust target or toolchain checks,
  and makes execution strict remote even when configuration forces local. These requests
  use new `/select-verified-tools` daemon routes. **A 2.1.17 rchd refuses them**, so
  upgrade daemons before relying on `--require-tool` for builds. Execution envelopes now
  carry an `admission` reference to the durable lease (build ID as decimal text), and a
  lost or partial stdout result exits nonzero instead of panicking
  ([`4e784ab9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e784ab9c99e49a702b24291eccef8b33ea84ffb)).
- **Go and `cargo xwin` offload.**
  - Go jobs reserve slots by kind (`go test` test slots, `go build` build slots, `go vet`
    check slots) and honor a literal `-p N` instead of Cargo's `-j` (#94,
    [`e59eca1f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e59eca1fd5f1efb0f9cc67a14b6ac8d2839d3f3e)).
  - `cargo xwin check` and `cargo xwin clippy` can be offloaded, and `--target=`/`--config=`
    options re-quoted by `rch exec` are no longer refused (#82,
    [`4bf4e3a3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4bf4e3a3fe33d31e8c7bc46ab7bb59a280d7f2b9),
    [`26595689`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/265956898f20ecbf7fde0a52f3e7fae4241aeca3)).
  - `cargo xwin build` and standalone `cargo-xwin build` get the same named-output custody
    and managed build directory as ordinary named Rust builds
    ([`dd26dda8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dd26dda80aa2e340d5c0ab99d73f925df5237054)).
- **Source-content receipt builds stay inside their own staging** (#100). The opt-in
  `rch exec --source-content-receipt` mode now preflights its private staging topology and
  skips convergence of the worker's canonical checkouts. Any upload that holds a durable
  source grant no longer runs age-based cache sweeps. On Linux, supported Cargo receipt builds use
  an owned source/target pair under `source-content-pair-<key>/` that keeps the
  path-dependency closure and workspace metadata, so the target directory can be reused
  between attempts. Its source container is retained, not deleted, after each attempt
  ([`8f7d4900`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8f7d4900b231fa8f877ad033b827ca74b7095e3a),
  [`ca97f13e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ca97f13e9b79ff00edf6e25d26bcd2d75b137398),
  [`9634ac6b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9634ac6beff6bb68c4e41fd59b439c7d3c87a761)).
- **Self-test verdicts fail closed** (#101). The load storm no longer reports a fleet pass
  it could not observe: it records every outcome and returns nonzero with
  `qualified: false`, and its report is delivered before the verdict. The returned-canary
  check fails when the artifact cannot be read or the identity marker is empty, instead of
  treating a read error as a present marker
  ([`eacfd719`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eacfd719bb2e479662c7d0c76b495667035f054c),
  [`6d32b0f4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6d32b0f45803140e2285c56760aea5e1d8255672),
  [`c2daa0f8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c2daa0f8981280a6f061915a2e4f022f15a826e0)).
- Smaller fixes:
  - Machine output separates encoding errors from delivery errors for JSON and TOON. A
    closed stdout fails the command without writing a second envelope
    ([`f600ba6e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f600ba6ea6855e37c9109f89f0ed9338231cf7fa)).
  - `rch init` creates `config.toml` and `workers.toml` exclusively, so a concurrent
    initializer's file or a dangling symlink is reported as already existing instead of
    being overwritten. Templates use the platform's default socket path instead of
    `/tmp/rch.sock`
    ([`5bf265c4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5bf265c42178fde26b4f4047457eed5c9d0d3172)).
  - Binding a managed Cargo build directory refuses a command that ends inside an escape
    or an unclosed quote
    ([`8d92fac1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8d92fac10bd9b43a0ef910794a5c6432966352f4)).
  - `install.sh` parses checksum manifests with CRLF line endings and blank lines
    ([`35048111`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/350481115500ec5492204b1d0e2b602c1d6d517f)).
  - The test target and `clippy --all-targets -D warnings` compile again; the 10-11
    merges had broken both (`bd-154du`, `bd-b6abx`,
    [`b2f01583`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b2f01583f5269ad9ec6437efdc89669308ace898),
    [`cdfc090f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cdfc090ff0c2c8c4d80a030e883d33fc24f3bb0f)).

## 2.1.17 — 2026-10-11

Recovery and admission hardening from the 2026-10-05..08 fleet sweeps: dead jobs give back
their worker source and daemon slots, full disks quarantine their worker, SSH stalls and
multi-key agents no longer wedge or lock out dispatchers, and `rch update` and
`rch daemon stop` fail closed.

- **`rch jobs recover` finishes jobs whose results never appeared** (`bd-t5c8p`, #87, #90).
  A dead job whose declared result directory did not exist failed recovery forever
  (`rsync … change_dir … No such file or directory`, exit 23). Its lease kept the worker
  source claim, so every overlapping build of that project was refused with "unfinished
  overlapping source owner" for 16–32h (css, 2026-10-08). Recovery now probes the declared
  directories first. A missing one is recorded as a failed result, never as success, and
  the original exit code is kept. The other results are still collected, and ownership is
  released. Entries that turn out to be symlinks or the wrong type are settled the same
  way, without retrying or following links. A job whose remote activity holder is still
  alive without a completion receipt is not covered yet
  ([`efd57745`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/efd5774545be218c6186b13d5d579cb787db3e92),
  [`ce4409c8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ce4409c8a985d12ab71d8a25465c73dad552c61d),
  [`bd930f30`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bd930f30c4e438e2744d154c8acd8fa6b1ee461a)).
- **Leases recorded with a trailing slash can be recovered** (`bd-4d1hs`). A project path
  like `/data/tmp/landing/c9-beads/` reached the durable lease verbatim. The source lock
  plan refused it, the wrapper died before preparing, and `rch jobs recover` refused the
  same root forever, so the daemon never got the slots back (9 phantom builds holding 24
  slots on one dispatcher, 2026-10-06). New leases record the canonical spelling, and older
  leases are canonicalized when loaded
  ([`efe7131d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/efe7131d1cf282a4473ba803d664916fddf8200d)).
- **Recovered jobs return their daemon slots.** `rch jobs recover` now reconciles the
  daemon's reservation for the build before it acknowledges the job as recovered. rchd's
  automatic lease recovery (2.1.8) worked through leases one at a time, so one stalled
  worker held up all the others. It now runs up to 4 recoveries at once, at most one per
  worker, oldest heartbeat first, and keeps per-lease backoff. It retries pending daemon
  handoffs, checks that each recovery actually finished, and reaps recovery clients that
  time out
  ([`4adefd36`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4adefd366af141b00e521b90860cb0f7f3b469c3),
  [`b313a080`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b313a08074d98cdef5a61b91e8988b4625e530fa),
  [`95e073b7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/95e073b777b03a4fe7c45ee52b58726ec9ad4cd4),
  [`46fda37b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/46fda37bdea0b5787721828ac8dbf8239a307c93),
  [`0e4e0fbb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0e4e0fbbc086dec5b897532ae74f191678530326)).
- **A truncated source claim no longer blocks a worker.** On a full disk, an interrupted
  write could leave a zero-byte or truncated pending claim in the worker's source-claim
  registry, and every later admission and GC scan on that worker was refused. Claims are
  now written to a private file, synced, and renamed into place under the registry lock. A
  malformed pending claim is moved to `quarantine/` with a cancellation fence that 2.1.16
  dispatchers also honor. A malformed active claim still refuses
  ([`c81d4d6e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c81d4d6ea304a3f5074354a4e62a530bc981418c)).
- **One failed SSH read no longer makes a finished build "unconfirmed".** After the remote
  command exited, the hook read the completion receipt with a single 10s SSH attempt. A
  transient failure turned a finished build into an unconfirmed one that kept its source
  ownership: a 15-minute frankensearch check on hz4 printed `Finished` and then fenced
  asupersync builds on that worker (2026-10-06). The read is now tried 3 times, waiting 1s
  and then 2s. A missing receipt is still reported at once
  ([`a84024a2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a84024a2c7d24045d4e31ce159f9bf383043e184)).
- **A worker that runs out of disk leaves rotation until it recovers.** Two cases now put
  the worker into a durable bypass on that dispatcher: a failed remote command whose
  stderr reports `No space left on device`, `ENOSPC` or `Disk quota exceeded`, and a source
  upload that fails with an rsync disk error on the worker. 2.1.16 counted the first case
  as an ordinary worker fault. The bypass survives rchd restarts. The worker rejoins after
  two consecutive recovery probes show at least 5 GB and 10,000 inodes free on every
  filesystem that failed (the remote build base is now probed too), and a canary command
  then passes
  ([`3633b38d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3633b38decd35cf6802a817aa9cc99d904362de5),
  [`d5cf2df7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d5cf2df749710a64565a58a04b480cc5a9f8fa95),
  [`58a4a074`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/58a4a074c42bb3fea13e7f25e0fa7518bcb97294),
  [`0e501a3c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0e501a3c2bd55d061cb9eb87e75151160152eba0)).
- **Placement steers builds away from workers without room for them** (`bd-wv746`). One
  `cargo test --all-features` grew its pool to 64 GiB on a worker admitted with 51 GiB free,
  and filled it. rchd now learns each project's disk footprint per command kind. It
  measures how far the worker's free space drops during builds that no other build from the
  same daemon overlapped, and keeps 8 samples for 30 days in `history.footprints.json` next
  to the history log. The requirement is the largest recent footprint plus 10%, at least
  5 GiB. When some eligible worker has room for it, only those workers are considered, even
  against affinity. It never refuses a build: if no worker has room, selection is
  unchanged
  ([`27a299bd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/27a299bd53034f4ab2f820a6e32a5d549dcacf31)).
  Projects can also declare a hard per-build budget with the new opt-in
  `compilation.disk_headroom_gib` (default 0, off). The budget is held in durable
  ownership until the build completes. It uses a selection route that 2.1.16 daemons
  refuse, so set it only after every rchd it can reach runs 2.1.17
  ([`7b6bdeaa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b6bdeaa94ac31c07a8b61a0aff263a21fccc921),
  [`f215cca3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f215cca39d88fc93d7d0964c17a1d84ad131c075)).
- **A worker stuck in SSH authentication no longer wedges rchd** (`bd-s528w`). When a
  worker's sshd stalled during authentication, rchd held a lock across the connect with no
  deadline for that phase and stopped serving for about 7 minutes. The worker's backoff
  also survived a change of host. Now one 10s deadline covers the whole connect: client
  capability check, authentication and control-socket readiness. SSH masters are child
  processes that rchd owns and reaps when a connect is cancelled, and workers are probed
  concurrently. Changing a worker's host, user, key or declared OS restarts its recovery
  immediately. Cancellation and completion go to the endpoint that admitted the build
  ([`6e699f6e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6e699f6e35ee1a044addc90b7a1b4b48461e64f6),
  [`04edefad`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/04edefadc05d4fe56b3cf07db48660b7ad168ac1),
  [`60ee09f5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/60ee09f55db8acce2c566bac1a90849c4d22bfd0)).
- **rch offers workers only the configured key** (`bd-ebszo`). rchd's cancel SSH offered
  every ssh-agent key before the configured `-i` key. One daemon had inherited a desktop
  agent holding 7 keys. It made ~600 failed authentications per hour per worker, hit
  `MaxAuthTries`, and OpenSSH `PerSourcePenalties` locked the whole NAT address out of
  those workers (2026-10-05/06). Every ssh spawn, including rsync's transport, now passes
  `IdentitiesOnly=yes` when the configured identity file exists. If the file is missing,
  the agent is still used
  ([`e0dc9f3c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e0dc9f3caebb689d0814b2fa3f5adc47abfaa102),
  [`10fcc004`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/10fcc004694477086cebaf55c7649f0e020f0e56)).
- **No second rchd from cron or a different `XDG_RUNTIME_DIR`** (`bd-hvos9`, `bd-mrug7`).
  From cron, `at` or a session-less SSH login, `systemctl --user` could not see
  `rchd.service`, so a hook-spawned daemon took the socket while the real unit waited
  (css, 2026-10-06). rchd now supplies `/run/user/<uid>` when the variable is unset, and
  defers to the unit. When the service and the shell disagree on `XDG_RUNTIME_DIR`, the
  hook finds the live default daemon and uses its socket for the whole invocation instead
  of starting another
  ([`27eaeb97`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/27eaeb97f6b25e77e578531db1f14d8025153252),
  [`2ae9b426`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ae9b4267805144e592194e4411afc0596f1ff81),
  [`9543f3aa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9543f3aacee857e7504af6bf2aa4b46c8029c46d)).
- **Free undersized workers take a build while another worker runs the same project**
  (`bd-d2jav`). The worker already running the project was rightly excluded. But its
  presence also vetoed every capacity-degraded candidate in the fleet, so free undersized
  workers were refused. They are now considered before job-mode queueing. Per-worker
  project exclusion, worker pins, critical pressure and topology checks are unchanged
  ([`77a8ce82`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/77a8ce82212779364c04c1fcd87bce3df3084661)).
- **macOS workers and Xcode jobs.**
  - Mac workers could not take source locks, because the lock holder needed GNU
    `flock --no-fork`. On Darwin it now uses `fcntl.flock` through python3 (the same
    `flock(2)` lock, so it excludes GNU holders), and it refuses with exit 73 when python3
    is missing. Linux is unchanged (#83,
    [`30f41346`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/30f413465748b79af07a94c9e0f23a85a6b6be4b)).
  - Direct `xcodebuild` and `xcrun` jobs had no inferred OS, so Darwin-fenced workers never
    accepted them. They are now routed to workers declared Darwin (`bd-nknnm`,
    [`78964643`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/789646435f8a159b294816dbed2a34f515f6d4fd)).
  - Leases and heartbeats on macOS dispatchers record the kernel's process birth time to
    the microsecond, replacing the second-resolution `ps` start time
    ([`3c3df8c6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3c3df8c6a74c5de47eebf5f5eb4a32071455e11f)).
- **Paths with spaces or quotes sync to the right place on rsync ≥ 3.2.4** (#91). Modern
  rsync passes remote arguments literally, so rch's shell quoting became part of the path
  and such projects landed in a misnamed directory. rch now passes literal operands to
  rsync ≥ 3.2.4, and keeps the quoting for older rsync and openrsync
  ([`399e50fb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/399e50fb980df0197000384baf52e97954b6b746)).
- **Missing build outputs fail the build instead of disappearing.** A transfer could
  publish one requested binary and silently miss another. Every expected file must now
  arrive before anything is published, for these commands:
  - `cargo build --bin …`. When the command has no message format, rch adds
    `--message-format=json,json-render-diagnostics` on the worker and hides the JSON
    records from the output.
  - Named `--no-run` tests and benches.
  - GCC/Clang `-o` outputs, including objects and depfiles.
  - `go build -o`, which can now be offloaded (`bd-ow7t6`).

  Recovery also refuses success until delivery completes, without recompiling
  ([`f9ff0f9d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f9ff0f9d52aa705a5e9c31ce33fb66561fe9a967),
  [`3b3d8eb9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3b3d8eb9b0003e2f72569f32f81825fef5e5704f),
  [`15490569`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1549056911569c3cf50d4a92823f90d05a5a2982),
  [`a7b3f53e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a7b3f53ecf8a1a847cb59a152e483e5ac90ab344)).
  `cargo package` and `cargo publish --dry-run` can now be offloaded (#86,
  [`8746567d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8746567d5b38a0be636e8246199aa1e20ed4faf3)).
- **`rch daemon stop` and `restart` never kill by process name.** When the daemon did not
  answer, they ran `pkill -f rchd`, deleted the socket and reported success. They now
  return an error and leave the daemon running; use the service manager or `--force`.
  `--force` on Linux now signals through a pidfd and needs python3 ≥ 3.9
  ([`f01c2322`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f01c232292646cf9307f0139953630805175f63f),
  [`513435f9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/513435f9038971b4d591a70ab12f2e1604a21932)).
- **`rch update` fails closed.**
  - It installs only when both the checksum and the signature were verified. A missing
    `.minisig` is refused unless `--skip-verify` is given.
  - Before stopping the daemon, it unpacks every binary and runs its `--version`.
  - It waits for an idle daemon (`--drain-timeout`, default 60s) instead of killing it.
  - It reports success only once the new daemon answers at the expected version.
  - Installs and rollbacks are serialized by a kernel-held lock.
  - The published `.github/rch-minisign.pub` now matches the key the updater trusts,
    69B3955C (#89).

  ([`15fa15ee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/15fa15ee7e04b3c332954f11b6e88654a5bd30ca),
  [`2209de1e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2209de1e99e369cc1d9c10c2b0d0f4fc5080ca71),
  [`541a0dde`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/541a0dde047ddc1454571a1442c0151d32fa6c93),
  [`3a737137`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3a7371376a25ffd8c373fd005c8ab0ffa9fb5fb9),
  [`21a08b89`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/21a08b8968f01705f8efd665b8350b20f9fcc367),
  [`d1bb3b0c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d1bb3b0cd3aec8274b4828c0a8e9f5760125b5ed),
  [`998d2fef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/998d2fef1c831c256a294dc472a20d022c420825))
- **Worker syncs no longer write into an editor's checkout on a dual-role host**
  (`bd-fbtws`, `bd-tali9`). A worker that is also a dispatcher keeps people's and agents'
  working trees at the canonical roots, and a multi-repo build from another dispatcher
  synced into them with `rsync --delete` (a Mac-dispatched cass gate ran in ts1's live
  checkout, 2026-10-09). A host that declares itself with `/etc/rch/live-checkouts` now
  refuses an upload into a Git checkout, into a directory containing one, or through an
  alias of one, before any setup or pruning runs. The build reports
  `RCH_SYNC_LIVE_CHECKOUT_REFUSED` and retries on another worker. Undeclared workers still
  sync into rch's own repo-convergence checkouts at those roots. Every worker refuses `/`
  and destinations containing `.` or `..` components
  ([`f0b96f07`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0b96f07423d74f7cbeae2b2a08f6749937d2669),
  [`203fdfa9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/203fdfa95fb5b677cc80169c433628879abf65b7),
  [`d7824ddd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d7824ddda95c9cb4626150876e80b51392525d10)).
- Smaller fixes:
  - A native source-lock holder whose requester went away no longer keeps the locks it
    had already taken. It stops waiting and releases them before handoff
    ([`2d7b2bdb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2d7b2bdb1a4510748f037fc71701a7479786166f)).
    Small plans and workers without Python get the same behavior from a GNU `flock`
    holder that keeps its descriptors in one Bash shell, when Bash 4.1+ is available.
    Before handoff, every held lock is checked again against its current pathname, and a
    plan that names one lock file twice through hard links is refused instead of
    deadlocking on itself
    ([`c079e91b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c079e91b44f9e0429522182bf6fdbc4ecff3992a),
    [`02c6bb0e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/02c6bb0e310588d435fe95530e30647c1da70f5e)).
  - `rch jobs` listings fail closed. A corrupt or non-regular journal (a symlink, FIFO or
    directory) is reported in `journal_errors` and is neither followed nor deleted; the
    listing then says `complete: false` and exits 1. Journals are read through a pinned
    directory descriptor. Each row reports `owner_presence` as live, absent or unknown,
    instead of treating a wrapper that looks dead as proof that it is gone
    ([`423f2abb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/423f2abb98a661bd644bc6b5bbcfd27c82eed196),
    [`d1f17ef4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d1f17ef41081afa2de339b568e3ffa8f33bf0c90),
    [`30abc7e1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/30abc7e1603b468535463cde322852083f8ec114)).
  - A closed stdout or stderr (`| head`, a vanished pipe) no longer panics rch. Job output,
    the incomplete-listing warning and the top-level machine error report the broken pipe
    and keep exit code 1
    ([`f0b96f07`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f0b96f07423d74f7cbeae2b2a08f6749937d2669),
    [`8a87d239`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8a87d23966424147d48eb664fa880ca2dc6ad2b8),
    [`395bc89d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/395bc89d2622fd79c59a3d178d9300676cc5cc69)).
  - Admitting wide closures costs the worker less. Linux source-lock plans of 32 or more
    locks are acquired in one native process, and source-ownership closures are indexed
    with a component trie instead of pairwise shell comparisons. In isolated local
    benchmarks, 256-lock readiness fell from 352 ms to 24 ms and a 256×256-root admission
    from 2.85 s to 0.17 s; these are not fleet measurements
    ([`7cf1cdb5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7cf1cdb5faa52d0cd7011c06d96101de5aa9409e),
    [`4f0dc015`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4f0dc015d553b539157893e9cccce943ef3e07db)).
    Large admitted trees are verified on the worker in one streaming Python pass, which
    fails closed, instead of one shell process per file
    ([`440bad3f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/440bad3fee93d9ffb51f76c7b3387940609803f9)).
  - Durable lease recovery waits for the daemon's and the delivery's acknowledgement before
    it reports a job recovered, and the hook's daemon auto-start no longer spawns a second
    daemon while one is starting
    ([`97bae78d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/97bae78debf37c9bceb63b68de452f9c14ebc80a),
    [`1a5419c2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1a5419c28fc130a03231517a002b380380977ef1)).
  - Literal Cargo command parsing (the managed build directory and `RCH_CARGO_JSON_STDOUT`)
    refuses a command that ends inside an escape or a quote. A shell reads a trailing
    backslash as a line continuation, so the argv rch would have recorded was not the
    command that ran
    ([`b2b39f57`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b2b39f57fe1a5ffbb9c5a8235279e6073ad4155b)).
  - `rch gc --apply` skips a target whose path cannot be embedded in a remote command (one
    containing a space, say) instead of collecting nothing on that worker. On vmi1264463,
    23 idle caches (20 GB) had to be removed by hand (`bd-kr4qb`,
    [`17b1e22f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/17b1e22f50ed72ee14611ca5813cb35c1bc3f658)).
  - A project's own `force_local = true` is no longer reported as "invalid config:
    force_local+force_remote" when the shim exports `RCH_REQUIRE_REMOTE=1`. Execution was
    already local; the wrong label inflated fallback warnings (358 a day on one Mac)
    (`bd-nfo8f`,
    [`47bde035`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/47bde035907220e1db2b48a01570b3cee4ff0067)).
  - rch-wkr waits up to 15s instead of 1s for the rustup inventory lock. On a saturated
    disk, concurrent health checks reported no Rust runtime
    ([`31b9f919`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/31b9f91915e7f1db1e972a31acebf417aba9ad1b)).
  - A build waiting in rchd's queue can reclaim its place after an rchd restart, without a
    fresh selection or a longer deadline. Queue entries written by 2.1.16 cannot be resumed
    ([`ddc52325`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ddc52325f6e8ad547a8a2e0f0dfa511a3942285a)).
  - A failover retry keeps admission ownership across lost replies. A lost reply can no
    longer lead to a local fallback, or let recovery mistake the previous attempt's
    completion for the new one
    ([`c6d93190`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c6d93190ff09efd86fc122982f93c0ecf4d90b57)).
  - The opt-in `rch exec --source-content-receipt` proof mode now verifies the worker's
    copy of the source byte for byte (#84,
    [`64075374`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/640753741b399467ed6a8c3c9c3b355ca8c7be23)).
  - Worker source-claim transactions resolve physical roots in batches (at most 64 roots
    or 60 KiB per `realpath`) instead of once per root, so the registry lock is held for
    less time. In an isolated 256-root benchmark, `realpath` processes fell from 512 to 8
    and the median transaction from 4.16s to 2.51s. Claim records, lock order and alias
    handling are unchanged, and 2.1.16 dispatchers sharing a worker are still fenced
    ([`81705328`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/81705328f8eb643a6bb1d05f8332b4cbd2fef928)).
  - Opt-in `RCH_CARGO_JSON_STDOUT=1` applies to `cargo build` with literal `--bin` targets
    and an explicit JSON message format. After delivery, it prints Cargo's JSON records for
    the selected binaries, with paths pointing into the caller's tree.
    `rch jobs recover --cargo-json` replays them for a detached job, along with the
    compiler's complete retained stderr
    ([`70ad4c0d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/70ad4c0dfb5438a03732a9f81b498d7a69f8a5ff),
    [`1da56848`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1da56848d73dfae2529926a23c5f31e76869d401)).
    It also covers `cargo test --no-run --test <name>` and `cargo bench --no-run --bench
    <name>`, and quoted literal arguments (spaces, apostrophes, Unicode paths) no longer
    turn it off
    ([`b54d9dfd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b54d9dfdff2180486a8f73b96cbd983e7c28e141),
    [`6a364d68`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6a364d682e6b62d89ed6e4b08e58effe233a7e5f)).

RABS (`rabs-*`, `rabsd`): work continued on the live dependency cache (`bd-k52xe`) and
related beads. None of it is in the shipped `rch`, `rchd` or `rch-wkr` binaries, and none
of it is enabled by them.

## 2.1.16 — 2026-10-04

- **Passing builds are no longer reported as failures when the dispatcher is
  loaded.** The hook allowed only 5s for the daemon to acknowledge a worker
  release. With the operator Mac at load ~110 that window was missed, and the
  hook exited 1 with "daemon release … was not acknowledged" even though the
  command had succeeded and its artifacts had been retrieved (3 of 7 test runs
  on 2026-10-01). Release requests now get at least 30s. Waiting is safe: the
  daemon acknowledges only after processing, and repeating the release of a
  finished build is a no-op. rchd now also logs a "Slow release-worker
  handling" WARN with per-stage milliseconds for any release taking 1s or more
  ([`47fa7192`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/47fa719257fe0936b92dffb45973e8384eff4c2f)).
- **`rch gc` finds and releases abandoned GC claims** (`bd-gyehj`). A GC run
  that dies mid-removal leaves a `fc-*.claim` file behind, and it blocks every
  build of that project tree with "remote retries exhausted". 16 such claims
  were cleaned up by hand on 2026-09-30 and 2026-10-01. `rch gc` now lists
  them (`gc_claims` in JSON). `rch gc --apply` releases one only when it is at
  least 6h old, its record is intact, and no process has a working directory,
  open file or argument inside its tree. A host where that can't be checked
  releases nothing
  ([`6aa3d0aa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6aa3d0aaafdb8b71c9a8048a44be1d07135c2fa0)).
- **Worker cache sweeps finish on busy workers** (`bd-mz7qk`). The periodic
  stale-target sweep used the 300s default SSH timeout and was cut short every
  cycle on IO-saturated workers, so their cache budget was never enforced.
  Sweeps now get half the reap interval (5–30 min), which is also the main
  way the stranded claims above were being created. They run at idle CPU and
  IO priority
  ([`ade05905`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ade05905302aa4913877d88887aa97708f4f33a2)).
- **`rch cancel <build_id>` explains its ownership refusal.** The refusal now
  names the wrapper that owns the build and the `rch jobs cancel <wrapper>`
  command that works. It also says that an abandoned build is released
  automatically after 15 min of silence if it never started remote work, or
  6h if it did
  ([`36f3e46f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/36f3e46f95750e06cf3df69252befe525be91d7e)).
- A timing-fragile rch-wkr inventory test is now deterministic (`bd-arhz7`)
  ([`7d6f5b8b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7d6f5b8b8a9d9ce95fd7690ea55bae00b5c5efa2)).

## 2.1.15 — 2026-10-01

- **A request pinned to a worker already running its project waits instead
  of being refused.** Pinning with `RCH_WORKER` already queued when the worker
  was busy, but a worker running the same project was refused on the spot.
  That was the largest remaining refusal class (~190 a day), and one agent
  retried 112 times in 19 minutes. The one-job-per-project-per-worker rule is
  unchanged, and the request never moves to a worker it didn't ask for
  ([`51a7c4af`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/51a7c4afc758820f040fd8b85356f9e2b589056b)).
- **Leases whose remote execution provably died are retired.** When the
  remote supervisor died without writing its completion receipt (reboot, OOM,
  kill), `rch jobs recover` refused forever, and the dead lease kept a worker
  source claim that fenced every overlapping build. Recovery now probes the
  execution's activity lock on the worker. If nothing of the execution is
  alive (or the registry is gone after a reboot), it releases the source claim
  and records a build error, without replaying the command
  ([`ab94bd32`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ab94bd32087d2b6fe2fc32ab6d0afaa6bc2f3c54)).
- **One durable wrapper can own only one live execution.** A second admission
  for the same wrapper id is rejected even on another worker or project,
  atomically under the history lock, so a lost-selection retry cannot run the
  same build twice
  ([`b0feda9d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b0feda9db456fad965f45b2f6d91fead4b9de5da)).
- **An unacknowledged worker release fails closed.** When the daemon's reply
  to a release is lost, the observed exit code is kept, the lease is marked
  release-unconfirmed, and a typed error stops failover or local fallback from
  replaying the command
  ([`559f387b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/559f387b8fc406ce64afcca96fca79d3279443d4)).

## 2.1.14 — 2026-09-30

- **A bad ownership snapshot no longer crash-loops the daemon** (`bd-tqmak`).
  Since 2.1.13, rchd rejects a contradictory durable ownership snapshot, and it
  already rejected malformed or truncated ones. Either stopped startup, and
  under systemd or launchd that became a restart loop that refused every build
  on the dispatcher. The snapshot is now renamed to
  `*.ownership.json.rejected-<unix-seconds>` byte-for-byte, and an ERROR names
  the reason and the builds it recorded as active (`id@worker[wrapper]`) so they
  can be recovered or cancelled from their clients. rchd then starts without
  it. Worker-side source claims still fence those builds' sources. Other I/O
  errors still stop startup
  ([`e78d5613`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e78d5613953629b5093b51eaa9944bde87936cd6)).

## 2.1.13 — 2026-09-29

- **A build whose wrapper died before remote exec releases its slots after
  15 minutes, not 6 hours** (`bd-axhoi`). A wrapper killed during source sync
  left a build holding 4 slots on vmi1152480 for 4.6 hours. Nothing could be
  running remotely for it, but it waited out the 6-hour bound meant for remote
  lifetime caps. Builds whose remote command started keep the long bound, and
  a lease that still owns worker source still goes to lease recovery. Also
  fixes wrapper identity on macOS dispatchers. The identity check expected the
  Linux form and split a macOS identity inside its start time, so every Mac
  wrapper read as unverified, and a dead one whose pid was reused kept its
  slots forever
  ([`e872ab6a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e872ab6a2341a0d595debbad7fd3d42748bac058)).
- **`rch fleet deploy` skips workers that are already current, and
  `rch fleet status` shows real versions.** Both read the worker's version as
  the last token of `rch-wkr 2.1.12 (commit …)`, i.e. the commit hash. Status
  printed `(bbe0aa61f20c))`, and deploy's "already at version" check never
  matched, so every deploy restarted every worker
  ([`ec44266d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ec44266d21bd164029b8e5b3bec6d8245c492d46)).
- **Contradictory recovered ownership is rejected instead of guessed**
  (`bd-w2qrp`). Loading the durable ownership snapshot now rejects duplicate
  active wrapper ids across workers or projects, empty wrapper ids, wrappers
  that are both active and cancelled, and terminal ids outside the active
  namespace. Legitimate sequential failover and anonymous owners are kept.
  Caveat: a rejected snapshot currently stops rchd from starting, so under
  systemd or launchd it restarts in a loop. Every live dispatcher snapshot was
  checked against these rules before release and passes; quarantining instead
  of refusing is tracked in `bd-tqmak`
  ([`057bb508`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/057bb508fa9c1e9250541c5051f6c187b150974e)).

## 2.1.12 — 2026-09-29

- **`rch status` no longer tells agents to cancel healthy builds or drain
  workers.** A build whose progress looks stale while its hook is alive and
  heartbeating is almost always one large crate compiling silently. The status
  issue for it advised `rch cancel` and, if repeated, `rch workers drain`.
  Agents followed that literally: hz4 (64 cores) and vmi1152480 were drained
  twice on 2026-09-28 with no admin record. The issue is now informational,
  points at `rch queue --json`, allows cancelling only past the timeout
  budget, and says not to drain the worker
  ([`f144e978`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f144e978622198b8f66ba13afe44b4c0d680a1ca)).
- **Worker drains, enables and disables are attributable.** rchd logs each one
  as "Worker admin action" with the outcome and the calling process: pid,
  command, parent pid and parent command, read from the socket's peer
  credentials
  ([`1410e9d1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1410e9d13bd7faa97c8cacd2ddd68a50941f12af)).
- **`rch workers enable|disable|drain` exit 1 on failure** and print the
  daemon's message instead of the raw HTTP response. An unknown worker id
  used to print `HTTP/1.0 200 OK … {"status":"error"…}` and exit 0
  ([`a649dcda`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a649dcda93f9901b5948a4e272f0dffff8a95d41)).
- **Ambient `RUST_TEST_THREADS` no longer sizes remote reservations**, for the
  same reason as `CARGO_BUILD_JOBS` in 2.1.11: it never reaches the worker
  ([`9806609c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9806609cc1dbb46252b61134cac2b0c61c314297)).
- **Release-gate flakes fixed** (`bd-04yji`). Three tests failed
  intermittently under parallel load and passed alone: autostart lock
  reacquire, shim stub exec ("Text file busy"), and a 100 ms streaming bound.
  This release's full `rch` + `rchd` run was 5,107 passed, 0 failed
  ([`5f1581a6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5f1581a6fbc1925254a3dfd1a12ac2197fd396d5)).

## 2.1.11 — 2026-09-29

- **A dispatcher's local `CARGO_BUILD_JOBS` no longer inflates remote
  reservations.** Every dispatcher sets `CARGO_BUILD_JOBS` in
  `/etc/environment` to throttle local builds (16 on trj/css/csd/ts1, 32 on
  ts2), and the hook used that value to size a remote build's slot
  reservation. It never reaches the worker: the environment allowlist is
  empty fleet-wide, and the worker picks its own job count. So every
  `cargo test` without `-j` from ts1 reserved 16 slots. Only hz3 and hz4 could
  fit that, and ts1 kept refusing 36–59 builds per 15 minutes after 2.1.10,
  which then ran locally. Reservations now come only from `-j`/`--jobs` or an
  inline `CARGO_BUILD_JOBS=N` in the command. If you allowlist
  `CARGO_BUILD_JOBS` so it does reach workers, pass `-j` explicitly to size
  the reservation. `RUST_TEST_THREADS` has the same ambient fallback. No
  dispatcher sets it, so it is unchanged for now
  ([`f87eb024`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f87eb024df41860a76b77c2af4bdfd6556b08351)).

## 2.1.10 — 2026-09-28

- **Builds wait for a busy worker instead of being refused** (`bd-141zu`).
  The daemon queues a request (`RCH_QUEUE_WHEN_BUSY`, on by default) only when
  selection reports every worker busy. But one worker in critical pressure, or
  one active-project exclusion anywhere in the fleet, turned "eight capable
  workers busy" into an immediate "no admissible workers" refusal. That was
  the most common refusal fleet-wide (~7.9k in 24h), and agents answered it
  with tight retry loops or local builds on the dispatcher. When a capable
  worker is merely busy, the request now queues until it drains. Each poll
  re-runs full selection, so a worker that turns critical while we wait is
  filtered again
  ([`c3e2d296`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c3e2d296d5be26c21bd21047d32949ba6538eeb9)).
- **Retrieved outputs are no longer kept twice on dispatchers.** Every
  retrieved job left a full copy of its artifacts under
  `job-leases/retrieval/`: 1,339 stages and 43 GB on ts1, and about 129 GB
  across ten dispatchers. The stage is removed once publication is durable
  ([`19ae7e2a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/19ae7e2a140d0766b7b209333380e864ff6c9aaf)).
- **A healthy build is no longer cancelled for one late heartbeat.** The stuck
  detector cancelled a build whose progress was stale (≥ 90 s) and whose
  heartbeat was stale (≥ 20 s) even while the hook process was alive. A large
  crate compiles silently for minutes, and a loaded host easily delays one
  heartbeat by 20 s. On 2026-09-28 a healthy 16-minute `cargo test` was killed
  this way, leaving an orphaned build and source claim
  ([`9f8692f2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f8692f28ddbfef411650bb725558d5a98f838ff)).
- **Lost selection replies can no longer cause a replay or a silent local
  build.** A failed reply to an immediate (non-queued) worker selection is now
  treated as possibly admitted, like a queued one, and goes through the durable
  uncertain-lease path. A refused mismatched-worker assignment only reports a
  plain refusal after its release is acknowledged
  ([`36520ebc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/36520ebc8e58631f90daaac3ba95a6487ebff6bc),
  [`9ec9b32f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9ec9b32f36289be34d3c01c020d4c419f020dbf1)).

Fleet configuration changed alongside this release (not in the binaries):
uniform `[selection]` (`min_free_gb = 20`, `disk_gb_per_slot = 5`,
`max_load_per_core = 1.0`), `test_slots = 4`, larger per-dispatcher budgets for
dedicated build hosts, and a 150 GB per-worker target-cache budget. Summed
usable slots went from 397 to ~720–870, and concurrent builds from ~160 to
~220–235. Details in `bd-141zu`.

## 2.1.9 — 2026-09-28

- **A dead client can no longer wedge a worker's source locks** (`bd-m5ccr`).
  On vmi1153651 a client died while the SSH mux master kept its channel open,
  so nothing read the build's output stream. The durable-execution output
  follower's `head` blocked writing its last 35 bytes for 7 hours after the
  build finished. It had inherited the source-activity lock, so that lock
  stayed held, the worker's source-claim registry stalled, and 2.1.8's lease
  auto-recovery timed out. Followers now copy in steps of at most 1 MiB and
  record their progress. Once the build has finished, a follower that copies
  nothing for 120s is killed, and the wrapper exits with the build's status.
  The output files stay on the worker for `rch jobs recover`. A live reader
  slower than about 8.7 KB/s (1 MiB per 120s) would see a truncated stream,
  though the exit status is still the build's
  ([`ea5127d6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ea5127d649dd5ce41a2efc84316a915e999e5324)).

## 2.1.8 — 2026-09-28

Self-healing for two daemon states that previously needed an operator, plus
the end-to-end completion of 2.1.7's `--no-run` fix.

- **Dead job leases no longer fence workers until someone runs
  `rch jobs recover`** (`bd-nalyr`). When a wrapper died while its job still
  owned worker source, only a manual `rch jobs recover` could release the
  worker's source claim. Across the fleet about 15 such claims piled up per
  half hour and blocked overlapping builds with "unfinished overlapping
  source owner". Every 5 minutes rchd now recovers up to 4 leases whose owner
  is provably gone, backing off per lease on failure. It emits
  `lease_auto_recovered` / `lease_auto_recovery_failed`
  ([`9f166b22`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f166b22a085c21f4833dfffad7c8bf795e3927a)).
- **A latched admission refusal clears itself** (`bd-20zhr`). One failed
  durable-ownership write (ENOSPC) closed admission for the life of the
  process: every `rch exec` was refused as "restart remediation is active"
  long after disk space returned. If the latch holds for two consecutive 30s
  checks, rchd now shuts down cleanly. systemd or launchd restarts it, and it
  reloads the in-flight builds
  ([`51f01965`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/51f019655d45c1cc0e444fdaf90615e81ae4c1d8)).
- **The new-layout `--no-run` fix now works end to end** (`bd-b7lot`
  follow-up). Two gaps found by a live check on the operator Mac after 2.1.7:
  - The recovery recipe derived its output policy from the delivery kind
    instead of the command's own kind, so it lacked the executable carve-out
    and skipped the very test binaries the live retrieval fetched.
  - The foreign-platform gate ignored anything under `build/`, so a Linux test
    binary could land on a Mac unflagged. The gate now inspects exactly the
    new-layout executable shape (never build scripts). A Mac requesting
    `--no-run` binaries from a Linux worker now gets an honest RCH-E327.

  ([`874d9701`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/874d97018c13a09dbb34c8be4250f3261fce20d2))
- **Test daemons die with their test** (`bd-b4hrx`). A test binary killed
  without running Drop (tool timeout, OOM) left its rchd running for hours.
  On hz3 one ignored SIGTERM and stalled a rollout's idle gate, which took it
  for a stale dispatcher. The e2e harness now passes its pid in
  `RCH_EXIT_WITH_PARENT_PID`. rchd shuts down once that pid is gone, and
  exits outright 10s later if shutdown stalls. Production daemons never set it
  ([`a958b26e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a958b26e8860494e2d478b28f38ba9723951388b)).
- **Unit tests cannot touch the host's rch** (`bd-61pp8`). Running `rch`'s
  unit tests on a dispatcher once drained all 18 live workers through the
  real daemon socket. Under `cfg(test)`, the config directory, config cache
  and default daemon socket now resolve to a per-process temp dir
  ([`74396e35`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/74396e354eb3ca2cf44351d0f1ec631ea2a0aa1f)).

## 2.1.7 — 2026-09-28

A faster hook, `--no-run` executables under Cargo's new build-dir layout,
permission-respecting compound rewrites, and restart and recovery fixes.

The `v2.1.6` tag (e3d87917) was never released. dsr's strict release mode
refuses symlinks in the tracked tree, and the per-crate LICENSE files were
symlinks. 2.1.7 is that gated tree with regular LICENSE copies and the
version bump, and nothing else.

- **Compound commands keep the user's permission rules** (`bd-08ele`). A
  rewrite like `cd x && <anything> && rch exec -- cargo build` answered
  "allow", which approved the user's own prefix without the prompt their rules
  call for. Compound rewrites now return the rewritten command without a
  decision, so Claude Code applies the rewrite and still consults the user's
  rules. Simple `rch exec --` rewrites keep "allow"
  ([`e745f471`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e745f4710660a6e169b9da30d87d02b96d60c181)).
- **Recovery no longer retries forever when the worker's output tree is
  gone.** If the remote path is provably absent (a GC'd pool, for example),
  the build is recorded as an artifact-transfer failure and retired, releasing
  its worker source claim. Any other retrieval error still retries
  ([`e3b42d54`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e3b42d5454bcb013d10b1df4b8ef7d5478b48040)).
- **Daemon restarts** (`bd-w2qrp`).
  - Restored builds get a 20-second reattachment window before the stuck
    detector judges them, since their heartbeat age includes the downtime
    ([`6f31701a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6f31701a9a9082cb99621397ed6072dafaaccd3b)).
  - Recovered queue rows are retired once their client is proven gone
    ([`ce1c4330`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ce1c43307a8993ba3176c77783edc2930b1dabdb)).
- **`cargo test --no-run` / `cargo bench --no-run` return their executables
  with a forwarded `CARGO_TARGET_DIR`** (`bd-b7lot`, known issue since 2.1.0).
  Cargo's new build-dir layout keeps them under
  `<profile>/build/<pkg>/<hash>/out/`, inside the `build/` cache the target-dir
  sync excludes. Retrieval now supports priority includes, matched before
  every exclude (in rsync, the Windows tar route and staged-output
  validation). Build-only test/bench retrieval uses them to return exactly
  `<crate>-<16 hex>` executables and nothing else from `build/`. Verified with
  real Cargo on a Linux worker.
- **The non-compilation hook is about 2.4× cheaper** (`bd-1nhd`). A bare `rch`
  hook request for an ordinary command is now answered before the CLI,
  logging, update check and async runtime start. On a quiet Linux dispatcher
  this is ~2.8 → ~1.2 ms per agent Bash command (page faults 701 → 310). On
  macOS the mean is 12.4 → 7.9 ms, and the remaining floor is framework
  loading.
- **`rch fleet drain/deploy/rollback` exit 1 when nothing ran** (held fleet
  lock, or no target); they printed an error and exited 0 (`bd-bddpd`).

- **Published crates ship the license text.** The eight crates on crates.io
  declare `LicenseRef-MIT-OpenAI-Anthropic-Rider` but packaged no LICENSE, so
  consumers could not read the rider the identifier refers to. Each now
  carries it (a copy of the root file), and a test requires it for
  every publishable crate. The obsolete "rabs crates stay unpublishable until
  A016" guard now states what is true: only `rch`'s three rabs library
  dependencies are publishable.

- **A worker that broke a build no longer attracts the next one** (review of
  GH #81). Since 2.1.4 a failed build whose command started remotely warms its
  worker's cache, including failures the hook itself blames on the worker: a
  missing toolchain or system library, SIGILL, a full disk. The warm worker
  then won the project's next build under `balanced`, and always under
  `cache-affinity`, and each repeat failure warmed it again. The hook now marks
  those releases `worker_fault=1` and the daemon records no warmth for them.
  Compile errors, test failures and interrupts still warm the pool. Needs both
  a new `rch` and a new `rchd`; either side alone keeps the 2.1.4 behaviour.

## 2.1.5 — 2026-09-28

- **Ghost reservations are actually released.** 2.1.4's release rule required
  that no remote process record path had ever been reported. The hook reports
  that deterministic path before launch, so every real ghost had one; 11 ghosts
  on mac-mini-old were retried and kept every cycle after its upgrade. The path
  no longer disqualifies a build. For an abandoned build (6 hours silent,
  wrapper gone, no lease owning source), a remote cancel that finds no record
  at all now counts as proof that nothing runs. That holds because the launcher
  publishes the record before any workload starts and refuses to start without
  it, and worker cleanup removes it only after the process group is gone. A
  record that exists still needs a confirmed kill
  ([`4f5cf01e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4f5cf01e875eb97ebd27ac7ffa7bbec5ab3f7498)).

## 2.1.4 — 2026-09-28

Stuck reservations are released, `cargo publish` dry runs succeed, and daemon
restarts keep queued and recovered ownership. 2.1.3 exposed most of these; the
rest landed in parallel.

- **Reservations that never launched are released** (`a2fdbfc8`). A cancel
  demanded a confirmed remote kill, but a reservation that never reached
  execution has no process to kill, so the stuck detector retried forever and
  durable ownership restored the ghost across restarts. On 2026-09-27, 42 such
  ghosts held about 84 slots across 5 dispatchers. A reservation is now
  released without a remote kill only when all of these hold:
  - no process record was ever reported;
  - the wrapper has exited, or no pid was recorded;
  - it has been silent for 6 hours (ages survive a daemon restart);
  - no local lease still owns worker source.

  Each release emits `cancellation_abandoned_reservation_released`
  ([`a2fdbfc8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a2fdbfc8db09dbff4f1a019e53b70e58a53312a5)).
- **Streamed output can no longer lose its tail.** 2.1.3's polling `tail`
  follower still cut a slow reader's stream under load (9,897 of 20,000 lines
  on a uutils `tail` worker). The durable wrapper now copies each log by byte
  offset. After the completion receipt exists, one final pass reads to the
  final size, which is exact regardless of the `tail` implementation. Stress
  runs on two workers: 100 of 100 complete, with no added latency
  ([`dfd62bed`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dfd62bed2431232391d2d34c11523f5650dcb976)).
- **`rch jobs recover` no longer fails forever on a stray staged file.**
  Out-of-policy files an earlier collector staged (such as `.rustc_info.json`)
  are skipped with a warning and never published. The job's real outputs
  publish and its worker source claim retires. An interrupted out-of-policy
  write still refuses
  ([`7577d7a2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7577d7a28d0407e32ee901f99a0439a5086530ec)).
- **Daemon restarts keep queued and recovered ownership** (`bd-w2qrp`).
  - The FIFO queue is part of the atomic ownership snapshot, and queue
    departures are durable
    ([`37450681`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3745068104e440f0193a03ee63fcf88b3eb853db)).
    Restored queue rows can be seen and cancelled; waiters are not yet
    reattached automatically.
  - Recovered reservations for a worker missing from config survive until that
    worker returns
    ([`b8a3b954`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b8a3b954b73d6c2dc9e528125d46bcfb4af93e36)).
  - Shutdown stops the active-build cancellation task first, so quiet live
    builds are not declared stuck while the daemon winds down
    ([`2d4f09ed`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2d4f09ed11278a712f49a7ce5d33a95320730e85)).
- **Stale client receipts that still own worker source are kept**, so the
  recovery recipe that can retire the claim survives
  ([`51f98635`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/51f986356cca55dfa4d9d2b424f6c840ee35af70)).
- Large remote-execution and retrieval futures are heap-pinned, so debug builds
  no longer overflow a 2 MiB thread stack
  ([`d500c6cb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d500c6cb72756e4c2bbc02734fef41c4e10b039c)).
- **A small tmpfs `/tmp` no longer zeroes a roomy worker's slots** (GH #78).
  `rch-wkr` reported one disk sample, the fullest of the projects root, its
  alias and `/tmp` by free ratio, and the daemon sized slots, the free-space
  floor and disk headroom from it. A 16 GB tmpfs a few points fuller than a
  1.9 TB data disk left the worker `ready` with 0 slots. `rch-wkr` now also
  reports a build-disk sample (projects root and alias only), which drives
  capacity; pressure classification still sees `/tmp`, so a full `/tmp` stays
  critical. `rch workers list` shows the build disk when it differs. Workers
  running an older `rch-wkr` keep the old sizing.
- **A failed or interrupted build's warm pool now attracts the rebuild**
  (GH #81). Only a zero exit reached the selector, so after a compile error or
  a Ctrl-C the worker holding the fresh pooled target dir scored like any cold
  worker and the fix-and-rebuild often recompiled every dependency elsewhere.
  Any build whose command started remotely now records cache warmth on its
  worker, both on release and on cancellation. A non-zero exit still creates
  no affinity pin, no last-success fallback and no worker-health success.
- **`cargo publish --dry-run` and `cargo package` no longer end "completion
  unconfirmed".**
  - The remote run succeeded, but the live retrieval derived its output policy
    from the command after rch had added its quoted build-stamp `--config`
    flags. That made package verification look like a plain build, so
    retrieval staged Cargo's `.rustc_info.json`.
  - The recovery recipe had recorded the package policy from the unstamped
    command, so publication refused the file and kept the job's ownership.
  - Retrieval, the zero-package-archive gate and the build-only kind now all
    use the recipe's command (`bd-3kskq`).
  - The same mismatch disabled the zero-package-archive loud-failure gate and
    widened `cargo build --bin` retrieval to the broad policy.

## 2.1.3 — 2026-09-27

Everything on `main` since 2.1.0. It includes the 2.1.2 hotfix and about 40
further core fixes from two concurrent maintainers. RABS is unchanged in
behavior: experimental, operator-only, and not in the archives.

- **Builds that succeed stop being reported as failures.**
  - Durable remote output no longer loses its tail, which had dropped the final
    test verdict lines of green runs
    ([`447c5c45`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/447c5c453d506430b3bd4801375ed343ac7e4a8e),
    [`c4c405b5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c4c405b5706a1ee025b8400cab02bd3a89752fb0)).
    The follower now polls instead of using inotify: bytes written before the
    inotify watch existed raised no event, and once the command had exited the
    follower quit without a final read. On workers with uutils `tail` this still
    cut 5–8% of streams read by a slow client (8 of 100 under stress; 0 of 100
    after).
  - Output publication no longer refuses output roots that sit behind a system
    symlink such as macOS `/tmp` or `/var`
    ([`cb11a99c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cb11a99c25ea415625bdf465c15c0f36e19deaf8)).
  - A killed wrapper (tool timeout, Ctrl-C, agent restart) no longer strands
    its worker source claim. The daemon had reaped the only lease able to
    release that claim, so every overlapping build on that worker was fenced
    off: 69 such claims were found across 9 workers, and those are being cleaned
    up on the fleet (`bd-dmg2k`,
    [`5ee860bd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5ee860bd08dad4ff16324d5ce84cb74f0685ab0a)).
  - Remote builds run under the caller's umask again. The durable-completion
    wrapper leaked its private `umask 077` into the workload, so every output
    was created 0600/0700 and rsync carried those modes home; mode-sensitive
    steps (a build script watching a file's permissions) silently stopped
    rerunning. Only the wrapper's own receipt stays private.
  - `rch diagnose` no longer reserves a worker. It made a real selection whose
    release was refused, leaving a ghost build that held slots and fenced the
    project off that worker until the daemon restarted
    ([`b1b67881`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b1b678819a8dc80a51a6dca9dcbdd7665a63351c)).
  - `cargo --config=K=V <subcommand>` offloads again. `rch exec` re-quotes words
    containing `=`, and the classifier read `'--config=K=V'` as the subcommand,
    so these builds silently ran locally.
  - A rejected output set fails the build cleanly instead of stranding source
    ownership
    ([`42a92d82`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/42a92d8232f5a337612c01a4a698c2ece0dcffcc)).
- **Failures say why.** Remote-failure warnings print the full error chain, and
  a refusal after exhausted retries records it in the incident ledger's new
  `error` field, secret-redacted and bounded
  ([`32a6e2c2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/32a6e2c2f39fb1956745e9ce6773763ea3880585)).
- **Capacity heals itself.** An E104 orphan quarantine now records its probe
  evidence, and `rchd` clears it once the recorded process group is verified
  dead (`bd-g8m4g`,
  [`19d27eb8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/19d27eb80ba1f6653dfd8897e0f9ac62da752c28)).
  Quarantines recorded by earlier versions carry no evidence and still need
  `rch workers enable`.
  - A transient toolchain probe no longer excludes a worker for 10 minutes
    ([`bfbb0f3c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bfbb0f3c88d22c2c9b2dbacdf7db30d5136cd855)).
  - Failover walks every untried worker
    ([`430c3129`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/430c3129ae51595002f3112ba15ed67f097f1f98)).
  - The worker orphan reaper runs again and protects cache dirs that a live
    process is using
    ([`40259f92`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/40259f9258284bbe6bae4cb863cd3df1dbe7a70e)).
- **Update authenticity.** `rch update` verifies each archive's `.minisig`
  against a pinned release key and aborts on a bad signature (`bd-oxxnk`,
  [`a3a97e6f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a3a97e6f6057068a9132ccc03091b33fc0337b22)).
  An explicit `rch update` always checks GitHub instead of a day-old cache
  ([`777cf1ac`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/777cf1acb1825276c257a9ab1e1d9e56fad9c107)).
- **Daemon robustness.**
  - rchd starts even when a recorded build's worker was removed from config
    ([`52f129d1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/52f129d1861fa61999048c01ccf3235a5cb4f935)).
  - Recovered builds can reattach on macOS
    ([`85e80a02`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85e80a02f94da025dbf04fb84b3e256cf521c0c8)).
  - Terminal receipts are bounded, and heartbeats no longer fsync every time
    ([`55146141`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/551461418e548574def9d05c0c50e8fe295c0497)).
  - A persistently failing worker is no longer re-benchmarked back to back.
- **Other fixes.**
  - The `rch` test binary no longer overflows its stack
    ([`f57dd552`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f57dd552edc5e33a2227c7bdca925355cd3641b1)).
  - Unresolved client toolchains are refused before dispatch
    ([`eb439c96`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eb439c960e1d9ed44e0afa1506c7094c4212428e)).
    The client toolchain is now resolved by `rustup show` in the caller's
    directory, so a `rustup override` directory pin wins over a project file
    exactly as it does for rustup itself; a failed or timed-out query no longer
    selects an ambient compiler
    ([`115d4d84`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/115d4d842e64eb6a3b27619cb60fe09a36a38abe)).
  - A signal-killed local fallback exits 128+N
    ([`aec67ad3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aec67ad36f09656ee8369990e77e5114a1b84dad)).
  - Redaction also covers `sk-proj`/`github_pat` keys, password-only URLs and
    any `*_KEY=`
    ([`ac846517`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ac846517a53d663bd2d4165928b19baa90b8a4fd)).
  - `--drain-first` leaves operator-held workers disabled
    ([`8776ffe0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8776ffe08a2215515701ab9b80bbc58271deb40f)).
  - `workers.toml` edits are made in place, and blank ids or hosts are rejected.
    A `workers.toml` that is a dangling symlink is written through to its
    target.
  - A selection preview no longer consumes a probe slot or bookkeeping on the
    affinity-pinned path. The durable-wrapper backstop can no longer leave a
    `sleep` holding the SSH channel or signal a reused PID
    ([`54a22cb2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/54a22cb23d30e2473834e9657c4c5549667b58a8)).
  - `FORCE_COLOR=false` disables color.

Known issue, present since 2.1.0 and newly visible: with a forwarded
`CARGO_TARGET_DIR`, `cargo test --no-run`/`cargo bench --no-run` executables
are not returned when Cargo uses its new build-dir layout, which puts them
under `<profile>/build/` where the cache excludes drop them. The default target
directory is unaffected (`bd-b7lot`).

## 2.1.2 — 2026-09-27

Hotfix for a concurrency regression in 2.1.0. Upgrade dispatchers now.

The `v2.1.1` tag was never released: its commit
([`f07bcc83`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f07bcc83a21857dab655eecefb57f18932e9c4b5))
accidentally included another agent's half-finished `rch/src/hook.rs` edit, whose
other half was still uncommitted, so the tagged tree does not compile. The 2.1.2
release ([`7558a276`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7558a276574307827f8d4acada16c672ebdfc883),
branch `release/v2.1`) is 2.1.0 plus exactly the changes below.

- **Concurrent builds no longer fail on output ownership.** 2.1.0 took an
  exclusive, non-blocking lock on every local output root (the project root and
  any custom `CARGO_TARGET_DIR`) at job preparation, and held it until the job
  finished. Dispatchers share one box-wide `CARGO_TARGET_DIR`, and agents run
  concurrent jobs in one repository, so every overlapping build failed within
  seconds on every worker ("output ownership is held by another live wrapper").
  Under a remote-required policy those builds were refused; otherwise they fell
  back to local compilation. The lock is now held only while one phase's staged
  outputs are published, and it waits (bounded at 10 minutes) instead of
  failing. Files another job replaced after preparation are re-fingerprinted
  under the lock and overwritten (last writer wins, as with Cargo's own shared
  target dir). Recovery of this job's own interrupted write still requires the
  journaled evidence. Regression tests cover both behaviors.
- **Dangling Cargo cache links are repaired before Cargo runs.** If a worker's
  per-job cache has `registry` or `git` linked to a reclaimed `~/.cargo/…`
  directory, the link target is recreated instead of every crates.io fetch
  failing with EEXIST (`bd-hiu2v`).

## 2.1.0 — 2026-09-26

Cut from `main`: every change since 2.0.0, including the three fixes also shipped in
2.0.1. The detailed capability sections are under [`[v2.1.0]`](#v210----2026-09-26-release)
below.

- **Durable job identity.** `rch jobs attach | cancel | recover` act only on the
  identity-matched job and never replay a build. Queued jobs can be cancelled
  durably, and orphaned jobs release their slots once.
- **Truthful outcomes.** Only exit 0 counts as success in history and statistics.
  Deadline kills are distinguished from resource kills, and savings are not
  estimated without a local baseline.
- **Artifacts.** `cargo build --bin/--example`, `--no-run` and `-o` outputs retrieve
  only the named payloads, with a retry budget sized to the payload. Wrong-CPU outputs
  are rejected. Binaries carry the caller's source revision.
- **Source integrity.** Source-root ownership persists through recovery and GC.
  `--dependency-base` binds sibling repositories in clean overlays, and Cargo
  selections that would escape the overlay fail closed (`RCH-E413`).
- **Admission and visibility.** Memory-stall-aware admission and capacity that counts
  only admissible workers. `--require-tool` gates jobs on verified probes. Every
  local fallback is ledgered and summarized in `rch status`. The daemon exports OTLP
  metrics.
- **Operator commands do what they say.** `fleet drain` and
  `fleet deploy --drain-first` really drain, `fleet status --watch` refreshes, the
  dead `doctor --install-deps` flag is gone, off-root projects are decided local
  before a worker is reserved (and `diagnose` agrees), and `FORCE_COLOR` is honored.
- **Release-gate fix.** A fresh `rchd` no longer fsyncs its ownership journal
  between binding and serving the socket. On busy workers that stall exceeded 10
  seconds, and it was the root cause of about 30 daemon test failures.
- **Dependencies.** The asupersync 0.5.0 and FrankenSQLite 0.4.x upgrade from `main`
  ships here (`docs/adr/007-asupersync-revision-pin.md`, `UPGRADE_LOG.md`).
- **RABS remains experimental and operator-only.** It serves no automatic Cargo cache
  hits, and its binaries are not in the release archives.

## 2.0.1 — 2026-09-26

A patch release cut by another operator from a branch on top of 2.0.0 ([`3f66c37b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3f66c37ba029f62825e64cf89acf39ef04532c25)), not
from `main`:
[GitHub release](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.0.1).
It carries three fixes, all of which are also in 2.1.0:

- Worker benchmarks are bounded by `timeout` on the worker itself, not only on the
  dispatcher.
- Every local fallback or refusal is recorded as `RCH-I011`/`RCH-I012` in
  `~/.local/state/rch/incidents.jsonl`.
- `rch status` shows the last 24 hours' local fallbacks and their top reasons.

## 2.0.0 — 2026-09-13

Published from `3289f5e4e977e001187e48976bcd89e4cca0c752`:
[GitHub release](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.0.0).

- **Rust API break:** public schema helpers now return schemars 1.x `Schema`
  instead of 0.8 `RootSchema`. Generated contracts and CLI exports continue
  to use JSON Schema Draft 7.
- Add disk-aware worker admission, slot limits, scheduling preferences, and
  disk information in worker listings and probes. Avoid overlapping Rustup
  inventory scans and require fresh, healthy telemetry for startup benchmarks.
- Bound fleet GC with worker deadlines, concurrent progress, and explicit
  partial results. Warn about unmanaged builds on dispatchers and offload
  `cargo package` and `cargo publish --dry-run`.
- Fix Windows SSH quoting and source-lock handling, inherited Rust toolchain
  selection, PATH interception detection, and artifact download statistics.
- Advance experimental RABS with retained source snapshots, shared action
  submission, durable generation allocation, subscriber evidence requirements,
  and atomic metadata migrations.
- Refresh stable Rust dependencies. Preserve FrankenSQLite rollback and WAL
  behavior when joining its new connection worker during Drop. Fix webhook
  retry classification for HTTP 429 and server errors.
- Share the admitted RABS job budget through the correct namespace FIFO path
  and refuse execution when its setup fails. Keep human daemon status on stderr
  while preserving JSON status on stdout.

Known issue (`bd-cfv95`): cached clean-overlay test binaries can retain paths
to source snapshots that have been removed. For tests that read source fixtures
at runtime, set `RCH_DISABLE_TARGET_REUSE=1` until source-path validity across
pooled builds is fixed. The release test gate uses this workaround.

Signed Linux x86-64 GNU and macOS ARM64 archives each contain `rch`, `rchd`,
and `rch-wkr`. All six binaries report the release version and source commit.
DSR verified the eight public assets and both archive signatures after publication.
Linux requires glibc 2.38 by ELF imports and was tested on 2.43; the Mac binaries
encode macOS 11.0 and were tested on 26.2. Private retention-safe offline installer
checks passed on both platforms; stock online installs and upgrades were not tested.
See `UPGRADE_LOG.md` for dependency gates, original test failures and successful
follow-ups, artifact hashes, and retained limitations.

## Version Timeline

`Kind` distinguishes a published GitHub Release from a plain git tag. Dates are tag dates.

| Version | Kind | Date | Summary |
|---------|------|------|---------|
| [`v2.1.7`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.7) | Release | 2026-09-28 | 2.4× cheaper non-compilation hook; `--no-run` executables under Cargo's new build-dir layout; compound rewrites respect permission rules; restart/recovery fixes; crates ship the LICENSE |
| [`v2.1.6`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v2.1.6) | Tag | 2026-09-28 | Never released: symlinked per-crate LICENSE files refused by dsr strict mode; shipped as 2.1.7 |
| [`v2.1.5`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.5) | Release | 2026-09-28 | Ghost reservations actually released (2.1.4's rule never matched a real ghost) |
| [`v2.1.4`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.4) | Release | 2026-09-28 | Ghost reservations released; `cargo publish --dry-run` succeeds; queued/recovered ownership survives restarts; recovery skips stray staged files |
| [`v2.1.3`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.3) | Release | 2026-09-27 | Green builds stop being reported as failures (output tail, symlinked roots); error chains in incidents; self-clearing orphan quarantines; minisign-verified updates; macOS reattach |
| [`v2.1.2`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.2) | Release | 2026-09-27 | Hotfix: output-ownership lock held only during publication (2.1.0 failed every overlapping build on shared `CARGO_TARGET_DIR`); dangling Cargo cache links repaired |
| [`v2.1.1`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v2.1.1) | Tag | 2026-09-27 | Never released: the tagged commit swept in another agent's half-finished edit and does not compile; superseded by 2.1.2 |
| [`v2.1.0`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.1.0) | Release | 2026-09-26 | Durable job identity (`rch jobs`); exit-0-only success; named-artifact retrieval; fail-closed clean overlays; PSI admission and `--require-tool`; fallback ledger; OTLP; truthful fleet drain/deploy; fresh-daemon fsync stall fixed; asupersync 0.5 |
| [`v2.0.1`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.0.1) | Release | 2026-09-26 | Patch branch on 2.0.0: worker-side benchmark deadline, local-fallback incident ledger, `rch status` fallback summary |
| [`v2.0.0`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v2.0.0) | Release | 2026-09-12 | Stable Rust dependency refresh; schemars 1.x Rust API break with Draft 7 output; worker admission and maintenance fixes; signed Linux x86-64 and macOS ARM64 binaries, published September 13 |
| [`v1.0.64`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.64) | Release | 2026-09-07 | rsync flavour probe: stock macOS openrsync no longer breaks every transfer (#66); `[transfer] rsync_bin` / `RCH_RSYNC_BIN`; retrieved artifacts typed against the requesting host (#65, RCH-E327); pooled target `store_base` for external worker volumes (#64) |
| [`v1.0.63`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.63) | Release | 2026-09-03 | rchd daemon can no longer be wedged by the durable-lease scan: syscall liveness, lease reaping, scan off the runtime threads |
| [`v1.0.62`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.62) | Release | 2026-08-29 | Convergence over the tailnet API: `GET /repo-convergence/status` token-gated on `:9101`; the dashboard collector folds it in so `worker.convergence_drift` fires on API-collected boxes |
| [`v1.0.61`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.61) | Release | 2026-08-29 | rchd tailnet status API (`[api]`); dashboard publishes 2-min snapshots to Vercel Blob over that API; problems/diagnose agent views; `web/` retired |
| [`v1.0.60`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.60) | Release | 2026-08-28 | Shim v3: every local shim fallback capped via `CARGO_BUILD_JOBS`; Windows CIM telemetry; socket reload honours `--workers-config` |
| [`v1.0.59`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.59) | Release | 2026-08-27 | Shim v2: `--message-format` no longer forces local; `cargo-clippy` shimmed; `RUSTC_WORKSPACE_WRAPPER` guard |
| [`v1.0.58`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.58) | Tag | 2026-08-26 | RABS lands in full; job mode (`rch exec --job`); `remote_build_jobs` cap (#49) — no GitHub Release |
| [`v1.0.57`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.57) | Release | 2026-08-15 | 547 commits: RABS born (10 crates, 513-bead plan) and hits a live shadow-mode spine; fleet role policy, durable disables, SIGILL quarantine, macOS telemetry (#39–#43) |
| [`v1.0.56`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.56) | Release | 2026-08-05 | Configurable canonical project root (GH #38) and related fixes |
| [`v1.0.55`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.55) | Tag | 2026-08-02 | Concurrent stderr drain fixes a latent Windows-transfer deadlock; Windows-worker docs genericized |
| [`v1.0.54`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.54) | Tag | 2026-08-02 | First Windows worker platform: tar-over-ssh transport, `C:/rch`, `declared_os` wire field |
| [`v1.0.53`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.53) | Release | 2026-08-02 | Host-OS worker admission gate (`os` in workers.toml); local fix branch reconciled; refusal legibility (#30–#35); component-level capability probing |
| [`v1.0.52`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.52) | Release | 2026-07-23 | `rch shim install\|status\|uninstall` — the canonical cargo offload wrapper |
| [`v1.0.51`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.51) | Release | 2026-07-22 | Bypass↔telemetry stranding deadlock that silently dropped the whole fleet |
| [`v1.0.50`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.50) | Draft | 2026-07-17 | Fail-closed clean-overlay remote proofs for shared working trees — release drafted, never published |
| [`v1.0.49`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.49) | Release | 2026-07-15 | Go/TypeScript/Nix build offload (#26, #29); `RCH-E415` fail-closed cargo path-dep materialization |
| [`v1.0.47`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.47) | Release | 2026-07-02 | Shared `SshPool` + unified circuit breaker end false worker DOWN flaps; artifacts default to `/data/tmp/rch` |
| [`v1.0.46`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.46) | Release | 2026-06-25 | Release-asset-completeness CI gate made installability-based; cosign-tolerance fix validated |
| [`v1.0.45`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.45) | Release | 2026-06-25 | Session-history-remediation program closes (epics 7/10/16); piped/backgrounded cargo offloads (#24); hook.rs de-monolithized |
| [`v1.0.44`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.44) | Release | 2026-06-24 | Local fleet hotfix: cosign-tolerant self-update for the cosign-less worker fleet |
| [`v1.0.43`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.43) | Release | 2026-06-19 | Per-project `preferred_workers` routing via `.rch/config.toml` |
| [`v1.0.42`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.42) | Release | 2026-06-18 | 190 commits: remediation program launches (bypass/socket recovery, placement controls, redaction); circuit window + priority (#21); target-dir reuse (#19) |
| [`v1.0.41`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.41) | Release | 2026-06-08 | Autonomous worker-side stale-target reaper (default off) |
| [`v1.0.40`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.40) | Release | 2026-06-08 | `rch exec` reaps the whole test process group at the runtime cap |
| [`v1.0.39`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.39) | Release | 2026-06-08 | Stale-target reaper works when the canonical root is a symlink |
| [`v1.0.38`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.38) | Release | 2026-06-08 | Stale-target reaper sweeps every project under the canonical root |
| [`v1.0.37`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.37) | Release | 2026-06-02 | rchd single-instance enforcement via systemd cgroup detection |
| [`v1.0.36`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.36) | Release | 2026-06-02 | Finite SSH `ControlPersist` stops control-master leaks |
| [`v1.0.35`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.35) | Release | 2026-05-30 | Stale-target reaper no longer reaps a just-created sibling |
| [`v1.0.34`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.34) | Release | 2026-05-30 | Reap abandoned per-job remote target directories (worker disk hygiene) |
| [`v1.0.33`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.33) | Release | 2026-05-29 | Kills the systemd restart storm + log flood; unblocks a release pipeline broken since v1.0.29 |
| [`v1.0.31`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.31) | Release | 2026-05-26 | Telemetry re-poll cadence tuned (`skip_after` 60→30 s) to close the last freshness flap |
| [`v1.0.30`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.30) | Release | 2026-05-26 | Telemetry poller retry + timeout + INFO summary; 8/8 workers, 0 failures |
| [`v1.0.29`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.29) | Release | 2026-05-26 | Fixes permit starvation from v1.0.28's semaphore that collapsed telemetry to 1/9 workers |
| [`v1.0.28`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.28) | Release | 2026-05-26 | Telemetry poller drops its long-held config lock; bounded concurrent SSH polls |
| [`v1.0.27`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.27) | Release | 2026-05-25 | 57 commits: worker-topology aliasing, reliability pipeline, `RCH_*_INJECT_*` registry, `doctor --runbook`, `workers benchmark/compare` |
| [`v1.0.26`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.26) | Release | 2026-05-14 | `upgrade` alias for the release helper |
| [`v1.0.25`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.25) | Release | 2026-05-14 | Dependency and release maintenance (FrankenTUI/rich_rust/TOON from current checkouts) |
| [`v1.0.24`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.24) | Release | 2026-04-29 | `rch fleet deploy` prefers the installed `rch-wkr` over stale dev-target builds |
| [`v1.0.23`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.23) | Release | 2026-04-29 | Atomic replace everywhere: doctor survives broken pipes; fleet SCP and install.sh stage-then-rename |
| [`v1.0.22`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.22) | Release | 2026-04-29 | Daemon socket requests get connect/IO timeouts + half-close; release CI concurrency per-tag |
| [`v1.0.21`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.21) | Release | 2026-04-29 | Streaming artifact retrieval regains rsync `--safe-links` |
| [`v1.0.20`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.20) | Release | 2026-04-29 | `CARGO_TARGET_DIR` round-trips through remote exec; `[path_topology]` TOML/CLI wiring (#10); installer survives `/tmp/rch` collisions |
| [`v1.0.19`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.19) | Release | 2026-04-23 | 40-commit audit sweep: fleet lock, alert lifecycle, config diagnostics, self-test timeout, probe error codes, ~25 concurrency/safety fixes |
| [`v1.0.18`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.18) | Tag | 2026-04-16 | Diagnose + path-topology bug fixes |
| [`v1.0.17`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.17) | Release | 2026-04-01 | Maintenance |
| [`v1.0.16`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.16) | Release | 2026-03-24 | Worker scheduling safety; configurable path topology; hook system expansion |
| [`v1.0.15`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.15) | Tag | 2026-03-24 | Version bump |
| [`v1.0.14`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.14) | Tag | 2026-03-24 | Pre-v1.0.16 maintenance |
| [`v1.0.13`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.13) | Release | 2026-03-18 | Release bump |
| [`v1.0.12`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.12) | Release | 2026-03-18 | Worker selection/scheduling, remote process lifecycle, compilation config |
| [`v1.0.11`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.11) | Release | 2026-03-17 | 99 commits: reliability subsystem (bd-vvmd), unified status/posture, FrankenTUI migration, classification + shell safety |
| [`v1.0.10`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.10) | Release | 2026-02-14 | Daemon and test hardening |
| [`v1.0.9`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.9) | Tag | 2026-02-14 | Version bump |
| [`v1.0.8`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.8) | Release | 2026-02-05 | Command classification fix |
| [`v1.0.7`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.7) | Release | 2026-02-04 | Installer robustness overhaul; fleet/worker deployment; SSH path handling |
| [`v1.0.6`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.6) | Release | 2026-02-02 | CI and release workflow fixes |
| [`v1.0.5`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v1.0.5) | Tag | 2026-02-02 | Hook safety: safe-merge hook installation |
| [`v1.0.4`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.4) | Release | 2026-02-02 | Version bump |
| [`v1.0.3`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.3) | Release | 2026-02-02 | Version bump |
| [`v1.0.2`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.2) | Release | 2026-02-02 | Transparent command interception; adaptive transfer compression; hook performance |
| [`v1.0.1`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.1) | Release | 2026-02-01 | Daemon robustness; cross-platform compatibility; refactoring |
| [`v1.0.0`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v1.0.0) | Release | 2026-01-29 | 1.0: fleet management, installer resilience, CLI modularization, update system |
| [`v0.1.64`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v0.1.64) | Tag | 2026-02-01 | Pre-1.0 tag on the same history as v1.0.1 |
| [`v0.1.3`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v0.1.3) | Release | 2026-01-28 | TUI enhancements & fleet deployment |
| [`v0.1.2`](https://github.com/Dicklesworthstone/remote_compilation_helper/releases/tag/v0.1.2) | Release | 2026-01-27 | Test coverage & stability improvements |
| [`v0.1.1`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v0.1.1) | Tag | 2026-01-26 | Daemon health monitoring, hot reload, selection logic, `/status` API |
| [`v0.1.0`](https://github.com/Dicklesworthstone/remote_compilation_helper/tree/v0.1.0) | Tag | 2026-01-25 | Workspace scaffold: `rch`, `rchd`, `rch-wkr`, `rch-common`, `rch-telemetry` |

---

## [Unreleased]

## [v2.1.0] -- 2026-09-26 (release)

Range `v2.0.0..v2.1.0`: 532 non-merge commits in thirteen days before the release-prep
commits. 174 touched the core product (`rch`, `rchd`, `rch-wkr`, `rch-common`,
`rch-telemetry`, installer, dashboard, README) and 215 touched RABS. Many of those commits
say in their own messages that their new tests were not run on the authoring host. This
release's gate is what re-ran them, recorded in the summary at the top of this file. Two
defects surfaced by that gate were fixed here: a pre-serve fsync in daemon startup, and
four clippy lints in `rabs-wkr`.

### Durable job identity: `rch jobs attach | cancel | recover`

Every offloaded build now has a durable local lease. The lease records the wrapper's pid,
boot id and process start ticks, so a recycled PID cannot impersonate another job. The
daemon's job routes match on that identity. `rch jobs` lists the leases. `attach` follows
the original job, `cancel` stops only the matching daemon build, and `recover` reconciles
completion and fetches any outstanding outputs. None of them ever starts a second build.
Queued jobs can be cancelled durably before a worker admits them. Orphaned jobs release
their reservation once, and an uncertain execution is reported as a typed error, never
replayed. These commands are Unix-only and refuse daemons that lack the identity-aware
routes.

- [`4310d4b4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4310d4b481fd32dbb7bc705ae08eef3e9d7d2e31): lease identity (pid, boot_id, start ticks)
- [`0e64c878`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0e64c878af20399d20b3db34258422f1c67d8136): identity-aware daemon job routes
- [`81255eb3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/81255eb336e6b0fe2e80e64d120f28d2e357cb98): the `jobs attach/cancel/recover` CLI
- [`7eaebf10`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7eaebf1041afc20e07054f0fdffa4735c62cc2ed): durable queued cancellation and a separate queue-ID namespace
- [`b3e0c3bf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b3e0c3bf2950b76158e2060138944c69f3ca14be): orphan recovery without replay

### Daemon cancellation, reload and startup safety

- A reservation is released only after the worker confirms that the build's process group
  has exited ([`3a231167`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3a231167ed048b80661855e77ab51058b169d378)).
- Bulk cancellation completes even if the caller disconnects
  ([`4e8fb584`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4e8fb5847b41078ba8d80dd278cd019c4aad12f2)).
- A failed reload of `workers.toml` keeps the previous pool
  ([`c5065cbc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c5065cbcca665153218cf54485f592a6b124cedd)).
- CLI autostart hands off to a registered launchd service instead of racing it for the
  socket ([`e82d2ad5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e82d2ad58dd8abc0305cda748f98dee9192469e8),
  `bd-mhv3x`), and concurrent startups share one gate
  ([`950bccef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/950bccef742485fdfe769bed869643e528e7a678)).
- **Fixed in this release:** a fresh daemon no longer fsyncs its ownership journal between
  binding the socket and serving it. On a worker with heavy disk writeback, that fsync held
  startup for more than 10 seconds while the bound socket accepted connections that nothing
  answered. This was the root cause of 30 daemon test failures at the release candidate
  (`bd-5rbv4`). A restart that recovers existing state still persists before admitting work.

### Truthful outcomes and statistics

Build and test history now counts a run as successful only when it exits 0. Before this,
Cargo's exit 101 and signal kills could be recorded as successful compilations. The
`build_error_runs` bucket is gone. Savings estimates read `n/a (no local baseline)` instead
of assuming a 2x speedup. Launcher deadlines are reported separately from other SIGKILLs,
and exit 137 is no longer reported as out-of-memory without evidence.

- [`81ac3ead`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/81ac3ead1c2b9eba774092886fcbad150ea8653d): success means exit code 0 (`bd-88fpl`)
- [`e69e2717`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e69e2717cb8a955cab34550b2530f11179bedba2): `build_error_runs` removed
- [`71ce8fb9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/71ce8fb99350d2784a66f4fac3b27aa456f88740): no savings without an observed local baseline (`bd-jtlp7`)
- [`e2b5b5e4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e2b5b5e4d8e9eeec8761e12efe309e6f76c8e4fb): deadline kills distinguished from resource kills (`bd-9zcwn`)
- [`793d0667`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/793d0667ee0c19175b2f47ac0a5fd2e3d0bdd53c): deadline watchdog no longer wedges on a full stderr pipe (`bd-1we6i`; one real case hung for 24.5 hours)

### Artifact retrieval returns what was asked for

- A literal `cargo build --bin/--example` retrieves only the named payloads
  ([`a241bef9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a241bef987455a50beb70b5c0ae03374f3737682),
  [`84d3ace8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/84d3ace8ca2cc4e7f3fba733b176a045cd37ee6f)).
  So do `--no-run` test and bench executables, and `-o` outputs from rustc, GCC and Clang
  ([`eb7caef7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eb7caef7e341b0373157b3e1387ae4a69a84118c),
  [`57e365b9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/57e365b9243a0e19811b1eedf1ef6e0d84ac142d)).
- When no limit is configured, the retrieval retry budget scales with the selected payload
  size
  ([`5f1abbd3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5f1abbd3c559e8dff5585116c286c8d147821ff5)).
  Windows workers return artifacts through one bounded tar transport that honors the same
  selection
  ([`5bbd5794`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5bbd5794547ea92e430395f2640b56fefd9bc1c5)).
- ELF, Mach-O and PE outputs built for the wrong CPU are rejected after retrieval
  ([`c7dcb88d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7dcb88d00891cc1e6bf21f8416969d7eb708a1b)).
- Offloaded binaries carry the caller's source revision (`RCH_BUILD_SOURCE`, including
  `-dirty`/`-overlay-<fp>`) instead of whatever Git metadata the worker has
  ([`50193e21`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/50193e21dd0a34331d9958b572e1b30aa2abb941),
  GH #76, `bd-xho6o`).

### Source snapshot integrity and clean overlays

Source-root ownership now persists through upload, compile, retrieval and cleanup, and GC
honors it. Nested or aliased roots are serialized. Clean overlays can bind committed
sibling repositories with `--dependency-base PATH=REV`, and the execution receipt records
each one. Clean-overlay Cargo jobs fail closed with `RCH-E413` if a source, `-C`, a
`--config` file, or ambient worker Cargo config would escape the selection. The
worker-side guard exits 113.

- [`7ddd43e5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7ddd43e5a85322b42f3e6e40789586f0ab8eac3a): durable source-root grants
- [`4a5024ef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4a5024ef237769c9a2c741ef50a1df30b3b9de11): `--dependency-base`
- [`919aaf8c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/919aaf8cd60be121d1d038293f6a6373c9c0d95c), [`3ebd8d55`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3ebd8d55caa9dc31049f7bbac476a5cb45057390): fail-closed Cargo selection and the worker config guard
- Closed workstreams: `bd-cfv95`, `bd-e6n0j`, `bd-gqeor`

### Admission, capacity and required tools

- Admission also scores memory stall pressure (PSI)
  ([`626a3a1a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/626a3a1ac44f187fc663c853a5c7edeb2d84ec4e)).
- `/status` and `/ready` count only admissible workers
  ([`9e407c00`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9e407c0048f38fbe46c5cb008eee579379363a61), GH #75).
- Operators can declare verified tool probes in `workers.toml`, and jobs can require them
  with `rch exec --job --require-tool` or `[jobs] required_tools`
  ([`10e2b4cb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/10e2b4cbebb7a6d9bebc44fec1b570ad35e0a952)).
- Scheduled worker benchmarks are bounded on the worker itself
  ([`fb0344cf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fb0344cf6c1a119ce0e04f2e7c9eda5d3576a63c), `bd-tctxy`).

### Local-fallback visibility and dispatcher shims

Every local fallback or proof refusal is recorded as an incident (`RCH-I011`/`RCH-I012`)
with its reason, and `rch status` shows the last 24 hours' count and top reasons. The
dispatcher Cargo shims are restored from `general.role`, and `doctor` warns when they are
broken. Project `.rch/config.toml` is discovered from any directory up to the Git root.

- [`64fa4105`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/64fa4105b63e3436d3b41a2f54a3a67cd1311e12), [`55d6a76a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/55d6a76a811d17c1758848e057d7cefe470d4293): incident ledger and status summary (`bd-qawj7`)
- [`a9434612`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a94346125df6be6162cd3e12b0d9e2d5de45d568), [`5e8447c2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5e8447c2224d88071a457ead2f2b4ad634ff4364): shim role restore and doctor warning
- [`13f22289`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/13f22289e3976057c5a62dba68da55f706e2897e): project config walk-up

### OpenTelemetry

The daemon exports real request-duration metrics over OTLP. `rch doctor --reliability`
exports verdicts, probe durations and remediation outcomes, and flushes before exiting.

- [`30e35c6e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/30e35c6e61ae0241cd2577fd6f806658cd357371), [`c8085ba5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c8085ba5a49af078b26bb639705c4f424e06bf3f), [`80249e40`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/80249e4041775117550c2703859d43bae580c34b)

### RABS (experimental, operator-only, not in the prebuilt archives)

RABS still serves **no** automatic Cargo cache hits. `rabs-wrap` always runs the real
rustc, and nothing in production publishes to or serves from the action cache. The RABS
binaries are not in the release archives or the installer. What landed is operator
infrastructure:

- **Authenticated worker transport.** The worker link moved from plaintext JSON with a
  fixed token to native Asupersync mutual TLS with ATP control framing. Workers are
  admitted by SPKI pin and incarnation, and plaintext is allowed only on loopback
  ([`970da905`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/970da905f342c2b05871d5208be6605ecba7b189),
  [`5c36703c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5c36703c5237627608181c534ed5ed649305e9d4), `bd-085cm`).
- **Operator prepared builds and a durable job daemon.** Three commands move a prepared
  build through the pipeline: `rabsd --worker-prepare`, `--worker-build-tls`, and
  `--job-submit/status/wait/follow/cancel/resume/acknowledge/recover-local`. Together they
  ship an offline, locked source and toolchain bundle to a pinned worker, and they
  install the hash-verified outputs atomically. Recovery never re-runs the compiler
  ([`e9c33ec1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e9c33ec172795dde57ad7c04dbaa7a033d44a957),
  [`6c98907b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6c98907be78da71dda5bdf9a7d59de7ab9bc3b68),
  [`70f49148`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/70f49148662614e46c1bd01b80ebd7238966d7b0),
  [`2d3ad530`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2d3ad5303fe73810d68a8e67e32bbe4685dd5af2)).
- **CAS and manifest hardening.** Manifest namespace, hardlink and symlink validation,
  destination reservations keyed on raw bytes, sticky quarantine, and generation fences
  ([`0ba40a0c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0ba40a0ce8dbb8902032016c5fe8f2cf6ce84040),
  `bd-1rofg`, `bd-v9ho1`, `bd-9nnqm`).
- Known gaps at this release: the workspace-wide test run hangs in a `rabs-cas`
  crash-matrix test, and the new transport trips the nested-`block_on` architecture test
  (`bd-h3fu2`).

### Operator commands now do what they report (fixed at release prep)

- `rch fleet drain` used to print "drained" without contacting the daemon. It now drains
  each worker through the daemon, waits up to `--timeout` for in-flight builds, and
  reports `still_busy` / `idle_confirmed`. If any drain fails it exits 1 with
  `WorkerStateError` (`bd-bddpd`).
- `rch fleet deploy --drain-first` said "Active builds will be drained first" but never
  drained. It now drains, refuses the deploy if the targets are not confirmed idle
  within `--drain-timeout`, and re-enables the drained workers afterwards.
- `rch fleet status --watch` re-queries every 10 seconds instead of sleeping forever.
- The dead `rch doctor --install-deps` flag, which was parsed and never used, is removed.
- A project outside the configured canonical root is now decided local before a worker
  slot is reserved. The reason names the fix (`[path_topology] canonical_root`), and
  remote-required modes refuse instead. `rch diagnose` reports the same verdict. It used
  to say "WOULD INTERCEPT" while the build silently fell back locally (`bd-raobv`).
- `FORCE_COLOR` is honored as documented: `1` colors stderr without a TTY and overrides
  `TERM=dumb`, and `0` disables color. Only `NO_COLOR` outranks it.

### Behavior changes operators should know

- The SSH keepalive default is now 15 s (`ssh_server_alive_interval_secs`; 0 disables it).
- Success rates in history and the dashboard will drop, because only exit 0 now counts as
  success.
- A project's `.rch/config.toml` now also applies to nested crates. A repository-root
  `force_local` therefore keeps builds in subdirectories local too.
- New fail-closed clean-overlay refusals (`RCH-E413`; the worker-side guard exits 113).
- A missing, empty or comment-only `workers.toml` reload now fails and keeps the old fleet.
  An explicit `workers = []` still drains it.
- `rch jobs` refuses daemons that predate the identity-aware routes, so upgrade `rchd`
  together with `rch`.
- The RABS CAS metadata schema is now 23 (`credential_generation`).
- `rch doctor --install-deps` no longer exists.
- A build started outside the canonical root now runs locally without first reserving
  a worker, or is refused under `RCH_REQUIRE_REMOTE`, clean-overlay or receipt mode.
- `POST /release-worker` without a durable `build_id` is refused and not acknowledged.
  This has been true since [`0e64c878`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0e64c878af20399d20b3db34258422f1c67d8136); the e2e test now asserts it.
- The workspace is now publishable to crates.io. Internal path dependencies carry
  versions, and `rabs-protocol`, `rabs-key` and `rabs-cas` (which `rch` depends on) are no
  longer `publish = false`. Before this, only `rch-common` 1.0.26 had ever been
  published. The GitHub release notes record what was actually published.


## [v1.0.64] -- 2026-09-07 (release)

Three fixes for what happens *between* the hook and the worker, all reported from the field.
The headline is macOS: a stock `/usr/bin/rsync` on macOS 15+ is **openrsync** (protocol 29,
"rsync 2.6.9 compatible") and rejects every rsync 3.x flag rch used (`--info=progress2`,
`--compress-choice=zstd`, `--append-verify`) with `unrecognized option`, exit 1, before a
single byte moved — so on a Mac without Homebrew rsync every offload fell back to a local
build. rch now probes the flavour and adapts instead of assuming 3.x. The other two close
gaps found on the same fleet: an unpinned build offloaded to a different-platform worker
could rsync a foreign ELF straight over the caller's `target/<profile>/` tree undetected,
and the pooled Cargo target stores could not be moved off the worker's mirror filesystem.

**Delivered capability**

- **rsync flavour probe** (`rch-common/src/rsync_flavor.rs`, #66). `RsyncFlavor` classifies
  `rsync --version` as upstream rsync (with its version, so 3.1+, 3.0.x and Apple's 2.6.9
  are told apart), openrsync (with its protocol number), or unknown, and
  `RsyncCapabilities` maps that to the exact argv fragments each transfer builder needs.
  `resolve_rsync` picks the binary: an explicit `RCH_RSYNC_BIN`, then `[transfer]
  rsync_bin`, wins; otherwise a modern rsync in the well-known Homebrew/MacPorts/pkg
  locations (`/opt/homebrew/bin`, `/usr/local/bin`, `/opt/local/bin`, …) is preferred over
  a legacy PATH binary; only when nothing modern exists does rch drive the legacy binary with
  a compatibility argv verified against openrsync (`--progress --stats -vv`, zlib instead of
  zstd, cumulative progress and the zero-build-output proof degrade gracefully). The
  `--version` probe is capped at 5 s and memoized per process; `TransferPipeline` pins the
  resolved flavour for the whole job.
- **`rch doctor` gates on the probed flavour, not on presence** (#66). Modern rsync: pass.
  openrsync / 2.6.9: pass in *compatibility mode*, with the hint naming exactly the flags
  the resolved binary lacks and the platform remedy (`brew install rsync`; rch prefers the
  Homebrew binary automatically). Unrecognized banner: warning. Older than 2.6.9, missing, or
  misconfigured: fail.
- **Docs**: README "rsync Requirement (macOS note)" and the `[transfer] rsync_bin` example;
  QUICKSTART lists rsync as a prerequisite; the configuration guide documents `rsync_bin`
  and `RCH_RSYNC_BIN`.
- **Retrieved artifacts are typed against the requesting host** (`rch/src/hook/
  artifact_triple.rs`, #65, new `RCH-E327 BuildArtifactForeignTarget`). After retrieval the
  hook inspects the magic of executables under `target/<profile>/` (unpinned builds, expecting
  the local host) or `target/<triple>/<profile>/` (pinned `--target`, expecting that triple);
  Cargo cache trees are skipped and the gate fails open on partial evidence. A conclusive
  mismatch marks the local tree poisoned and tells the operator to rebuild for this host.
  Only kinds with an enumerable host output contract are typed (`cargo build`/`doc`/
  `zigbuild`); test, bench and coverage retrievals are the worker's by design and are not.
  `RCH_ALLOW_FOREIGN_ARTIFACTS=1` opts out for deliberate cross-build staging. The first cut
  opened the scope-stripped path instead of the manifest path and so could never fire; the
  follow-up fixed that and is covered by the module's ELF-on-macOS unit tests.
- **`[remediation.pooled_target] store_base`** (#64). Workers can place the multi-GB pooled
  Cargo target stores on an external volume instead of inside the project mirror. The
  hook's remote build commands, `rchd`'s stale-target sweep, `rch gc` and `rch cache status`
  all enumerate every scan root (mirror tree plus `store_base`), de-duplicated by path, with
  the byte cap applied per root. Docs now state the real rule for `[transfer] remote_base`
  (only consulted for `--clean-overlay` roots, Windows workers and `rch cache warm`; the
  documented `/tmp/rch` default was wrong). Existing stores are not migrated — setting
  `store_base` cold-starts the pool and the old directory is reclaimed by the idle sweep.
- **Toolchain**: `rust-toolchain.toml` pinned to `nightly-2026-08-31` (fleet-wide
  harmonization so shared hosts can drop extra nightlies).

**Closed workstreams**

- GitHub [#66](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/66)
  — bare `rsync --info=progress2` rejected by stock macOS openrsync.
- GitHub [#65](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/65)
  — foreign-platform artifacts retrieved over the local target tree.
- GitHub [#64](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/64)
  — pooled target stores on external worker volumes.
- [`bd-daspu`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl)
  closed after the fleet upgrade to v1.0.63 confirmed the lease-scan wedge fixed.
- [`bd-o7w6x`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl)
  **filed, still open**: hour-long remote builds die exit-137 and are mislabeled "resource
  exhaustion"; root-caused to the 3600 s external build timeout, not ssh drops or worker OOM.

**Representative commits**

- [`0bf11e4a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0bf11e4a)
  — rsync flavour detection, binary resolution, compatibility argv, doctor gate (#66).
- [`e3aea68f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e3aea68f)
  — rsync requirement docs and the exact-flags doctor hint (#66).
- [`dcdc01bd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dcdc01bd)
  / [`96cff429`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/96cff429)
  — artifact typing gate and its manifest-path fix (#65).
- [`da770b1b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/da770b1b)
  / [`f4271e09`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f4271e09)
  / [`357cbe3a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/357cbe3a)
  — `store_base` config, daemon sweep, gc/cache scan roots and docs (#64).

## [v1.0.63] -- 2026-09-03 (release)

A production daemon wedge, root-caused from a live sample. Every hook admission scans the
durable job-lease directory (`~/.local/state/rch/job-leases`); nothing ever reaped those
files, and once ~18k had accumulated the scan — which forked `/bin/kill -0` per stale lease,
synchronously, on the tokio runtime threads — monopolized every worker thread. The daemon
sat at 9% CPU, alive but unable to accept a socket connection (clients saw RCH-I010
"daemon socket refused"), and each wedge invited the CLI autostart to spawn replacement
daemons whose takeovers SIGTERMed in-flight builds (the churn filed as `bd-mhv3x`).

**Delivered capability**

- `is_process_alive` is a direct `kill(pid, 0)` syscall via `nix` (the crate forbids
  `unsafe_code`); `EPERM` counts as alive — the conservative direction for lease blocking.
- The lease scan reaps files that no longer block restart once their heartbeat is over an
  hour old, so the directory stays bounded by live work, not by history.
- Both async callers run the scan via `spawn_blocking`, so even a pathological directory can
  slow admissions but can never starve the accept loop again.

**Closed workstreams**

- [`bd-daspu`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl)
  — the wedge itself (P0), with the thread-sample evidence recorded on the bead.

**Representative commits**

- [`7b4a1972`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7b4a1972fa3e759aba167fb7d80ca4f24e43fe7c)
  — the fix and its reap/liveness tests.


### Shim v4: `RCH_SHIM_LOCAL_IDE=1` resolves a WORKING real cargo (tiered), fixing nightly-renamed-cargo hosts

The documented local-build escape hatch was dead exactly when it was needed. On a
host whose active toolchain cargo was renamed to `cargo-rch-real` (rch toolchain
wrapping, or a rustup update over it), the rustup proxy at `~/.cargo/bin/cargo`
cannot dispatch — rustup answers `the 'cargo' binary, normally provided by the
'cargo' component, is not applicable to the '<toolchain>' toolchain` — and the
shim's local fallback hardcoded exactly that proxy. So when remote offload
failed and the operator asked for a local build (`RCH_SHIM_LOCAL_IDE=1 cargo
build --release -p rch`), the escape hatch itself died (2026-08-30 fleet rollout
of `943b8e29` on a nightly-default dispatcher; the working manual workaround was
`RCH_CARGO_WRAPPER_BYPASS=1 ~/.rustup/toolchains/<tc>/bin/cargo-rch-real` with
the toolchain bin prepended to PATH — which is precisely what the shim now does
by itself). Bead
[`bd-73gdn`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl):
- **Tiered real-cargo resolution** in every local path of the cargo shim
  (`RCH_SHIM_LOCAL_IDE=1`, wrapper bypass, IDE diagnostics, the catch-all arm),
  first executable wins: `$RCH_REAL_CARGO` (new explicit operator override) →
  `$RCH_SHIM_REAL_CARGO` (the toolchain-wrapper handoff, preserving toolchain
  identity) → `<active-toolchain>/bin/cargo-rch-real` where the active toolchain
  is discovered via `rustc --print sysroot` (honors `RUSTUP_TOOLCHAIN` and
  `rust-toolchain.toml`, i.e. the toolchain the build would actually use) → the
  stock `~/.cargo/bin/cargo` proxy, correct wherever nothing was renamed.
- **Toolchain-bin PATH prepend**: when the resolved real cargo is a renamed
  `cargo-rch-real`, its directory is prepended to `PATH` so the build's rustc /
  clippy-driver resolve from the SAME toolchain — a repo `.cargo/config.toml`
  with `-Z` flags (e.g. `-Z threads=4`) needs nightly rustc even when the rustup
  default is stable. The rch toolchain wrapper's own local fallback gets the same
  prepend (wrap version 3).
- **Loud failure with a named fix**: when every tier comes up empty the shim now
  exits 127 listing what it tried and naming `RCH_REAL_CARGO` and
  `rch shim uninstall` as the remedies, instead of exec'ing a proxy that errors.
- **Agent-facing docs**: the tier order is now printed by `rch shim install`,
  carried in `rch shim --help`, and embedded as a comment block in the generated
  shim itself, so an agent hitting a broken local fallback can debug it in place.
- Everything else is preserved verbatim: offload routing, the fail-open /
  loop-break contract, the local `CARGO_BUILD_JOBS` cap, rust-analyzer handling.
  Hosts where nothing was renamed resolve tier 4 exactly as v3 did.

### Windows workers: pooled SSH never uses ControlMaster (wsurf permanently "unreachable")

The daemon's SSH pools (shared build/telemetry pool AND the dedicated health
pool) forced ControlMaster multiplexing for every worker — but Windows
OpenSSH has no ControlMaster support. On the Windows worker (`os = "windows"`)
a pooled session appears to connect and then every command over it hangs and
dies at the command stage, so each pooled health probe failed
deterministically with `Failed to wait for command completion` and the daemon
marked the worker permanently unreachable — while fresh one-shot SSH to the
same host worked fine (`rch workers probe` healthy, `rch check` degraded
15/16; 2026-08-30 incident on worker `wsurf`). Linux workers only ever hit
the same signature transiently and recovered via retries/circuit. Bead
[`bd-wgbx9`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl):

- **Pool-layer override** in `rch_common::SshPool`: a single helper
  (`pooled_client_options`) derives each pooled client's options and forces
  `control_master = false` whenever the worker's declared OS is `windows`
  (the reserved `os:windows` tag from `os = "windows"` in `workers.toml`,
  case-normalized). Both per-worker client construction sites in
  `get_or_create_client_entry` route through it, so every pool consumer
  (health, telemetry, cache cleanup, reclaim, stale-target reap, toolchain
  preflight) is fixed at once. `SshClient::connect`'s existing
  ControlMaster-failure retry could not catch this class — the mux connect
  succeeds; the commands hang.
- **`control_persist_idle` is NOT separately neutralized**: it is consulted
  only when `control_master` is true (`control_persist_mode`), so it is inert
  once mux is off and is left verbatim. Non-Windows workers keep the pool's
  options verbatim in full — warm-master reuse for the rest of the fleet is
  unchanged.
- Unit tests cover windows/linux × pool-mux/pool-non-mux at both the helper
  and the pool-entry layer (plus `os = "Windows"` case normalization).

### Windows workers: command execution dispatches to the system `ssh` binary

The Windows ControlMaster fix above stopped pooled Windows clients from
spending a warm master on a slave that never replies, but the underlying
command-execute path was still broken: the `openssh` crate 0.11.6 cannot
execute commands on Windows OpenSSH at all. The connect step uses a
different channel and works; the execute step does not — the slave never
completes the command channel, so every command hangs at the
`Failed to wait for command completion` boundary regardless of mux,
keepalive, or persist settings (2026-08-30 fleet diagnostic, 6/6 option
combinations all 12-second timeouts; see
`/Users/jemanuel/projects/wsurf-openssh-diag/FINDINGS.md`). The pool-side
override (`bd-wgbx9`) is correct but the daemon never gets there for
Windows workers — `Failed to wait for command completion` fires first.
The worker `wsurf` (the only Windows box) has been permanently marked
unreachable ever since, hidden by the persistent bypass state. Bead
[`bd-nfusx`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl):

- **System-ssh fallback at execute time** in `rch_common::ssh`: three
  helpers (`prefers_system_ssh`, `system_ssh_argv`, `system_ssh_execute`)
  plus a dispatch at the top of `SshClient::execute_with_timeout`. When
  `declared_os(&config.tags) == Some("windows")`, the dispatch spawns the
  system `ssh` binary directly via `tokio::process::Command` with
  `BatchMode=yes`, `ConnectTimeout=8`, `StrictHostKeyChecking=accept-new`,
  `-i <identity_file>`, the configured `ServerAliveInterval` (omitted at
  `0`), and `kill_on_drop(true)` so a timeout cannot leak an ssh child.
  Output is read concurrently off stdout / stderr with the same
  `MAX_OUTPUT_SIZE` cap the openssh-crate path enforces, and the result
  is a `CommandResult` with the same shape callers already consume.
  Linux / unlabelled workers keep the openssh-crate path verbatim —
  the dispatch key is identical to the one `pooled_client_options` uses,
  so the two Windows fallbacks cannot diverge on which workers they
  apply to.
- **Argv builder** is pure and testable. Identity file is tilde-expanded
  via `shellexpand::tilde` (the same call site as the openssh crate
  path), `WorkerConfig` has no port field so the argv has no `-p` flag
  (non-default ports travel as `host:port`), and the destination is
  `user@host`. The argv is `ssh -i <key> -o BatchMode=yes -o
  ConnectTimeout=8 -o StrictHostKeyChecking=accept-new [-o
  ServerAliveInterval=N] user@host command` — the same proven
  fleet-preflight arg set used by `rch/src/fleet/ssh.rs::SshExecutor`.
- **Unit tests** cover the dispatch key for `os:windows`, `os:Windows`
  (case normalization), `os:linux`, and an unlabelled worker; the argv
  builder for default keepalive, zero keepalive (omitted flag), long
  keepalive preserved verbatim, and tilde-expanded identity file; and a
  lockstep check that the dispatch key matches `pooled_client_options`.
- **Persistent bypass state is doing its job** (avoiding wasted probes
  on a known-bad worker) but will hide this fix until reset. After
  rolling out the new build, run `rch status --json | jq '.bypass'` and
  clear the wsurf bypass entry so the daemon re-evaluates against the
  new execute path.

### Custom cargo profiles sync their outputs; silent zero-output sync-backs fail loudly

Remote builds that write to a CUSTOM cargo profile directory (`cargo build --profile
release-perf` → `target/release-perf/`) reported success while syncing back only the
loose target-root metadata files (`.rustc_info.json`, `CACHEDIR.TAG`) — the actual
binary stayed on the worker and the LOCAL artifact silently remained the previous
build's. Observed across a 30-pass optimization session on franken_markdown
(`--profile release-perf --example fmd_perf_harness`: "4 files, 660 bytes" retrieved,
stale binary benchmarked unknowingly; every session had to md5-verify freshness or
fall back to `RCH_SHIM_LOCAL_IDE=1`). Two layers fix it (bead
[`bd-mpbav`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl)):

- **Profile-aware artifact patterns.** `--profile <name>` is extracted from the cargo
  command during pattern selection; custom profile names (whose output dir is
  `target/<name>/`, unlike `dev`/`test`→`debug` and `release`/`bench`→`release`)
  now add `target/<name>/**` plus the `--target <triple>` form
  `target/*/<name>/**` to the default-root sync, and the rebased
  `<name>/**` / `*/<name>/**` includes plus plain and triple-nested cache excludes
  to the custom-`CARGO_TARGET_DIR` sync.
- **Zero-build-output detection (RCH-E326).** Artifact retrievals now itemize every
  matched regular file (`--info=name2 --out-format='%i %n'`, transferred AND
  verified-up-to-date). For kinds with an enumerable output contract
  (`cargo build`/`doc`/`zigbuild`), a sync-back that succeeded yet matched zero
  build outputs — every matched file loose metadata or cache state — fails the
  build with `RCH-E326` (exit 102) naming the stale-local-artifact hazard and the
  expected output dirs, instead of surfacing the remote's exit 0. Up-to-date
  no-op rebuilds are recognized (their outputs appear as verified-current
  manifest entries) and never fire; evidence-incomplete manifests (older worker
  rsyncs, mock/Windows transports) fail open.

## [v1.0.62] -- 2026-08-29 (release)

The one route the tailnet API was still missing. `rch status --json` folds repo-convergence
into its output, but a dashboard collector asking over HTTP got `/status` without it — so
API-collected machines could never raise `worker.convergence_drift`, and a worker quietly
missing repos looked healthy from the fleet view (bead
[`bd-ngln7`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl)).

**Delivered capability**

- `GET /repo-convergence/status[?worker=<id>]` on the rchd tailnet API (`[api]` listener,
  `:9101`), token-gated like `/status`, serving the exact body the Unix socket serves.
- The dashboard collector (`dashboard/tools/snapshot.mjs`) issues it as a fifth GET and folds
  the answer into the synthesized status section, so `worker.convergence_drift` problem rows
  fire identically on API-collected and ssh-collected machines. An rchd too old to serve the
  route (404) leaves the convergence column UNKNOWN with a named `repo-convergence: HTTP 404`
  collection error — never a silent "no drift".

**Closed workstreams**

- [`bd-ngln7`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl)
  — serve `/repo-convergence/status` on the rchd tailnet API.

**Representative commits**

- [`af2e77a9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/af2e77a963a170374058a5df47599075da3fa496)
  — the route, its token gate, and the router tests.
- [`2418b69d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2418b69dd1317fd9e9239d81440f2584e01d6a45)
  — the collector's fifth GET with the 404-means-unknown fallback and tests.
- [`5c2ac121`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5c2ac1210649bae27fcf8b286554487fa2a9372e)
  — compile fix and route documentation.

## [v1.0.61] -- 2026-08-29 (release)

### Tailnet status API, 2-minute fleet snapshots, `web/` retired

Three changes that turn the fleet dashboard from a 20-minute-old picture into a
live one and let agents on any tailnet machine ask a dispatcher what is wrong
right now.

- **`rchd` tailnet status API** (`[api]` in `config.toml`, bd-2f5ms). The daemon's
  full `/status` JSON — the same body the `0600` Unix socket serves — plus
  `/workers/capabilities` and a new `/workers/config` (static tags/priority/slots)
  over TCP, bearer-token gated (`Authorization: Bearer` or `X-Rch-Token`,
  constant-time compare). `bind = "tailscale"` resolves the machine's Tailscale
  IPv4 at startup (port 9101); the bind address must be loopback or inside
  Tailscale's ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) unless
  `allow_any_addr = true`, and the daemon refuses to start the API without a token
  unless `no_token = true` is explicit. `/health`, `/ready`, `/metrics`, `/budget`
  stay open on that listener too. A bad `[api]` section is logged with its fix and
  the daemon runs on without the API. CLI: `rchd --api-bind`, `--api-token-file`;
  `rch config set|get|show` know `api.*` (the token value is never echoed).
- **Collector over the API** (`dashboard/tools/snapshot.mjs`, bd-04ifk). A
  dispatcher written `name=100.x.y.z:9101` is asked over HTTP (four GETs, ~1 s for
  the whole fleet) instead of ssh; posture is derived by the CLI's exact rule and
  hints come from the daemon's `issues[]`. The dev-machine-local self-checks
  (`rch doctor`, `shim status`, `hook status`) still go over ssh, but only every 15
  minutes, cached. An API that does not answer falls back to the full ssh probe
  for that machine and says so. Dev-machine rows carry `via: api|ssh`.
- **Publish without a deploy.** `dashboard/scripts/publish-snapshot.sh` collects and
  uploads only the ciphertext to a Vercel Blob store every 120 s
  (`packaging/launchd/com.local.rch-dashboard-publish.plist`); the app and
  `/api/fleet` fetch it at runtime (`RCH_DASH_DATA_URL` / `VITE_RCH_DASH_DATA_URL`)
  and fall back to the deploy-time copy **saying so** (banner;
  `X-Rch-Snapshot-Source` header). `deploy-vercel.sh` now only ships code, hourly.
  The `/api/fleet` KDF cache no longer binds the ciphertext IV, so it survives the
  snapshot rotating under the same salt. Measured: fleet change → visible in ≤3 min
  (was 20–40).
- **`web/` retired** (bd-oxdl1). `rch web` no longer spawns a Next.js dev server
  nobody's installed `rch` could find; it opens `[dashboard] url` (or `--url`,
  `RCH_DASHBOARD_URL`) and prints the agent endpoint. `RCH-E900/E901` now mean "no
  dashboard URL configured" / "not an http(s) URL". Dependabot watches
  `/dashboard` instead of `/web`; the remediation e2e checks the dashboard's
  problems module. The `web/` directory is removed from the tree.

### Fleet dashboard: problems with actions, agent diagnose views, dev-machine self-checks

The `dashboard/` fleet console (Vite/React, encrypted static snapshot, deployed to
Vercel; first landed 2026-08-26 in [`6865d09`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6865d09)…[`e8ec3a7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e8ec3a7) without a changelog entry)
now leverages what the daemon already knew and collects three things it did not:

- **Collector** (`dashboard/tools/snapshot.mjs`): three new probe sections on the same
  single ssh connection — `rch doctor --json`, `rch shim status --json`,
  `rch hook status --json` — so a dev machine with **no Claude Code hook**, a stale or
  shadowed cargo shim, or **compiler processes running outside rch right now** is a
  named problem instead of a grey "idle" card. `daemon.alerts[]` and `daemon.issues[]`
  are kept again (they had been dropped as unread), along with active builds **with the
  daemon's stall detectors**, queued builds, repo convergence, test counters, and
  per-worker pressure confidence / policy rule / circuit recovery / bypass code.
  Remediation hints are capped worst-first, not daemon-order-first. An unreachable
  machine's detail is the ssh/rch error line, not the 2 KB probe script.
- **Problems** (`dashboard/src/problems.js`): one module derives the problem list for the
  page and for `/api/fleet`, so they cannot disagree. Every row carries `action` (the
  command), `on` (where to run it) and `since` (from the daemon's alert lifecycle);
  `next_actions[]` folds them into distinct commands per machine. N identical
  "dev machine degraded" rows caused by the same sick workers collapse into one
  `fleet.degraded` row naming the workers. New kinds: `dev.hook_missing`,
  `dev.unmanaged_local_builds`, `dev.shim_missing/stale`, `dev.doctor_failed/warnings`,
  `dev.daemon_version_skew`, `dev.collection_error`, `worker.convergence_drift`,
  `build.hook_dead`, `build.stalled`.
- **Agent endpoint** (`GET /api/fleet`, `npm run llm`): schema `rch.fleet.llm.v2`;
  `view=problems` (cheapest poll), `view=diagnose&target=<machine|worker>` (everything
  about one entity, incl. its per-dev-machine derated slot readings and what every other
  box says about it), `view=help` (the contract and problem-kind catalogue, no key
  needed), `target=` filtering on every view, `404` listing the known ids, `400`s that
  point at `?view=help`. Dev-machine rows now say `offload_pct`+`basis`, `hook`, `shim`,
  `doctor`, `local_now`; the summary carries `verdict`, `hooks_missing`,
  `local_builds_running`, `daemon_version`, `version_skew`.
- **Page**: a Problems panel (same rows, copyable actions, cross-links) replaces the two
  banners; dev-machine cards flag hook/shim/local-compile/doctor/stalled-build state and
  the drawer shows interception state, builds in flight with stall flags, and daemon
  alerts/issues.
- **Tests**: probe fixtures cover all seven sections and each failing alone; parity now
  proves the browser and endpoint paths emit byte-identical problem rows; endpoint tests
  cover help/problems/diagnose/target/404 and **fail** rather than silently passing two
  assertions when the passphrase is absent; four hardcoded-`true` checks in e2e/prod are
  real assertions; prod-check also hits `/api/fleet` and compares its problem count to
  the page's.
- **Ops**: the launchd refresh agent is checked in at `packaging/launchd/` with the real
  cadence (20 min, bounded by Vercel's deploy quota) documented instead of the README's
  10-minute crontab. Follow-ups filed: `bd-04ifk` (publish the blob without a deploy),
  `bd-2f5ms` (authenticated remote rchd API for live cross-machine diagnosis),
  `bd-oxdl1` (retire or wire in `web/`).

## [v1.0.60] -- 2026-08-28 (release)

### Local shim fallbacks capped (shim v3)

- Every local-exec path in the generated shims (`cargo`, `cargo-clippy`, the toolchain
  wrapper) now routes through `exec_local`, which sets `CARGO_BUILD_JOBS` when it is not
  already set — the one lever that outranks a repo's own `.cargo/config.toml`. A committed
  `jobs = -1` on a 128-thread box had meant 127 concurrent `rustc`, each forking a ~1 GB
  `rust-lld`, exhausting RAM and swap while `rch shim status` reported every toolchain
  wrapped. Default cap 8; `RCH_LOCAL_MAX_JOBS` overrides; an explicit `CARGO_BUILD_JOBS`
  always wins; the offload path stays uncapped (workers do their own slot accounting).
  `SHIM_VERSION` 2 → 3, `TOOLCHAIN_WRAP_VERSION` 1 → 2 — run `rch shim install` after
  upgrading.
- Disk-pressure policy adapts to small tmpfs mounts.
- Windows worker telemetry parses CIM samples for CPU/memory; `rch-wkr` resolves
  rustup/tool binaries with the `.exe` suffix (bd-jdcxd).
- Socket `reload` honours the launch-time `--workers-config` path (bd-xqg58).

## [v1.0.59] -- 2026-08-27 (release)

### Shim offload leaks fixed (shim v2)

- The cargo shim no longer sends every `--message-format` build local — only
  rust-analyzer's rendered-diagnostic formats stay local — and `cargo-clippy` is shimmed so
  direct invocations offload. A `RUSTC_WORKSPACE_WRAPPER` guard keeps `cargo clippy`
  producing lints. `SHIM_VERSION` → 2; run `rch shim install` after upgrading.

## [v1.0.58] -- 2026-08-26 (tag only)

No GitHub Release exists for this tag: the installer and the fleet's nightly updater kept
serving v1.0.57 until v1.0.59 was published. The tag is dated 2026-08-26 (this section was
originally headed 2026-08-24, the date the notes were written).

278 commits since v1.0.57. Two themes: **RABS**, a new build-sidecar subsystem that lands
in full, and **job mode**, which opens rch's remote-execution rails to work that is not a
compilation.

### Worker-side rustc cap per job (#49)

- **`compilation.remote_build_jobs`** (default `auto`) exports `CARGO_BUILD_JOBS` in the
  remote build session so one offloaded cargo job no longer forks `nproc` rustc on the
  worker. `total_slots` bounds concurrent *jobs*; this bounds parallelism *within* a job,
  which is the axis that was actually exhausting RAM. `auto` is computed on the worker
  from its live cores and memory as `clamp(ram_gib / 8, 2, min(nproc, 8))`; `off`
  restores the old behavior; an integer pins a fixed count. Explicit intent always wins:
  a `CARGO_BUILD_JOBS` already in the worker session (e.g. `/etc/environment`), forwarded
  through the env allowlist, written inline in the command, a `-j` flag, or a project
  `.cargo/config.toml` `[build] jobs` are all left untouched. Windows workers are skipped.
  (Commit [`cf040af0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cf040af0), in the v1.0.58 tag; previously mis-filed under Unreleased.)

(v1.0.57 shipped as a GitHub release on 2026-08-15 without a changelog entry; this section
covers v1.0.57..v1.0.58 only.)

### Job mode — remote execution for non-compilation work

- **`rch exec --job`** admits a command that the classifier would otherwise reject. The
  transparent shell hook's compilation-only admission is unchanged; this is an explicit,
  opt-in path for work that is deliberately remote.

  ```
  rch exec --job --result-dir fuzz/corpus --result-dir crashes -- ./fuzz_target.sh
  ```

- **`--result-dir`** declares directories to bring back, repeatable and order-preserving.
  It is refused without `--job`, so it cannot quietly widen sync-back for ordinary builds.
- **Job-mode admissions queue on active-project exclusion** rather than being refused
  outright. Previously the queue activated only for `AllWorkersBusy`, so a sharded caller
  hit `NoAdmissibleWorkers` and got no wait at all.
- **Exactly one structured result envelope per invocation**, emitted at every terminal
  path, with stdout kept envelope-only while remote command output streams to stderr. This
  is what lets a caller distinguish "the remote command exited non-zero", "rch fell back
  locally and *that* exited non-zero", and "rch itself failed" — a distinction numeric exit
  status cannot carry, since `RCH-Ennn` values are diagnostic identifiers rather than a
  disjoint exit namespace.

  Addresses the proposal in GH#27.

### RABS — Asupersync-native Accelerated Build Sidecar

A new subsystem across `rabs-cas`, `rabs-protocol`, `rabs-key`, `rabs-scheduler`,
`rabs-sandbox`, `rabs-action`, `rabs-replay`, `rabs-wrap`, `rabs-asupersync`, `rabs-wkr`
and `rabsd`. All RABS crates are `publish = false`.

- **Content-addressed store** with ownership-safe provisional recovery, a native-child
  gate, worker reconcile, and cache inventory.
- **Cacheability gating** that refuses to cache a build script whose output depends on an
  imported clock, with suffix-tolerant clock detection and a zero-divergence gate plus
  cacheability report.
- **Scheduler** with permit-chain total ordering, cross-edge single-flight, plane grants,
  and bounded lineage waiters.
- **Durable coordinator fencing** over protocol primitives, with worker fences and
  coordinator lease tracking.
- **Sandbox** network-isolation policy contracts and brokered-fetch lease validation, with
  canonical mounts and a namespace spec.
- **Edge cargo resolution** contract and snapshot validation.

### rch / rchd / rch-wkr

- **Worker-state hygiene**: multi-base GC, reconcile and inventory CLI, plus a
  mirror-ownership probe.
- **Honest disk-pressure reporting** and expanded probe diagnostics in worker selection.

### Fixed

- 26 fixes across the workspace, concentrated in `rch` and the RABS crates.

---

## [v1.0.57] -- 2026-08-15 (release)

547 non-merge commits, 2026-08-05 → 2026-08-15 (release published 2026-08-15, tagged commit
[`7013f4cf`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7013f4cf)).
Two stories run in this window and they barely touch: (1) **RABS is born** — every crate in
the "Remote Artifact Build Sidecar" workspace (`rabs-protocol`, `rabs-key`, `rabs-cas`,
`rabs-sandbox`, `rabs-scheduler`, `rabs-asupersync`, `rabs-action`, `rabs-replay`, `rabs-wrap`,
`rabs-wkr`, `rabsd`) has zero commits before this range and a working shadow-mode spine by
the end of it; (2) **rch/rchd keep shipping independently** — fleet-role policy, durable
admin-disable state, CPU-capability quarantine, target-dir bloat reaping, and a batch of
release-blocking fixes landed the same week, none of it RABS. The GitHub Release notes for
v1.0.57 mention only the second story: RABS was still shadow-only. (v1.0.58, 278 commits
later, is where RABS lands in full.)

### RABS genesis — the master plan becomes a 513-bead epic graph and ten crates

Before 2026-08-06 the repo has no `rabs-*` crate; `COMPREHENSIVE_MASTER_PLAN_FOR_RABS_ASUPERSYNC_NATIVE.md`
(v1.6) is checked in the same day the workspace is scaffolded and immediately turned into a
full bead graph — Epics A through T (`remote_compilation_helper-rabs-root-4pidu.19` through
`.38`), 510 beads in one commit, corrected by a same-day "fresh-eyes audit." The next three
days (~330 commits) build the epics as pure libraries with no daemon wiring yet.

#### Delivered capability

- Ten new crates in the Cargo workspace plus the `rabsd` daemon binary, none of which existed at v1.0.56.
- `rabs-protocol`: five schema-version registries, a 23-family stable reason-code registry, a shared redaction/data-classification library, byte-preserving path/argv/env wire types, and requested→resolved snapshot-lineage sealing.
- `rabs-key`: declared-invocation-output derivation, a Layer-0 configuration pack with exact toolchain/capability detection, and the first `rch why`/DAG-browser explainability scaffolding.
- `rabs-cas`: schema-v13 durable content store with provisional-ancestor closures, adoption-edge tracking, ZSTD compression-policy tiers, and commit-ack gating on CAS + metadata durability.
- `rabs-sandbox`: canonical pseudo-file/locale/timezone/device allowlists, immutable read-only source-snapshot mounts, and deterministic OUT_DIR/incremental/temp/home path remapping validated by a cross-worktree acceptance harness.

#### Closed workstreams

- [`remote_compilation_helper-rabs-root-4pidu.19`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) RABS Epic A: repository and architecture foundation
- [`remote_compilation_helper-rabs-root-4pidu.22`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) RABS Epic D: canonical execroot and path handling (65 commits, the busiest epic in the range)
- [`remote_compilation_helper-rabs-root-4pidu.26`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) RABS Epic H: durable CAS and metadata

#### Representative commits

- [`9ff533b9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9ff533b9) scaffolds rabs-protocol, rabs-key, rabs-action, and rabs-cas in one commit — the birth of the workspace
- [`0d0e2546`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0d0e2546) writes 510 beads in a single commit, turning the master plan into a tracked epic graph
- [`b12a8de6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b12a8de6) adds the RABS Asupersync-native accelerated build sidecar master plan
- [`fea5d926`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fea5d926) rabs-sandbox D009: a deterministic epoch makes Cargo's mtime-based fingerprint worktree-invariant, root-caused live via `cargo -vv` on hz2

### The bridge-plan pivot and the S1–S8 spine — RABS goes live in shadow mode

By 2026-08-10 the epic-by-epic build was producing correct libraries but no running system.
`RABS_BRIDGE_PLAN.md` records a same-day "reality check" and replaces epic-order execution
with a spine-first plan: get one real, live, end-to-end path working before finishing any
more epics. Milestones S1 through S8 landed in under 36 hours (08-10 to 08-11).

#### Delivered capability

- S1: `rabsd` boots a real `rabs-asupersync` runtime island (not a mock) on csd and hz2.
- S2: `rabs-wrap`, a tiny `RUSTC_WRAPPER` binary with a breaker-gated daemon consult, meeting an enforced 8.4 ms end-to-end p95 overhead gate.
- S3: a live UDS server in the rabsd edge region (with a same-day fix for concurrent daemons colliding on the default socket path).
- S4: a shadow decision plane over real production build traffic — computes real Epic-F action keys and emits pass-through "would-have-hit" evidence without altering any build output.
- S5: `rabs-wkr` worker session with orchestrated canonical execution, proven live on hz2.
- S6: the coordinator role boots in-process with leases/arbiter/singleflight mounted and leader/follower degraded-mode acceptance.
- S7: `rabsd doctor`, capability-gated fleet deploy scripts, and packaging/CI.
- S8: fault-injection chaos slice plus a compressed 24-hour shadow soak, both green.
- Post-spine hardening (08-12): rabsd refuses a cache hit whose materialized outputs differ from the caller's real work.

#### Closed workstreams

- [`bd-c7331`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S1: rabsd binary + real Asupersync runtime island (M2 keystone)
- [`bd-gj6vd`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S2: rabs-wrap tiny wrapper binary (real RUSTC_WRAPPER)
- [`bd-vyhr0`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S3: UDS server in the rabsd edge region
- [`bd-w94g8`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S4: shadow decision plane over production traffic
- [`bd-085cm`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S5: rabs-wkr skeleton — real ATP session + orchestrated canonical execution
- [`bd-z360j`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S6: coordinator role boots in-process
- [`bd-n8qt3`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S7: packaging + fleet provisioning of rabs binaries
- [`bd-rb754`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) S8: spine chaos slice — fault injection + 24h shadow soak

#### Representative commits

- [`28ea3f8a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/28ea3f8a) RABS bridge plan: spine-first gap closure from the 2026-08-10 reality check
- [`151ad102`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/151ad102) S1 — rabsd boots the real asupersync runtime island
- [`aae09051`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aae09051) S2 — the tiny RUSTC_WRAPPER binary with breaker-gated daemon consult
- [`8047e569`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8047e569) S3 — UDS edge server goes live
- [`15ea763b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/15ea763b) S4 — shadow decision plane over live traffic
- [`42b50f31`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/42b50f31) rabsd refuses a cache hit whose outputs differ from the caller's actual work

### Fleet reliability hardening — role policy, durable disable state, and target-dir bloat

Running in parallel with the early RABS scaffolding (08-06 to 08-09), rch/rchd picked up a
batch of operational fixes aimed at the worker fleet, independent of RABS entirely.

#### Delivered capability

- `general.role = dispatcher|worker|hybrid`: box-level fail-closed queueing policy replaces the old per-call `RCH_REQUIRE_REMOTE` env var.
- `AdminDisableStore` persists worker admin-disable state across `rchd` restarts (a restart used to silently re-enable a worker an operator had disabled).
- CPU-capability (SIGILL) fault detection: workers that fault on unsupported instructions are auto-quarantined instead of surfacing as false build failures; `rch-wkr` probes and reports the x86-64 microarch level (v1..v4) with a soft pre-v3 selection penalty.
- `rch cache status` and `rch gc [--dry-run]`: agent-facing on-demand reap surfaces, backed by an optional per-worker byte-cap LRU eviction policy and a long-TTL pooled-dir reaper for "immortal pool corpses" — the fix for target-dir bloat silently consuming worker disk.
- `rchd`'s restart-admission barrier no longer wedges permanently when a dead wrapper process holds a lease.
- macOS: `rch`/`rchd` prefer an existing `~/.config/rch/config.toml` over the `ProjectDirs`-derived `~/Library/Application Support/...` path.

#### Closed workstreams

- [`bd-wywsj`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) general.role = dispatcher|worker|hybrid — box-level fail-closed/queue policy
- [`bd-8zxz7`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) cpu-capability-fault quarantine not durable across rchd restarts (ovh-b incident)
- [`bd-68hon`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) auto-detect & handle worker CPU-capability (SIGILL) faults
- [`bd-9fgeu`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) macOS: rch+rchd silently ignore the documented ~/.config/rch/config.toml
- [`bd-8e1mx`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) rchd restart-admission barrier permanently wedged by dead-wrapper job leases

#### Representative commits

- [`89a26e1a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/89a26e1a) `BoxRole` dispatcher/worker/hybrid for fleet machine identity
- [`2ae4a338`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ae4a338) durable `AdminDisableStore`, rehydrated across rchd restarts
- [`a89ee345`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a89ee345) optional per-worker byte-cap LRU for stale target reaping
- [`ab5befee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ab5befee) prefer existing XDG `~/.config/rch` over ProjectDirs on macOS
- [`310f8b8d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/310f8b8d) unwedge the restart-admission barrier from dead-wrapper leases

### Release-week fix batch — the issues named in the v1.0.57 release notes

Every "Added"/"Fixed" line in the GitHub Release comes from a concentrated 2026-08-14 push,
three days after the RABS spine was declared complete and shadow-only.

#### Delivered capability

- macOS-native telemetry (GH #39): `rch-telemetry` collects real CPU/memory via `host_processor_info`/`vm_stat`/`sysctl` instead of returning zeros from a missing `/proc`.
- SpeedScore persistence (GH #40): `rchd` persists a worker's SpeedScore before marking its benchmark done, so a crash/restart mid-cycle no longer discards a fresh benchmark; unknown telemetry age logs as `-1` instead of `u64::MAX`.
- Durable per-worker cargo git-dep cache (GH #42): the hook keeps a per-worker `CARGO_HOME` across jobs so git dependencies are fetched once per worker, not once per job.
- Stable-toolchain pin fix (GH #43): `rch` no longer stamps a stable rustc commit date onto rustup as if it were a nightly.
- `min_free_gb` probe timeout fails closed: capability probes on loaded hosts get a 25 s budget so a timed-out disk-floor probe can no longer silently admit jobs below the configured floor.

#### Representative commits

- [`d64190db`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d64190db) collect real CPU/memory on macOS without /proc (#39)
- [`cddbcae1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cddbcae1) persist SpeedScore before treating a benchmark as done (#40)
- [`9f985350`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f985350) keep a durable per-worker CARGO_HOME across jobs (#42)
- [`c5a237a1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c5a237a1) never stamp a stable rustc commit date onto rustup (#43)
- [`b23cecad`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b23cecad) give loaded-host capability probes a 25 s budget

## [v1.0.56] -- 2026-08-04 (release)

First published release since v1.0.53; v1.0.54 and v1.0.55 were git-tag-only
(GitHub Actions could not run the release pipeline), so their changes ship
here as binaries for the first time.

### Added

- **GH #38 — the canonical project root is configurable.** `path_topology`
  roots (`canonical_project_root`, `extra_project_roots`) are wired into the
  `rch config set` / `rch config reset` arms with validation, so fleets that
  do not keep code under `/data/projects` can point rch at their real layout
  without hand-editing config files.
- **Clean-overlay execution receipts and admission.** Successful clean-overlay
  runs emit receipts; concurrent overlay roots are guarded, root identity is
  bound, and isolated clean-overlay jobs are admitted correctly.
- **Durable client job leases and daemon restart admission guards**
  (bd-6xhh9.2/.3/.4), including retention of missing-worker bypass records.

### Fixed

- **SpeedScore benchmarks compile and emit finite, parseable output**: the
  compilation benchmark actually compiles, JSON scores are finite, and pretty
  `Score` lines parse; worker probes no longer report NaN/garbage SpeedScores.
- **Windows worker transfers** (v1.0.54/v1.0.55 content): tar/ssh stderr is
  drained concurrently (no more deadlocked transfers), retrieval can no longer
  clobber the source, and transfers are bounded by a timeout.
- Lockfile pruned of unused entries; benchmark/test formatting cleaned up.

---

## [v1.0.55] -- 2026-08-02 (tag only)

Two-commit follow-up to the just-shipped Windows worker platform. The Windows tar-over-ssh
transport piped the mirror process's stderr (local `tar` on sync, remote `ssh` on retrieve)
but never drained it — a chatty `tar` (concurrent writes, locked files, permission noise)
could fill the ~64 KB pipe, block the process, starve the stdout pump, and hang the whole
transfer; it is now drained concurrently via a spawned sink task. Paired with a docs pass
that generalizes the Windows-worker setup guide (`C:/rch` tar-over-ssh transport, v1
limitations) for use outside the original fleet.

- [`d629beee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d629beee) fixes a latent deadlock in Windows transfers — rare in practice, but a hang with no timeout
- [`3c26f428`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3c26f428) genericizes the Windows-worker skill docs for other fleets

## [v1.0.54] -- 2026-08-02 (tag only)

Ships the first Windows worker platform. Remote compilation had assumed a POSIX worker
everywhere (rsync, `/data/tmp/rch`, `timeout(1)`); this threads a
`WorkerPlatform::{Posix, Windows}` through the transfer pipeline without touching POSIX
defaults. `SelectedWorker.declared_os` (serde-default) carries the operator-declared OS from
the daemon so old hooks stay compatible; Windows workers sync/retrieve via tar-over-ssh under
`C:/rch` (accepting both `C:/` and `C:\` as absolute overrides), skip the POSIX `timeout(1)`
wrapper and the `setsid`/pgid watchdog (which would otherwise hang SSH until timeout on a
successful Windows build), and disable streaming progress.

- [`27d95e5b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/27d95e5b) the platform threading itself — wire field, transfer pipeline, orchestration
- [`277848f6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/277848f6) locks drive-path parsing and the pgid-watchdog skip so the Windows path can't regress to Unix assumptions
- [`d1dc306a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d1dc306a) fills the new `declared_os` fixture field so the suite compiles under the wire change

## [v1.0.53] -- 2026-08-02 (release)

21 commits, but not a single linear line of work: the merge commit [`9f52da57`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f52da57) ("integrate
origin/main with local RCH fixes as remote supersets") reconciled two histories that had
independently diverged from v1.0.52 — an 11-commit local fix branch dated 2026-05-15 →
2026-07-25, and 5 commits that origin/main had advanced in the same window — and the OS-gate
feature landed on top of that reconciliation. Author dates on 11 of the 21 commits therefore
predate the nominal window; they only reached `main` on 2026-07-29.

### Host-OS worker admission gate

Cross-platform fleets had no way to keep a command that needs a specific host OS (a
`*-pc-windows-msvc` build needing the MSVC toolchain, `*-apple-*` needing the macOS SDK)
from being routed to a worker structurally incapable of producing that artifact.

#### Delivered capability

- Opt-in `os` field in `workers.toml` (`linux | darwin | windows`) that makes a worker **exclusive**: admissible only for commands requiring that OS; a worker declaring nothing admits exactly as before.
- Requirement derived from the command's `--target` triple (`*-pc-windows-msvc` → windows, `*-apple-*` → darwin; `*-pc-windows-gnu`/wasm stay unconstrained), reusing the existing `SelectionRequest::command` field so the gate holds across mixed `rch`/`rchd` versions in one fleet.
- Gate enforced in three independent places (`WorkerSelector::get_eligible_workers`, `try_fallback`, `build_selection_diagnostics`) so `rch status` reports the exclusion as `os.declared_mismatch` instead of disagreeing with the scheduler; no admissible worker falls back to local rather than dispatching to a host that can't build it.
- Corrected `WORKERS.md`/`workers-template.toml`, which had documented a `required_tags` gate that never existed in source (tags are descriptive only).
- Repaired a `main` compile break the merge reconciliation had introduced (`ErrorCode::BuildCargoWorkspaceInheritance` missing a `description()` arm; a dead closure in `status.rs`).

#### Representative commits

- [`974ac383`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/974ac383) the OS-gate feature itself, gated in three places for consistency
- [`08b2fcf9`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/08b2fcf9) restores workspace-inheritance error handling the merge reconciliation had dropped
- [`a4f7e8bc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a4f7e8bc) repairs the resulting `main` compile break
- [`ef21509c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ef21509c) documents the gate and retracts the phantom `required_tags` claim

### Local fixes branch reconciled: path-topology, worker pins, fleet pressure, transfer stalls

An 11-commit local branch (2026-05-15 → 2026-07-25) covering path-dependency workspace
sync, worker-pin selection, fleet-pressure visibility, and transfer-stall bounding had
drifted from `origin/main` by roughly 488 upstream commits before [`9f52da57`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9f52da57) reconciled the
two "best of both," explicitly keeping local intent where remote had not yet absorbed it.

#### Delivered capability

- Policy-normalized absolute path dependencies allowed through path-topology; path-dependency workspace sync roots isolated per project; synced-manifest path attributes rewritten and workspace-inherited path dependencies synced.
- `rch status` surfaces pressure-blocked fleet state instead of hiding it.
- `preferred_workers` is an authoritative pin — both `WorkerSelector` and the legacy selection path return `NoMatchingWorkers` rather than silently substituting a different eligible worker.
- Artifact transfer stalls bounded; the remote-required non-compilation refusal gets its own error code.
- Remote sync topology and manifest rewriting driven from `PathTopologyPolicy`/config instead of hardcoded `/dp → /data/projects` and `/tmp/rch-sync` constants; a `replace_sources()` pass that had been corrupting non-path manifest metadata was dropped for the targeted rewriter; floating rust channels (`stable`/`beta`/`nightly`) matched by family instead of exact version, so a plain-`nightly` project stops being refused by every worker on a different nightly date.

#### Representative commits

- [`4f7931e0`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4f7931e0) isolates path-dependency workspace sync roots
- [`6fea0b34`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6fea0b34) makes worker pins authoritative instead of a soft hint
- [`ac84dd29`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ac84dd29) bounds artifact transfer stalls
- [`e3bbabdb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e3bbabdb) drives remote sync from configuration, drops the corrupting source-rewrite pass
- [`8daea511`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8daea511) matches floating rust channels by family, not exact date/version

Three of these commits carry bracketed tracker refs (`[br-bd-3bhcb]`, `[br-bd-17c65.10.19]`,
`[br-bd-17c65.10.17.1.3]`) that do not resolve to any record in the current
`.beads/issues.jsonl`; they are quoted from the commit messages, not linked.

### Upstream fleet-refusal legibility and capability probing

While the local branch above was in flight, `origin/main` independently shipped a self-audit
batch fix (issues #30–#35) for refusal legibility plus per-toolchain capability probing,
merged into the same reconciliation.

#### Delivered capability

- Refusals route through `summary_critical()` (always-on stderr) instead of the default-silent `summary()`, so an `rc=1` refusal is no longer indistinguishable from a crashed toolchain; retryable refusals get exit code 103 versus exit 1 for permanent ones.
- Stale worker-side `target/` residue is no longer re-pulled onto the local project root when a custom `CARGO_TARGET_DIR` is in play (previously a spurious E309 on otherwise-complete builds).
- The capability probe records installed rustup **components** per toolchain, not just toolchains/targets — a worker missing `clippy`/`rustfmt` for the pinned nightly used to report healthy and get routed lint work it silently failed.

#### Closed workstreams

- [`bd-vc61a`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) Capability probe records toolchains/targets but not COMPONENTS
- [`bd-u9mo8`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) `rch shim install|status|uninstall` (canonical cargo wrapper) — closure recorded; the feature shipped in v1.0.52

#### Representative commits

- [`10198772`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/10198772) refusal-legibility and stale-target-pull batch fix (rch#30–35)
- [`85398183`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85398183) per-toolchain COMPONENTS probing (bd-vc61a)
- [`9318f5c7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9318f5c7) files bd-68hon (worker CPU-capability SIGILL auto-handling), root-caused live against the Ivy Bridge `ovh-b` worker; closed later, in v1.0.57

## [v1.0.52] -- 2026-07-23 (release)

### Added

- **`rch shim install|status|uninstall` — the canonical cargo offload wrapper.**
  rch only auto-intercepts builds via the Claude Code PreToolUse hook, so Codex,
  plain shells, scripts, and CI — which invoke `cargo` directly with no hook — were
  compiling **locally** on orchestrator boxes, defeating the point of rch. rch already
  honored a cargo-wrapper contract (it sets `RCH_CARGO_WRAPPER_BYPASS=1` on local
  fallback) but never shipped the wrapper, so every box hand-rolled one or had none.
  This ships the ONE canonical wrapper as a first-class command:
  - harness-agnostic — every agent that runs `cargo` via `PATH` now offloads;
  - loop-safe (honors `RCH_CARGO_WRAPPER_BYPASS`), fails open if `rch` is absent, and
    leaves rust-analyzer (`--message-format`) builds local;
  - offloads only `build|test|check|clippy|bench|doc|nextest`; everything else is local;
  - installs to a dedicated `~/.rch/shims/` (not `~/.local/bin`, which acfs manages);
  - `--allow-local-fallback` toggles fail-open; default is fail-closed (queue for a
    worker, never build locally) — appropriate for a dispatcher box;
  - `rch shim status` reports version drift, `PATH` order, and any local builds running.

  Install **only** on dispatcher boxes (that offload OUT); never on a worker box (a
  worker runs cargo via `rch-wkr` and the shim would re-offload/loop). Part of a larger
  effort tracked as an epic (dispatcher `general.role`, a loud local-build alarm, and
  install/watchdog durability to follow).

### Fixed

- Tidied two nightly-clippy findings (`collapsible_if`, `manual_contains`) in the
  linked-git-worktree upload path so the tree is clean under `-D warnings`.

---

## [v1.0.51] -- 2026-07-22 (release)

### Fixed

- **The bypass↔telemetry stranding deadlock that silently dropped the whole fleet
  to local builds.** A circuit trip quarantined a worker and persisted a
  `BypassRecord`; the telemetry poller then skipped quarantined workers, but the
  bypass recovery gate requires *fresh telemetry* before promoting a worker — so a
  quarantined worker could never produce the evidence needed for its own recovery.
  Restarting `rchd` did not help, because `reconcile_on_start` re-applied the
  persisted record. Meanwhile every offload fell back to local execution with no
  fleet-level signal (root cause of the 2026-07-16 offload meltdown).
  `should_poll_worker` now gates on the **admin** axis (`AdminIntent::Drained |
  Disabled`) instead of `WorkerStatus`, which collapses every quarantine state into
  `Unreachable`.
- **`rch workers enable` is now durable.** The enable handler deletes the persisted
  bypass record (mirroring `rejoin`), so an operator re-enable survives a daemon
  restart instead of being re-quarantined from disk on the next start.
- **Health probes no longer cascade into fleet-wide quarantine.** Health checks get
  their own SSH ControlMaster pool, separate from the shared build/telemetry pool.
  The health probe is what opens the circuit that quarantines a worker, so a single
  wedged control socket could previously false-fail every probe at once.
- **`cargo zigbuild` is no longer dispatched to workers that cannot run it.**
  `CargoZigbuild` mapped to `RequiredRuntime::Rust`, and the finer `needs_zig` check
  is only enforced by `assess_admissibility`, which the daemon's selection path never
  calls — so any rustc-capable worker was admitted. On a worker without
  cargo-zigbuild the build fails with `error: no such command: 'zigbuild'`, which
  matches neither `is_toolchain_failure` nor `detect_worker_system_dependency_failure`,
  so the nonzero exit reached the user verbatim instead of falling open to local.

### Added

- **`cargo zigbuild` cross-compile offload.** New `CompilationKind::CargoZigbuild`
  covering both `cargo zigbuild ...` and the standalone `cargo-zigbuild` binary
  (build forms only). Artifact retrieval is triple-aware — cargo-zigbuild always
  builds for an explicit `--target`, so output lands under
  `target/<triple>/<profile>/`, which the ordinary Rust globs miss entirely — with
  triple-nested cache excludes on the custom-`CARGO_TARGET_DIR` path.
- **`RequiredRuntime::Zig`**, gated on `WorkerCapabilities::has_zig()`, which requires
  **both** `zig` and `cargo-zigbuild`: zig alone cannot run the subcommand, and
  cargo-zigbuild alone cannot link (it shells out to `zig cc`). `rch-wkr` probes both.
- **Fleet-degraded alarm.** `rchd` now emits an edge-triggered warning when ≥75% of
  the last 20 selections returned no worker (clearing at ≤40%), so a fleet-wide silent
  local fallback is visible in the daemon journal instead of only in per-hook output.

### Upgrade notes

- **Upgrade `rch-wkr` on workers, not just the orchestrators.** Worker selection reads
  capabilities from `rch-wkr capabilities` JSON. Until the new `rch-wkr` is deployed,
  `zig_version`/`cargo_zigbuild_version` are absent, `has_zig()` is false, and
  zigbuilds run locally rather than offloading — the safe direction, and it
  self-resolves on worker upgrade.
- `RequiredRuntime` gained a `Zig` variant, which appears in the `SelectionRequest`
  wire format. Keep `rch` and `rchd` at the same version, as with the Go/TypeScript
  offload in 1.0.48.

---

## [v1.0.50] -- 2026-07-17 (draft release — never published)

`gh release view v1.0.50` reports `isDraft: true` with no publish date: the tag exists and
the notes below describe what it carries, but nothing was ever served from it; installers
skipped from v1.0.49 to v1.0.51.

### Added

- **Fail-closed clean-overlay remote proofs for shared working trees.** `rch
  exec` now accepts an immutable `--base <commit>` plus `--clean-overlay` and
  explicit `--overlay-path` selections (or `--no-overlay`). The remote source
  tree is built from `git archive` and only the selected, validated paths are
  overlaid, so unrelated local dirt cannot enter a proof build. The pipeline
  rejects deletions, type changes, symlink or submodule surfaces, ambiguous
  spellings, export-affecting attributes, source mutation during capture, and
  post-transfer fingerprint drift. Clean-overlay execution is remote-only and
  never falls back to the ambient local tree.

### Fixed

- **Shell suffix classification is byte-faithful and fail-closed.** Benign
  pipes, redirects, and backgrounding remain offloadable without rewriting
  file-descriptor adjacency, while embedded newlines and carriage returns are
  rejected before a command can be re-emitted.
- **Release gates remain deterministic inside isolated overlays.** Doctor
  startup probes now honor explicit test binaries, generated Cargo fixtures
  declare standalone workspaces, and compact harness directory identifiers keep
  Unix-domain socket paths below the platform limit.

---

## [v1.0.49] -- 2026-07-15 (release)

### Polyglot offload: Go, TypeScript, and Nix join the fleet

Through v1.0.47, rch only offloaded Cargo/rustc (plus gcc/bun/node). Agent swarms running
`go build`, `go test`, `tsc`, or `nix build` got zero interception — every one of those ran
locally, so a dispatch box could carry a load average over 100 while dozens of Rust-only
worker slots sat idle. This wave adds real classification and worker capability gating for
three more toolchains, plus a correctness fix for cross-repo Cargo path dependencies that
could otherwise silently desync a remote build. Landed via PR #29.

#### Delivered capability

- New `CompilationKind::{GoBuild, GoTest, GoVet, Tsc}` — the `workers.toml` `tags = ["bun","go","rust"]` entries had implied Go/TS offload worked since day one; `required_tags` was never read anywhere, so it never did.
- Nix build/test routing: `nix build`, legacy `nix-build`, `nix flake check`, and non-interactive `nix develop -c` / `nix shell -c` are classified and routed only to workers that probe a real `nix` binary with a populated `/nix/store`; interactive/mutating Nix subcommands fall back to local.
- `node_modules` is provisioned worker-side for `tsc` instead of rsynced (macOS-native `.node` binaries would be unusable on a Linux worker).
- The PreToolUse hook stopped attaching an ambient rustup toolchain to non-Rust dispatches (a `go build` was carrying `nightly-2026-07-11` along for the ride).
- `fix(cargo): materialize every local path closure` — derives a manifest-only materialization closure (normal/build/dev/target/optional/workspace-inherited/patch/transitive path deps) separate from the active cargo-metadata execution DAG, and fails closed with a new `RCH-E415` (with actionable evidence) instead of silently syncing only the primary root.
- Installer: an active system-level `rchd.service` is treated as authoritative on worker hosts, so Easy Mode no longer installs a redundant user-level daemon that nightly updates could resurrect alongside root's (issue #28).

#### Representative commits

- [`1213f4ef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1213f4ef) `feat(classifier): offload Go and TypeScript builds` — new compilation kinds + capability gating
- [`c6fe8dee`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c6fe8dee) `feat(offload): route Nix builds to nix-capable workers` (#26)
- [`325a7503`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/325a7503) probe + require a real nix (binary + populated /nix/store)
- [`167d5117`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/167d5117) materialize every local path closure — new `RCH-E415` fail-closed path
- [`a17ec093`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a17ec093) installer avoids a duplicate user daemon on worker hosts (#28)

There is no `v1.0.48` tag: the sequence goes straight from v1.0.47 to v1.0.49.

## [v1.0.47] -- 2026-07-02 (release)

Two-commit release shipping one large, deliberately atomic fix:
[`facb7b2d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/facb7b2d)
`feat(rchd): self-healing worker circuits + SSH connection reuse; managed build-artifact dirs`.
A fleet audit found the periodic daemon subsystems (health, telemetry, capability probe,
cache-cleanup, stale-target-reap, reclaim, toolchain probe) each opening fresh SSH sessions,
and the resulting handshake flood (~72/min) was itself making healthy workers look
unreachable and tripping their circuit breakers. The fix threads one shared `SshPool` (warm
`ControlMaster`, bounded `ControlPersist`) through every subsystem, collapsing that to ~12
warm masters; unifies the two circuit-breaker stores into one source of truth via
`CircuitStats::apply_health_outcome` so `enable()` and a successful benchmark actually
reset/promote state, half-open recovery needs exactly `success_threshold` clean probes, and a
transient half-open failure no longer reopens the circuit; and defaults the remote
build-artifact prefix (`CARGO_TARGET_DIR`/`TMPDIR`/Go caches) to the managed `/data/tmp/rch`
zone instead of leaking into unscanned paths (root cause of a 241 GB `/root/cass-ft-target`
filling a worker). The second commit
([`0c22f427`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0c22f427))
files the Nix-offload design bead that lands in v1.0.49.

The orphan tag `rch-local-superseded-20260710` (2026-07-09) sits only on local backup
branches and is not an ancestor of any release: an abandoned parallel-agent branch that
reimplemented the same SSH-pool + circuit-breaker idea already shipped in [`facb7b2d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/facb7b2d).

## [v1.0.46] -- 2026-06-25 (release)

Small CI-hardening release closing the trailing edge of the session-history-remediation
program. [`bfa76f3b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bfa76f3b)
and [`71727d57`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/71727d57)
add a release-asset-completeness gate plus a linux-musl row to the test-release matrix, then
rework the gate to be installability/platform-based rather than a brittle file-count check
(`bd-qb0if`). [`90ff452a`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/90ff452a)
closes `bd-o0lxa`, confirming the cosign-tolerance self-update fix (PR #25) was
independently validated.

## [v1.0.45] -- 2026-06-25 (release)

### Session-history-remediation program: closeout (epics 7, 10, 16 + root)

`bd-session-history-remediation-ocv9i` — "RCH session-history remediation program from
complete history analysis" — was the dominant epic across v1.0.42 and v1.0.45, built from a
full audit of real agent session logs. This release closes its remaining P0/P1 sub-epics:
OS/arch-aware fleet update with release-provenance verification (epic 7), capacity-queue
semantics under multi-agent load (epic 10), and cross-cutting fault-injection/release gates
via a real-fleet smoke/soak profile (epic 16) — then closes the root program itself.

#### Delivered capability

- Release-provenance verification + deploy audit: a fleet-deploy enforcement gate, so a worker binary that doesn't match the expected release provenance is refused rather than silently deployed.
- `rch self-test --smoke --load` real-fleet profile: `DesiredVsLiveFleet`, `ProofModeRefusal`, `cargo_canary`/`artifact_retrieval`/`queue_attach_cancel`, disk/inode admission, and capabilities smoke scenarios — each built against a mock-SSH executor and then proven live against the real fleet, fixing two daemon canary bugs only the live run surfaced.
- Multi-agent storm-control E2E foundation, proven live on a 12-worker fleet (epic 10.4) — validates queue-when-busy and job-reattach semantics under real concurrent load.
- A CI/release validation-matrix gate with close-reason evidence audit (epic 16.5).
- rch#23 fleet-packaging fixes: workspace deps switched from absolute `/dp` paths to crates.io, a linux-x86_64 prebuilt fallback (musl → gnu) for the installer, and a clean-checkout CI guard.
- Cosign-tolerant signature verification lands on `main` via PR #25 — the same fix v1.0.44 had already fleet-deployed off a divergent branch.
- Hook classifier: cargo/rustc wrapped in a benign pipe, redirect, background `&`, or `bash -c "..."` was previously rejected by the Tier-1 structural filter and run locally — since those are the dominant agent invocation forms, `force_remote=true` orchestrators were silently defeated, producing exactly the local rustc storms rch exists to prevent (issue #24). `classify_command` now handles both safely at depth 0.
- `zcecy.14` (hook hot-path de-monolithization) closes: `hook.rs` down to 1992 lines via five submodule extractions.

#### Closed workstreams

- [`bd-session-history-remediation-ocv9i`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) RCH session-history remediation program — root closed COMPLETE
- [`bd-session-history-remediation-ocv9i.7`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) P0: OS/arch-aware fleet update and worker binary validation
- [`bd-session-history-remediation-ocv9i.10`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) P1: Capacity queue semantics and job reattach
- [`bd-session-history-remediation-ocv9i.16`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) P0: Cross-cutting validation fault injection and release gates
- [`remote_compilation_helper-zcecy`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) Epic: rch hook hot-path — performance + reliability hardening

#### Representative commits

- [`06aad61c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/06aad61c) closes epics 7/16 and the root program
- [`c4ed7bba`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c4ed7bba) enforce release-provenance gate + deploy audit in fleet deploy
- [`a1c6ec38`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a1c6ec38) wire `rch self-test --smoke --load` live storm-control
- [`8d6e3fe1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8d6e3fe1) use crates.io deps instead of absolute /dp paths (rch#23)
- [`a5757a48`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a5757a48) closes `zcecy.14` — hook.rs de-monolithized to 1992 lines
- [`8ceeb066`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8ceeb066) offload cargo/rustc when wrapped in benign pipe/redirect/bg/bash -c (#24)

## [v1.0.44] -- 2026-06-24 (release)

Fleet hotfix built off v1.0.43 (the deployed baseline) plus two cherry-picked `main` fixes,
built locally because GitHub Actions was gridlocked (50+ hour queue). Headline: `rch update`
no longer hard-fails on hosts without `cosign`
([`d67e6022`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d67e6022)) —
signature verification degrades to a warning (checksum stays enforced) when a release ships
a sigstore bundle but `cosign` isn't installed, unblocking self-update across the cosign-less
worker fleet. Also cherry-picks a stalled-Cargo-git-fetch classifier
([`41405976`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/41405976))
and a bound on piggyback telemetry collection so a finished build's optional telemetry run
can no longer keep it looking "active." Only aarch64-darwin and x86_64-linux-gnu assets were
built; the same cosign fix later landed formally on `main` via PR #25 in v1.0.45.

## [v1.0.43] -- 2026-06-19 (release)

Single-commit release:
[`141ae56b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/141ae56b)
`feat(routing): source preferred_workers from project .rch/config.toml` — per-project
worker-preference routing, built directly on v1.0.42.

## [v1.0.42] -- 2026-06-18 (release)

The largest release in this span — 190 commits over ten days (2026-06-08 → 2026-06-18),
dominated by two epics: the session-history-remediation program's opening wave, and a
parallel hook-hot-path de-monolithization effort.

### Session-history-remediation program: launch (epics 1, 3, 5, 17)

The epic `bd-session-history-remediation-ocv9i` was scoped directly from a review of real
agent session logs, targeting the failure modes showing up in the wild: workers stuck in a
manual-recovery bypass state, hooks that couldn't self-heal a dead daemon socket,
silently-ignored placement env vars, and unredacted secrets in proof output.

#### Delivered capability

- Bypass recovery service: a probe/backoff/canary auto-rejoin loop so a worker temporarily bypassed for a failure no longer needs a manual `rch workers enable` to recover (epic 1.3).
- Hook socket-failure recovery: structured incidents plus autostart hardening when the daemon socket is unreachable (epic 3.1).
- Agent-facing proof handoff output format (epic 5.4), and a canonical placement-controls registry (`rch-common/src/placement.rs`) resolving `RCH_WORKER`, `RCH_FORCE_REMOTE`/`RCH_REQUIRE_REMOTE`, `RCH_QUEUE_WHEN_BUSY`, `RCH_VISIBILITY` and their aliases into a `PlacementPlan` that never silently drops an unrecognized or superseded knob — fixing a previously **silently-ignored `RCH_FORCE_REMOTE`** (epic 13.5).
- Central remediation config schema + default policy, wired into `init`/`doctor`/`lint`/`diff`/`export` rollout, with E2E golden-test coverage (epic 17.1–17.3).
- `redact_secrets` wired into every remediation output surface plus shell E2E leak guards (`bd-53ga7`).
- `rch sync --force` — an agent-safe force-resync command (`bd-apg5l`).
- `rch capabilities` webhook notifications fire on reliability-verdict transitions.

#### Closed workstreams

- [`bd-session-history-remediation-ocv9i.1`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) P0: Temporary bypass and auto-rejoin worker lifecycle
- [`bd-session-history-remediation-ocv9i.3`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) P0: Hook daemon doctor mutual self-healing
- [`bd-session-history-remediation-ocv9i.5`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) P0: Proof mode and deferred proof queue
- [`bd-session-history-remediation-ocv9i.13.5`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) First-class placement queue and visibility controls for agents
- [`bd-session-history-remediation-ocv9i.17`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) P1: Config defaults installer and upgrade rollout

#### Representative commits

- [`e333c8fe`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e333c8fe) bypass recovery service — probe/backoff/canary auto-rejoin loop
- [`0320b32d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0320b32d) hook socket-failure recovery incidents + autostart hardening
- [`9b332c31`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9b332c31) central remediation config schema + default policy
- [`d3c6272b`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d3c6272b) redact secrets at free-text output surfaces
- [`70ac75a2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/70ac75a2) wire remediation config into init/doctor/lint/diff/export rollout

### Hook hot-path de-monolithization (epic zcecy.14)

`remote_compilation_helper-zcecy` began carving `rch/src/hook.rs` into focused submodules
(29 commits reference `zcecy` in this range). This release extracts the SSH command runner,
command-parsing, formatting, and repo-updater pre-sync subsystems; the effort completes in
v1.0.45.

#### Representative commits

- [`3d9c24d5`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3d9c24d5) extract hook::ssh submodule + rename to run_offload_ssh_command
- [`2b880d07`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2b880d07) extract hook::command_parsing submodule
- [`5b4fcb04`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5b4fcb04) extract hook::formatting submodule — hook.rs now ≤ 2000 lines
- [`9dff82aa`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9dff82aa) extract repo_updater pre-sync subsystem from hook.rs

### Fleet reliability and scheduler correctness

A cluster of independent fixes targeting worker dispatch and connection health, several from
a dedicated fleet audit.

#### Delivered capability

- Self-healing circuit window + first-class worker priority (#21): `CircuitStats::error_rate()` computes over a bounded recent-results window instead of unbounded lifetime counters, and `close()` clears `recent_results` — fixes long-uptime daemons silently dropping healthy workers from dispatch (the recurring "not enough free build slots" flapping). Priority becomes a first-class selection input.
- `SshPool` validates connection liveness on borrow instead of trusting a possibly-dead pooled connection.
- Remote target-dir reuse + narrowed sync-back (#19): the remote cargo target-dir name is a stable key derived from `(project_root, toolchain, target)` instead of unique-per-invocation, so builds stop cold-recompiling the full dependency graph and leaving GBs of throwaway per-job target dirs; sync-back fails loud on missing artifacts.
- Watchdog stdio detach (#20): a successful build releases its SSH session immediately instead of holding it open.
- Fleet deploy guards against OS/arch binary mismatch, so a mismatched worker binary is refused rather than bricking the target.
- `cache_gc` staging walk never follows symlinks; `rch-wkr` status messages use a non-panicking stderr write.
- Hot-path performance budgets + regression suite (epic 16.7).
- CI nightly toolchain pin bumped 2025-11-01 → 2026-06-06 (#22), fixing an `ftui-widgets` E0658 that had blocked all builds/releases off `main`.

#### Representative commits

- [`11877499`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/11877499) self-healing circuit window + first-class worker priority (#21)
- [`48488480`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/48488480) reuse remote target dirs, narrow sync-back, fail loud on missing artifacts (#19)
- [`8fdff510`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8fdff510) detach watchdog timer stdio so successful builds release the SSH session (#20)
- [`2f74d98f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2f74d98f) SshPool validates connection liveness on borrow
- [`69a7ac24`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/69a7ac24) bump pinned nightly 2025-11-01 → 2026-06-06 (#22)

## [v1.0.41] -- 2026-06-08 (release)

### Added

- **Autonomous worker-side stale-target reaper (default-OFF).** `rchd` gains an
  optional periodic background sweep that SSHes each healthy worker every
  `interval_mins` (default 120) and reaps abandoned per-job `.rch-target-*-job-*`
  / `.rch-target-*-pid-*` dirs idle >`idle_hours` (default 12h) across **all**
  repos under the worker's canonical project root — closing the gap where the
  orchestrator hook only ever reaps the single repo currently being built (the
  ~1.6 TB-across-the-fleet accumulation). Shares one predicate with the hook
  reaper (`rch_common::stale_target_reap`) so the two cannot drift. Depth-robust
  (`find -maxdepth 8 -prune`, catches nested workspace members), canonicalizes a
  symlinked base, and re-asserts a ≥2-path-segment guard on the resolved root.
  **Ships default-OFF** (this is an autonomous periodic deleter targeting
  `/data/projects`); enable per-host with `RCH_WORKER_REAP_ENABLE=1` or
  `[stale_target_reap] enabled = true`, disable with `RCH_WORKER_REAP_DISABLE=1`.

### Changed

- **Orchestrator hook reaper reverted to cheap current-project-only.** With the
  daemon now handling cross-repo GC, the hook reaper no longer does a full
  `find` over the canonical root on every build dispatch (the v1.0.38/39
  behavior) — it again sweeps only the just-built repo's sibling per-job dirs via
  a `cd`-based glob (which also follows a symlinked project dir natively). This
  removes the per-dispatch full-tree walk.

### Fixes

- **`rch daemon restart` now cycles a systemd-managed rchd.** On hosts where
  rchd runs as a systemd `--user` (or system) unit, the old socket-shutdown +
  spawn path could not restart the unit (systemd respawned the old on-disk
  image; the manual spawn deferred to systemd and exited), leaving a stale
  binary running. `rch daemon restart` now detects a systemd-managed rchd and
  restarts via `systemctl [--user] restart rchd`, falling back to the manual
  path for user-launched daemons and macOS launchd.
- **`rch update` retries transient download/checksum failures.** GitHub
  `502/503/504`/`429` and request timeouts on the release asset or its `.sha256`
  sidecar are now retried with bounded backoff (4 attempts, 2s/5s/15s) instead
  of aborting (the "Checksum not found" symptom was a 504 on the sidecar). A
  genuine checksum **mismatch** (corruption) and a `404` (asset absent) remain
  hard failures.

---

## [v1.0.40] -- 2026-06-08 (release)

### Fixes

- **`rch exec` reaps the whole test process group at the runtime cap.** Killing
  only the direct child left grandchildren (test servers, fixtures) orphaned —
  observed as 20-45h orphan trees pinning worker resources. The cap now reaps the
  entire process group. (Also tightens `rchd` cache-cleanup and cancellation
  handling.)

---

## [v1.0.39] -- 2026-06-08 (release)

### Fixes

- **Stale-target reaper now works when the canonical root is a symlink on the
  worker.** v1.0.38 rooted the sweep at the orchestrator's `canonical_root`, but
  on a real worker that path is frequently a symlink (the macOS orchestrator
  passes `/Users/<u>/projects`, which is a symlink to `/data/projects` on the
  worker) and `find <symlink>` does not descend the target without `-L`. The
  reaper was therefore a silent no-op for builds dispatched from such an
  orchestrator (found by live canary testing). The generated reap script now
  canonicalizes the root and the live-dir path at runtime (`cd … && pwd -P`)
  before walking, so `find` traverses the real tree and the live-dir exclusion
  still matches the physical paths `find` emits. `-L` is deliberately *not* used
  (following arbitrary in-tree symlinks during a root-owned delete sweep is
  unsafe). A defense-in-depth check re-asserts the ≥2-path-segment invariant on
  the *resolved* root before any `find`/`rm`.

---

## [v1.0.38] -- 2026-06-08 (release)

### Fixes

- **Stale-target reaper now sweeps every project under the canonical root.**
  The reaper (added in v1.0.34) only ever swept the *current* build's project
  directory, so once a project stopped dispatching builds its abandoned per-job
  `.rch-target-<host>-job-*` dirs were never revisited and accumulated forever
  (observed: 72 dirs / 332G on a single worker). It now roots its sweep at the
  same `canonical_root` (`/data/projects`) where per-job dirs are actually
  created, using a depth-robust `find -maxdepth 8 -type d -name
  '.rch-target-*-job-*' -o -name '.rch-target-*-pid-*' -prune` that matches
  top-level repos, canonical `<id>/<hash>` layouts, and nested workspace members
  alike (the old fixed-depth `*/*/` glob silently missed both 1-level and
  3+-level dirs). The `is_safe_reap_path` guard, the >12h newest-descendant idle
  check (no `-type f`, so a freshly `mkdir`'d concurrent build survives — the
  v1.0.35 race fix), and full-path exclusion of the live job dir are all
  preserved; the live dir is excluded by exact path and a fresh project's dirs
  are protected by the idle check.

- **Isolated CARGO_HOME staging honors `TMPDIR`.** Per-job cargo-home dirs were
  hardcoded under `/tmp` (`/tmp/rch-cargo-home-*`), which eats RAM on workers
  with a tmpfs `/tmp`. The base is now resolved on the worker at execution time
  to `$TMPDIR` (if a real directory) → `/data/tmp` (if present) → `/tmp`. The
  `rch-cargo-home-` basename prefix is unchanged so external cleanup (sbh) still
  matches, and the resolution is done in shell with all values double-quoted, so
  a hostile `$TMPDIR` cannot inject. (rchd under systemd does not inherit PAM's
  `/etc/environment`, so the resolution is explicit rather than relying on the
  daemon's inherited env.)

---

## [v1.0.37] -- 2026-06-02 (release)

### Fixes

- **rchd: enforce a single instance via systemd cgroup detection** to stop
  orphan/duplicate daemons (no-op on macOS / non-unit hosts).

---

## [v1.0.36] -- 2026-06-02 (release)

### Fixes

- **rch-common: pin a finite ControlPersist** to stop the SSH control-master
  leak (leaked masters + telemetry gap). Corrects the `control_persist_idle`
  documentation accordingly.

---

## [v1.0.35] -- 2026-05-30 (release)

### Fixes

- **Stale-target reaper: don't reap a just-created sibling.** The reaper's
  recency check used `find -type f`, which finds nothing in a per-job dir that
  a *concurrent* build has just `mkdir`'d but not yet written a file into — so it
  could delete an active build's target dir (the build then fails and must
  retry). The check now considers the directory itself and any descendant
  (`find <dir> -mmin -N`), so a freshly-created dir is kept by its own recent
  mtime while genuinely-abandoned dirs are still reaped. Also corrected the
  reaper's doc comments (it does not assert per-job dirs are "reused", and the
  call awaits a quick SSH dispatch rather than adding zero latency).

---

## [v1.0.34] -- 2026-05-30 (release)

### Worker disk hygiene

- **Reap abandoned per-job remote target directories.** Forwarded-`CARGO_TARGET_DIR`
  builds get a per-job target dir on the worker
  (`.rch-target-<worker>-job-<id>-<ts>-<seq>`) that rch previously never cleaned
  up, so they accumulated until worker disks filled (observed on a worker whose
  single btrfs root hit 100% from ~600G of stale per-job dirs). After each sync,
  rch now opportunistically removes sibling per-job dirs on the chosen worker
  whose **newest file is older than an idle threshold** (default **12h**,
  overridable via `RCH_STALE_TARGET_REAP_HOURS`, floored at 1h). Because per-job
  dirs are *reused* across an agent's edit-compile-fix loop, the reaper keys on
  recent file activity so an in-progress incremental cache is always preserved —
  it never clips a live build or races a concurrent build on the same project,
  even with multiple agents building it on the same worker. The removal is
  detached on the worker and best-effort, so it adds no latency to the build.
  Inputs are charset-guarded before being embedded in the remote reap script.

---

## [v1.0.33] -- 2026-05-29 (release)

### Restart-storm eradication and release-pipeline unblocking

A systemd interaction bug had been silently restart-storming rchd on four Linux controllers
(28k–34k restarts observed) while flooding the Mac controller's log capture at 2.1 GB/day,
and in parallel the GitHub Actions release workflow had been failing for three consecutive
tag attempts (v1.0.29–v1.0.31 all 24h-timed-out). This version fixes both the daemon-level
bug and the CI pipeline that ships it.

#### Delivered capability

- `rchd::bind_daemon_socket` waits for the current socket owner to free it under systemd (`INVOCATION_ID` set) instead of exiting 1 and triggering `Restart=always` storms; standalone invocations keep fail-fast behavior.
- `rch::doctor::spawn_rchd` self-heal prefers `systemctl --user start rchd.service` (idempotent) over nohup-spawning a competing detached daemon that could permanently seize the socket.
- Telemetry poller's per-worker SSH connect/disconnect lines demoted from INFO to `debug!`, plus a log retention cap (`RCH_LOG_MAX_FILES`, default 7) — ends the 8.3M-line/day log flood.
- `sd_notify` (`Type=notify` readiness, `READY=1` + `STATUS=`) so `systemctl status` shows why a waiting rchd looks idle; `wait_for_socket` probes for a live listener instead of stat-ing the path.
- CI: pinned `RUSTUP_TOOLCHAIN` (the "can't find crate for `core`" failure that had silently broken every release build since v1.0.29), patched `/dp/` path deps on SIP-protected macOS runners, and dropped the broken Windows build and the runner-starved macOS x86_64 job from `publish.needs`.

#### Representative commits

- [`23c2e40e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/23c2e40e) systemd wait-for-owner + prefer `systemctl start` over nohup-spawn; INFO→debug log demotion + retention cap
- [`96aeb2cb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/96aeb2cb) retry on transient bind errors; testable `bind_daemon_socket_with_mode` split
- [`31ab11e3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/31ab11e3) `sd_notify` readiness + `wait_for_socket` probes a live listener
- [`9349e275`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9349e275) pin `RUSTUP_TOOLCHAIN` — fixes the stdlib-shadowing bug behind three timed-out releases
- [`e3b45d4d`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e3b45d4d) drop the broken Windows build and runner-starved macOS x86_64 from `publish.needs`

There is no `v1.0.32` tag.

## [v1.0.31] -- 2026-05-26 (release)

One-commit tuning fix closing the telemetry-poller saga (see v1.0.28–v1.0.30): v1.0.30 made
every poll cycle refresh all workers, but freshness reads still dipped because
`skip_after=60s` plus a 30 s tick pushed the effective re-poll interval to ~90 s — exactly
the pressure layer's telemetry-stale threshold, so workers raced in and out of "fresh".
[`848e0539`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/848e0539)
drops `skip_after` to 30 s (effective ~60 s re-poll).

## [v1.0.30] -- 2026-05-26 (release)

One-commit fix making the telemetry poller resilient to SSH contention: fleet telemetry
freshness fluctuated because concurrent SSH load from other daemon subsystems caused
intermittent re-poll failures.
[`3e483741`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3e483741)
adds a one-shot retry with backoff per poll attempt, a per-cycle INFO-level "refreshed N/M"
summary, and `MissedTickBehavior::Skip` so a long cycle cannot fire a burst of back-to-back
cycles. Validated 8/8 workers refreshed with 0 failures over ~4.5 minutes.

## [v1.0.29] -- 2026-05-26 (release)

One-commit fix for permit starvation introduced by v1.0.28's semaphore: a poll whose SSH
hung past the (not-always-honored) `ssh_timeout` held its concurrency permit indefinitely;
on a 9-worker fleet ~4 stuck polls exhausted all 4 permits and silently collapsed freshness
to 1/9 workers.
[`f1d07625`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f1d07625)
wraps each poll in a hard `tokio::time::timeout(ssh_timeout + 5s)` and raises
`MAX_CONCURRENT_TELEMETRY_POLLS` 4 → 16.

## [v1.0.28] -- 2026-05-26 (release)

One-commit fix for the telemetry poller starving worker selection: the poller held a
`worker.config` read-lock across the entire SSH round-trip and fanned out one unbounded poll
per worker per tick, producing multi-second "worker_selection latency exceeded panic
threshold" stalls (5–20 s against a 50 ms budget).
[`ab23b1ef`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ab23b1ef)
snapshots the worker config and releases the lock before SSH work, and bounds concurrent SSH
polls with a 4-permit semaphore.

## [v1.0.27] -- 2026-05-25 (release)

### Fleet-reliability hardening and worker-topology correctness

57 commits (2026-05-15 → 05-19) closing three parallel workstreams: canonical
worker-filesystem-topology validation, the reliability/telemetry reporting pipeline that
later fed the v1.0.28–v1.0.31 poller fixes, and a security-hardening pass across
shell-command construction sites. Also delivers the `RCH_*_INJECT_*` test-fixture registry
and two new `rch doctor`/`rch workers` subcommands.

#### Delivered capability

- `path_topology` alias verification widened to accept `AliasSubtreeSymlinkVerified` (alias points at a subtree of the canonical root) and `AliasDirectoryEntryVerified` (alias is a real directory containing symlinks into the canonical root), plus hook fail-closed behavior and a worker-probe refactor.
- `rch doctor --runbook <code>` and `--runbook-list`: static Markdown incident runbooks per `RCH-Rnnn` reliability code.
- `rch workers benchmark [WORKER_ID] [--all] [--force]` and `rch workers compare`, completing the SpeedScore display/management commands.
- `RCH_*_INJECT_*` env-var registry (`rch-common/src/testing/injection.rs`): one source of truth for debug/test injection variables, so a typo becomes a compile error instead of a silent no-op.
- Reliability-pipeline correctness: admission verdicts wired into pressure debt, side-effect-free reliability scoring, command exits excluded from worker circuit health, selector-rejection diagnostics surfaced, affinity fallback requires slots, rchd reports only assignable free slots.
- Remediation-reporting fixes: correct `telemetry_gap` fix strings across `rch check`/`rch status`/RCH-R104 (issue #16 — none of the three prior directives actually refreshed telemetry).
- Security hardening across worker-deploy shell commands, hook settings mutation, queue-display/test-log paths, topology/transfer/selector diagnostics quoting, rsync filter escaping, and catch-all-artifact source guards.
- Update/lock hardening: tokenized lock-file parsing; the lock file is only removed on `Drop` if its body still matches what the guard wrote.
- Docs: `SKILL.md`/`HOOKS.md`/`TROUBLESHOOTING.md`/`WORKERS.md` rewritten around `rch doctor` as the entry point; `diagnose-rch.sh` removed.

#### Closed workstreams

- [`remote_compilation_helper-62u24.13`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) Test fixtures foundation: `RCH_*_INJECT_*` registry + `rch debug` + request_id propagation
- [`remote_compilation_helper-62u24.20`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) `rch doctor --runbook <code>`: Markdown runbook generation
- [`remote_compilation_helper-ifq7s`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) `rch workers benchmark <id>` + `rch workers compare`
- [`remote_compilation_helper-28o9b`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) Hook topology preflight diagnostics name exact alias paths

#### Representative commits

- [`c98b0afd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c98b0afd) path-topology alias-subtree/alias-directory verification + hook fail-closed
- [`a934d75e`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a934d75e) `RCH_*_INJECT_*` env-var registry
- [`e7eaa647`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e7eaa647) `rch doctor --runbook`/`--runbook-list`
- [`078ae817`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/078ae817) `rch workers benchmark`/`compare`
- [`9e298bf7`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9e298bf7) fix `telemetry_gap` remediation strings (#16)
- [`aaa8a6cd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aaa8a6cd) skill docs rewritten around `rch doctor`

## [v1.0.26] -- 2026-05-14 (release)

Same-day one-commit follow-up to v1.0.25:
[`25848a02`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/25848a02)
adds an `upgrade` alias for the release/upgrade helper.

## [v1.0.25] -- 2026-05-14 (release)

### Dependency and release maintenance

- Switched local-owner libraries to the current `/dp` checkouts: FrankenTUI
  crates now resolve from `/dp/frankentui`, TOON resolves from
  `/dp/toon_rust`, and `rich_rust` resolves from `/dp/rich_rust`.
- Refreshed Rust direct dependencies and lockfile, including `reqwest`,
  `sha2`, `hmac`, `rusqlite`, `proptest`, `insta`, `terminal_size`,
  `whoami`, `fastrand`, and security-sensitive transitive TLS crates.
- Removed the `rich_rust/full` feature from RCH's default rich UI path,
  dropping unmaintained `syntect` transitive dependencies that were not
  needed by the codebase.
- Updated the web dashboard dependency stack to current compatible releases
  and added a `postcss` override so `npm audit` remains clean while Next.js
  ships its pinned nested dependency.
- Hardened the release workflow so all release and publish jobs recreate the
  `/dp` local dependency layout, including Windows builds and crates.io dry
  runs.

---

## [v1.0.24] -- 2026-04-29 (release)

Single-commit release.
[`ce4b0029`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ce4b0029)
fixes `find_local_binary()` in `rch/src/fleet/mod.rs` so `rch fleet deploy` prefers a
properly installed `rch-wkr` (resolved via `which`, home dir, or the current-exe directory)
over whatever happens to sit in a dev `target/{release,debug}` or `CARGO_TARGET_DIR`, so a
stale or mismatched dev build no longer gets pushed to fleet workers. The commit also
carries an incidental `.beads/issues.jsonl` id-format normalization — a tracker-sync side
effect, not a product change.

## [v1.0.23] -- 2026-04-29 (release)

Three-commit release closing out the day's deploy-hardening push.

- [`8fdd6d06`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8fdd6d06) `rch doctor` no longer panics on a broken pipe: stdout writes go through a `write_stdout` wrapper so piping the report into `head` is normal Unix behavior instead of a crash.
- [`72bcbfd3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/72bcbfd3) `copy_binary_via_scp` uploads to a per-deploy staging path and renames into place instead of SCP-ing straight onto `~/.local/bin/rch-wkr` — a direct overwrite could fail or corrupt the binary while the worker was executing it.
- [`bca70f48`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bca70f48) `install.sh` installs binaries via `install -m 755` into `${dest}.tmp.$$` then `mv -f`, so re-running the installer against a live `rchd`/`rch-wkr` doesn't `ETXTBSY` or truncate a running executable.

## [v1.0.22] -- 2026-04-29 (release)

- [`83606e72`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/83606e72) `send_daemon_command` gains a 3 s connect timeout and 10 s I/O timeout plus explicit half-close around the daemon Unix-socket protocol, so a CLI invocation can no longer hang indefinitely if `rchd` never responds.
- [`17eaeacc`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/17eaeacc) release workflow concurrency group scoped per-tag instead of one global `release` group (a stale queued run for one tag could block every subsequent release); the `cargo publish -p rch-common` step checks crates.io directly for an already-published version.
- [`8a036ead`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8a036ead) version bump.

## [v1.0.21] -- 2026-04-29 (release)

Two commits: a version bump plus
[`f71aa7d3`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f71aa7d3),
which adds `--safe-links` to the new `build_retrieve_streaming_command()` rsync invocation so
streamed artifact retrieval preserves the symlink-safety semantics the streaming path had
dropped relative to the non-streaming command.

## [v1.0.20] -- 2026-04-29 (release)

### CARGO_TARGET_DIR round-tripping and installer resilience

Two problems surfaced from real remote-build usage: `rch exec` silently dropped custom Cargo
target directories when running builds on a worker, and the installer had a hardcoded
`/tmp/rch` runtime directory that could collide with a stale non-directory left behind by
another tool.

#### Delivered capability

- `rch exec` maps a local `--target-dir`/`CARGO_TARGET_DIR` to a worker-scoped `.rch-target`, strips the local target-dir setting before shipping the command remotely, and syncs `.rch-target` back to the requested local path on completion — so two projects with different target dirs no longer clobber each other's artifacts on the same worker.
- `[path_topology]` TOML config is wired end-to-end: `PartialRchConfig` gained the field (serde had silently dropped the whole section), `apply_layer` merges it, and `rch config get/show/validate` recognize the keys (closes #10). Two follow-ups make empty-string handling consistent (`RCH_CANONICAL_PROJECT_ROOT=""` is "unset" in `rch config get/show` and in `merge_config`).
- `install.sh` accepts a custom runtime directory and recovers instead of aborting when `/tmp/rch` already exists as a non-directory.

#### Representative commits

- [`13bc7498`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/13bc7498) CARGO_TARGET_DIR sync: worker-scoped `.rch-target` mapping, strip-then-restore around remote exec
- [`41eb319c`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/41eb319c) gates the target-dir sync on cargo command kind
- [`62a823d2`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/62a823d2) wires `path_topology` through the TOML parser and `rch config` (closes #10)
- [`ada30198`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ada30198) / [`87ed33a4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/87ed33a4) empty-string audit gap on the CLI-read and config-merge sides
- [`be12fde1`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/be12fde1) installer survives a `/tmp/rch` path collision

## [v1.0.19] -- 2026-04-23 (release)

### Audit-pass hardening sweep

40 commits, almost entirely from a self-directed correctness/safety audit plus five
new-capability beads closed the same evening (2026-04-22). The audit fixes share a pattern —
subtle concurrency races, unsafe string/byte slicing, permissive matchers, and resource
leaks that had shipped quietly and would only surface under load or on specific platforms.
The fleet-lock bug was traced to "Worker self-test failed" errors recurring across 30+
concurrent-agent sessions.

#### Delivered capability

- Structured error codes on worker probes: `WorkerProbeResult` gained `error_code` mapped from the RCH-Exxx catalog, plumbed through the probe path and surfaced in summaries, plus an interactive-TTY hint when `rch` is invoked bare.
- Per-fleet cooperative lock: `rch fleet {deploy,rollback,drain}` take a per-fleet lock, closing a race where two concurrent invocations (e.g. separate agent panes) could interleave systemd unit writes, binary swaps, and drain/undrain sequencing.
- Alert lifecycle + cleared-retention window: circuit-breaker alerts that self-heal no longer stay pinned on `rch status` indefinitely.
- Config diagnostics + `identity_file` env expansion: `rch workers list`/config validation aggregate missing-key diagnostics and expand env vars in `identity_file`, so a typo'd key path is caught at config time instead of at first probe failure.
- Self-test outer timeout budget: `rch self-test --all` enforces a real per-worker total timeout; previously a worker failing 3 retries could consume `3 × timeout + 2 × retry_delay` before being classified as timed out.
- Concurrency and resource-leak fixes: atomic rate-limit check+insert in `BenchmarkQueue::enqueue`; `kill_on_drop` + concurrent pipe drain on every timeout-wrapped subprocess spawn (fixing a >64 KB `cargo metadata` deadlock and a leaked-child bug); single `write_all` per line for concurrent O_APPEND JSONL writers; `O_CREAT|O_EXCL` lock acquisition for the update lock; `saturating_duration_since` replacing `Instant::now() - window` to stop a fresh-boot panic.
- Safety/correctness: shell-safe argv reassembly via `shell_words::join` for `rch exec -- …`; reject unsafe worker IDs and shell-escape IDs in remote commands; refuse slot reservations on draining/drained/disabled workers; clamp Rolling `batch_size`/AllAtOnce parallelism to avoid divide-by-zero; anchored/basename matchers replace three permissive substring matchers; no byte-indexed string slicing in display/parse paths; anchored `cleanup_old_backups` prefix matching; whole-disk vs partition classification across Linux naming schemes; true-median on even-length latency samples and a benchmark-score scaling no-op.

#### Closed workstreams

- [`remote_compilation_helper-5z2wa`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) rch fleet deploy: per-fleet cooperative lock
- [`remote_compilation_helper-3ogaz`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) rch status: auto-clear or grey-out stale circuit-breaker alerts
- [`remote_compilation_helper-hke4t`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) rch config validate: check identity_file existence + permissions
- [`remote_compilation_helper-nhrjr`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) RCH-E100 doesn't distinguish key-missing from host-down from auth-refused
- [`remote_compilation_helper-nuuqt`](https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/.beads/issues.jsonl) rch self-test: enforce upper-bound timeout per worker

#### Representative commits

- [`894d13fd`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/894d13fd) per-fleet cooperative lock for deploy/rollback/drain
- [`9cb7f6d6`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9cb7f6d6) alert lifecycle states + cleared-retention window
- [`1ae6af4f`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1ae6af4f) structured RCH-Exxx `error_code` on worker probes
- [`3087a4e4`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3087a4e4) `rch self-test --all` gets a real outer per-worker timeout
- [`81467ba8`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/81467ba8) `kill_on_drop` + concurrent pipe drain on every timeout-wrapped subprocess spawn
- [`dfefbfeb`](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dfefbfeb) anchored/basename equality replaces three permissive substring matchers

## [v1.0.18] -- 2026-04-16 (tag only)

### Diagnose + path topology bug fixes

- `rch diagnose` and the `rch exec` post-hook entry point now honor the
  configured `[path_topology]` section when normalizing the project path.
  Previously both call sites used the compiled-in `/data/projects` + `/dp`
  defaults even when operators had set `canonical_root` / `alias_root` in
  `config.toml`, producing a spurious warning:
  `Project path normalization failed for ...: canonical root is missing
  (input: ..., detail: missing root /data/projects)`. Closes
  [#9](https://github.com/Dicklesworthstone/remote_compilation_helper/issues/9).
  ([24580cd](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/24580cdf))

---

## [v1.0.17] -- 2026-04-01 (release)

Nightly toolchain verification release. Unpins the nightly toolchain to the
rolling latest, forwards `CARGO_TARGET_DIR` through delegated commands,
expands path-dependency resolution to enclosing workspace roots, and switches
documentation examples to `${TMPDIR:-/tmp}` instead of hardcoded `/tmp`.

---

## [v1.0.16] -- 2026-03-23 **(release)**

### Worker scheduling safety

- Prevent concurrent builds for the same project from landing on the same worker checkout. The daemon now excludes workers already active for that project and uses an atomic active-build claim after slot reservation to close the last same-project race in worker selection. ([fbea95f](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fbea95f7b65903859a3e81f7f01d9ced28ac7ee2))

### Dependency maintenance

- Update dependencies to resolve security advisories. ([1548842](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/154884291146b73177c122e1856c0d287767ef50))

### Configurable path topology

- New `[path_topology]` config section allows operators to define custom project root directories instead of hardcoded `/data/projects` and `/dp` conventions. All project-hash call sites now respect the configured policy. ([87b8bc6](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/87b8bc6cdce9036b3f61877c9bffdb2b4e413eaa), [a04737f](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a04737f7a1a78c0eafe76feb0bfcf386d9dc34aa))

### Hook system expansion

- Major expansion of the hook lifecycle: additional compilation event handling, improved orchestration, and expanded compilation config types in the transfer pipeline. ([698422c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/698422cbe71ab0a2fcaf9720e6abe6b0ab3a532e), [a92c452](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a92c4528d730d24765d009db3e6f59f0c0987b02), [eb516a4](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eb516a4a299ce772c3f0c19b6e02a13f52c1d203), [aed2477](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/aed247792bda9e83c33d8f75a5ccba8181b5635c), [e713602](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e7136026e69cfe85905dc189d87dc2bb97f3ff86))

---

## [v1.0.15] -- 2026-03-23

Superseded tag-only version bump. `v1.0.16` carries the same release content with the corrected lockfile version metadata.

---

## [v1.0.14] -- 2026-03-23

Superseded tag-only version bump. `v1.0.15` carries the same release content with the corrected lockfile version metadata.

---

## [v1.0.13] -- 2026-03-18 **(release)**

Metadata-only release bumping the release tag to match v1.0.12 content.

- Release v1.0.13 ([e69e0e2](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e69e0e2c921961046a787cf21013f76e772c3a98))

---

## [v1.0.12] -- 2026-03-18 **(release)**

### Worker selection and scheduling

- Priority-based worker selection with cache affinity and speed-score tiebreakers; improved cache tracker to better reflect per-project build locality. ([9b2106b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9b2106be68c57b9d4064850bc341393e8954caa9))

### Remote process lifecycle

- Remote process group cleanup via PGID file so orphan build processes on workers are reliably reaped. Cancellation and history refinements accompany the change. ([ea86c25](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ea86c2573e322c961fc4972e6f473d6710bdc4d8))

### Compilation configuration

- Exposed compilation slot and timeout config fields (`build_slots`, `test_slots`, `check_slots`, `build_timeout_sec`, `test_timeout_sec`, `bun_timeout_sec`) and wired them through the remote execution pipeline so operators can tune concurrency per build type. ([3a65c86](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3a65c86c4c35d27aed96f5f36d315095a3bf9306))

---

## [v1.0.11] -- 2026-03-17 **(release)**

Large release spanning the full reliability subsystem, TUI migration, and many operational improvements.

### Reliability subsystem (bd-vvmd epic)

#### Repo convergence service

- New `RepoConvergence` service tracks which repositories each worker has, detects drift from the required dependency graph, and provides operator commands (`status`, `dry-run`, `repair`). A background periodic convergence loop alerts on drift automatically. Convergence checks are integrated into worker selection so builds avoid workers missing required repos. ([b51d1ed](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b51d1ed769c8c91a1c56128c45e9c2194016fcfd), [a876f0c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a876f0c7b560959ac7755cba31b8809c25a5f1b9), [db0728d](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/db0728d160ac8022d60c6c2837045f80cd7af5f5), [c8fe9bf](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c8fe9bf7443f1906b31ce0f8e50c058fbaf01418))

#### Disk pressure resilience

- Disk pressure module scores worker storage health, integrates into daemon lifecycle, worker selection, and status reporting. Predictive headroom estimator and reservation model prevent scheduling builds that would fill a disk. Safe reclaim module protects active builds while reclaiming space with bounded budgets. Scheduler admission control rejects builds when pressure is too high. 32 integration tests cover disk-full prevention and recovery. ([660e7a4](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/660e7a406973a07023786e4b85d0536c6f07a633), [ea3ba1a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ea3ba1a120a24fb6c2b421d530bfb6d5d72eb791), [320780d](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/320780d0f59520dfdd9b8326e3d161eb740774a8), [6bae14b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6bae14b6d09dbd319c02c77f5a691045938c2233), [fcfe4e8](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fcfe4e82f01ea66ea79561b03e67780f8b3e13ec))

#### Process triage and remediation

- Bounded remediation pipeline with TERM/KILL escalation and full audit trail. Periodic triage loop and on-demand triage command for operator intervention. ([b70e4e7](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b70e4e7bc643fd1d4a78cfc1a3108a531e3ec49d), [a770153](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a770153cecdd2d1e7f86b29c853af19cca8f8c1b))

#### Unified reliability model

- Multi-signal reliability model unifies health, convergence, pressure, and triage data into a single worker health score used by the scheduler. ([3c55240](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3c55240cec81e30bded7196ba7fa7cfd91293a0a))

#### Cancellation orchestration

- `CancellationOrchestrator` with deterministic state machine and bounded escalation. Cancellation metadata wired into build history, daemon status API, doctor, TUI, and status display. E2E cancellation test scripts added. ([38260cd](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/38260cd359789c50fe2bf528cd848f0a1b4c52d2), [882545e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/882545ea6d2a08455b2eea3b9826100d428d7387), [1b54521](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1b54521f56a0899e9cd3d692753bfdd0688cbb3d))

#### Dependency closure planner

- Builds can now include required repository closure (transitive path dependencies) rather than syncing a single root. Cargo metadata timeout and binary hash hardening also added. ([8363b75](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8363b75ed0a2c10b9876943c1b281bd09b2d97be), [2815b6d](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2815b6d19f593880db031a3cb1198c75d6fc4b6e), [d6590d1](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d6590d16ec0272834c1951bd79abbcaf244dfa38))

### Unified status and posture

- Unified status overview surfaces system posture, convergence state, pressure, and actionable remediation hints in a single view. Error code taxonomy extended with 28 new codes for path-deps, closure, storage, and process-triage. ([ddd0bec](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ddd0becbef253ed938439381439a38c39ca04063), [b571053](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b571053b44a6f60bb67ed9f791ebe5edd3f6aa56))

### TUI migration to FrankenTUI

- Terminal UI layer migrated from ratatui/crossterm to FrankenTUI native stack, including workspace dependency updates. Buffer rendering fix for empty cells and frame rect origin normalization. ([365f607](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/365f6072e16c72d487d3b1c833b8dd5d187b1d75), [e68db7d](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e68db7d27f25f389d8a6979db67dfcf99f0a57be), [86cd921](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/86cd921b41755091039ec3a1a004e061eeeacd74))

### Command classification and shell safety

- Shell-aware command tokenizer, classification regression tests, and timing budget assertions ensure the 5-tier classifier remains fast and accurate. Output truncation with SIGPIPE prevention added for large build outputs. ([1b867f1](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/1b867f12d88c3e9196c88c2f813781a22262064d), [2ff8c3c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2ff8c3c2c9007e45f2a72e7ea0e6cf85f171aefd), [78d2f9f](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/78d2f9fcc96edc7577bf0626c3e2e5443ff10070))

### Hook and daemon improvements

- Dynamic daemon timeout with queue-aware behavior. Hook skips `repo_updater` pre-sync when local sync roots are dirty. Worker disk space probed from project root instead of `/tmp`. Concurrent agent updates to hook timeout logic handled safely. ([202a3d9](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/202a3d9fa86001f573de32857ecb233ec39bdd9c), [720f980](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/720f9804aa06ad0959009984955ab371e7e8233b), [4f4f01e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4f4f01ea8bea7e6522bb108326989f9d76b58002))

### SSH and transfer

- SSH ControlMaster defaulted to off with fallback retry, fixing alias-based path topology issues. Broken pipe errors from protocol deadlock eliminated. Portable builds enabled by replacing local frankentui path deps with git deps. ([464a25b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/464a25bef50df62e8ef324b946b7585b0499ed11), [fdcab48](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fdcab4834114e35a508d7206b9102906a1e2ee77), [ef566dd](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ef566ddc86b62e241aba0a09da73dc0d6894b6b2))

### Worker tooling

- `rch-wkr benchmark` now supports `--json` and `--format` output flags. ([a2ac6b3](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a2ac6b30acefb3963380dd71d4eef4f078be8b2e))

### Cargo path dependency detection

- Hook detects cargo path dependencies and expands the transfer set accordingly. Common-library logic simplified. ([286b138](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/286b138c4d76c4af74815e492ea6b0983df3d925), [68f6434](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/68f6434c168015e99a3daafbde56190e16c7ae52))

### Build lifecycle hooks

- Pre/post build lifecycle callbacks in the hook system and false toolchain fallback avoidance. ([d91d967](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d91d96759d9c03a3766e97c389c0c0cfdb2be9fa), [9996a37](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9996a37b8db5eb328b1926f2bc3048434ece123c))

### Security and correctness

- Sensitive value masking handles quoted strings. User-isolated cache directory. 24-hour hard timeout for stuck builds. Epoch-based build IDs for uniqueness. Double slot release prevention. ([3fb98ce](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3fb98ce393a146629dcef938e12f629b833d7546), [4cc9f7e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4cc9f7e6f719a72d31f8e11abf2294893cde8738), [08ae6e7](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/08ae6e7202bc10872f06f1dac68e209ea8be1bec))

### Testing

- 15-file comprehensive reliability E2E test suite, schema contract E2E tests, Criterion microbenchmarks for the reliability pipeline, and operator runbook. Test suites for path deps, convergence, triage, and fault injection. ([77074ba](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/77074ba7a6da582a4198b407e1572c610c8ee1a2), [7aefab2](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7aefab26551a915d8bd6861c2547e53e33b628bc), [95c8e80](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/95c8e808446aa070e40ca08748f69184d7585f69), [2498cb9](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2498cb9a826e7794a68d064a5de417df1e579c1a))

---

## [v1.0.10] -- 2026-02-14 **(release)**

### Daemon and test hardening

- Refactored daemon command dispatch, expanded SSH utility patterns, and hardened audit E2E tests. Integration tests now respect `CARGO_TARGET_DIR`. ([7cd10f6](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7cd10f6e7fdc812563c8dc41a03c7d1a5b5e8c86), [a5c5928](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a5c59280654ab87775fd3155eebe93d0efd31b10))

---

## [v1.0.9] -- 2026-02-14 (tag only)

Version bump and workspace alignment. Same functional content as v1.0.10 preparation.

- Bump workspace version to 1.0.9. ([0830c22](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0830c22ba52f2a8f35da469193cc717023c807ef))

---

## [v1.0.8] -- 2026-02-05 **(release)**

### Command classification fix

- Fixed classification of commands with `2>&1` stderr-redirect patterns that were being incorrectly rejected. Flaky compound-command classification tests removed in favor of deterministic coverage. ([ef5481b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ef5481b46776a5e65807e907375adf1fb14f1807), [95b37c0](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/95b37c0f21b50ab571553631b7f8843546c789cc))

---

## [v1.0.7] -- 2026-02-05 **(release)**

### Installer robustness overhaul

- Installer downloads versioned release artifacts instead of unversioned URLs. Asset retry logic with API fallback. Agent detection no longer fails the install when subcommands are missing. Reliable `$(whoami)` instead of `$USER`. Installer banner alignment and Unicode box width fixes. ([c0ab548](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c0ab5488cec0b21c85a49d2fc6576a039f150a6b), [58cc779](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/58cc7790a20c0b99a08911c77de08e20fb735b96), [d46b97c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d46b97c4036d169523425f9af314ce95f8e1bd6d), [a94c362](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a94c3623bc7ade3a81ddca069f02cc09fe415480))

### Fleet and worker deployment

- Installer auto-syncs workers after easy-mode install. `rch-wkr` is now installed for local fleet deploy. Fleet sync commands fixed. ([325a3c5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/325a3c5a8d8cccaba11f1738150f1ae05a87c817), [7a47261](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/7a47261580a371a027754ba559e4e1ff57593c37), [85be397](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85be397b09be3f139eaa26033bfb22eddccb93fb))

### SSH path handling

- Tilde paths (`~/.ssh/...`) properly resolved for SCP uploads and remote operations. ([c31f60c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c31f60cd855a336dc10ce9fad1d012abded4d6aa), [c4a5912](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c4a591248b62a94440632ef3867ff6f02e523b18))

### Hook infrastructure

- Comprehensive git hook infrastructure with pattern-based file matching. Externalized shell installer and PowerShell checksum fix. ([ef0f90b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ef0f90b7155e49d929e74fa02cf42c7b78626157))

### Platform compatibility

- Windows `run_exec` stub added. ([3a1d098](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3a1d098bef15d04cb74b94c772673a4cb20515f5))

---

## [v1.0.6] -- 2026-02-02 **(release)**

### CI and release workflow fixes

- Fixed release workflow build failures: removed unused linker env var causing ARM64 build failure, excluded `rchd` from Windows release package. ([9b256df](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9b256df7bd019479c84531f2e403565c826c921c), [9fd29a5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/9fd29a5919dd54bc73bd8fc391d1e1e528f57a88), [3feefb2](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3feefb2a231595bb17bd8c7956c1d50562868fcc))

---

## [v1.0.5] -- 2026-02-02 (tag only)

### Hook safety

- Hook installation now performs safe merge instead of replacing existing hooks, preventing loss of user-configured hooks. Installer restart-box alignment fix. ([2897b96](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2897b9674bcbde783e58bd3c451bfc8600e531c3), [2424694](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/242469d433462e4a490f408950a1b5cad7540264))

---

## [v1.0.4] -- 2026-02-02 **(release)**

Version bump. Functional content matches v1.0.3 + v1.0.5 preparation.

- Bump version to 1.0.4. ([6fc2285](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6fc2285299bd00a7dab658fcaa220c9a35867601))

---

## [v1.0.3] -- 2026-02-02 **(release)**

Version bump. Released to lock in v1.0.2 content for distribution.

- Bump version to 1.0.3. ([5116d9f](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5116d9fb9e0a921cd073e408097514e8e6c9e85c))

---

## [v1.0.2] -- 2026-02-02 **(release)**

### Transparent command interception

- `AllowWithModifiedCommand` hook response enables transparent interception: the hook rewrites the command the agent sees so remote execution is invisible to the caller. ([cfdb411](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/cfdb4115bf327827312f649027a291360db26f4f))

### Adaptive transfer compression

- Transfer pipeline now estimates payload size and selects compression level automatically. Size-threshold tuning included. ([0dbe0e5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0dbe0e5d7831026144dcc1f9556693ad9d9f7c11), [5292845](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/52928453cde3130f5ea7648cda95760f7b225fea))

### Security and reliability

- SSH disconnect on timeout to prevent leaked remote processes. Panicking `expect`/`unwrap` calls replaced with proper error handling. SSH pool TOCTOU race fixed. SSH socket security hardened with `StrictHostKeyChecking=accept-new`. Queue timeout with graceful fallback to local build. `whoami` crate replaced with env var lookup. ([4a76a2f](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4a76a2f2396b7a620b24b216279507ca56eb11d1), [b03131f](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b03131f07c1556338dd0bb87ca2c06e6edb1cd6b), [dcf2059](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dcf20590ad84f25c760042fe51b22792b976cec4), [a8ed079](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a8ed079242bb4c4b0c59fa3c175ebc81074d9c74), [412a875](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/412a87548b59e27be4877e41869cf28b11e0fe15))

### Hook performance

- Config load deferred in the hook fast-path so non-compilation commands pay zero config overhead. ([014ae51](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/014ae5139ddde56a04812935b4ee0cdd03d7edf5))

### Installer

- Installer respects `CARGO_TARGET_DIR` when building from source. Prominent restart reminder after hook installation. ([8057caf](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8057cafa477a5af8a65ccce0858087445df9e724), [c567338](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c56733bbd032608be4fbc1503e6bba28985231c6))

---

## [v1.0.1] -- 2026-02-01 **(release)**

### Daemon robustness

- Improved daemon robustness with timeouts, logging, and cache bounds. Timeouts and body size limits added to hook-daemon communication. Robust drift detection in benchmark scheduler. ([14d955a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/14d955a80bc1eb19e53e3279fc9504e83eaaa188), [8141d20](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8141d20523c238ebb14585490ee315995e5fff33), [c7a4e45](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7a4e45e876481376916be6a70f5d2657866995e))

### Cross-platform compatibility

- SSH, Unix socket, and rich-UI code gated behind `cfg(unix)` for Windows/macOS cross-compilation. Platform-specific process detection for macOS lock handling. CI matrix refined for platform-appropriate crate exclusions. ([0b15482](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0b154821ad860a496933859cd458c0d68bd76f84), [adad172](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/adad172eb44489e4fdf80fd3a23027fb16e1e9ef), [410713c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/410713c082ea44db49e4f50cad392aee1d8fa4e6))

### Refactoring and code quality

- Worker handler functions extracted from `api.rs` to `workers.rs`. Dead code from old multi-pass classifier removed (replaced by single-pass state machine). Deep audit fixes for security, reliability, and performance. Strict Sigstore certificate verification enforced for updates. `bail!()` calls converted to structured error types throughout. ([b579b20](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b579b20cc49e608a20ea9d4befc9bb064fd4e556), [a806111](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a806111ece977aab5c6912c403899d2ebf63bea6), [2886ce1](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2886ce1de6110ad8ad0255558767cff0d9e1cf3b), [a6ea157](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a6ea157a2c9f1ab3c22e5604d263a6fcfff2f7d3))

### Test stability

- Pipe buffer blocking fix in E2E test harness. Race condition removed from mock transport test. E2E multi-worker retry tolerance increased. All test harnesses respect `CARGO_TARGET_DIR`. ([6a83859](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6a83859f6b128bccacefe64fafcffc3beb19bd12), [21f01b3](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/21f01b3aac3d675245ff247c6d859383569c1e44), [20bc2e5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/20bc2e58b778cf8e24692630ae625ef28eb05b45))

---

## [v1.0.0] -- 2026-01-29 **(release)**

First stable release. Massive expansion from the v0.1.x series, spanning fleet management, security hardening, CLI modularization, and install resilience.

### Fleet management

- Full fleet deployment: `rch update --fleet` and `rch fleet deploy|rollback|status|verify|drain|history`. Parallel rollback operations with graceful worker lifecycle. `SshExecutor` for shared fleet SSH infrastructure. Fleet status probes with async telemetry. Comprehensive E2E fleet test scripts. ([54fde73](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/54fde7334a0f52539683ebbf55913d2708cbda3c), [77174578](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/77174578d9477654e1c544129f2c212fc4ef7d7e), [8ce42a3](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8ce42a342d94fc3ccbae2bef0962fb686b7e3f13), [ab7a83c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/ab7a83c5e47dccb905ead7657ece48bd11706969))

### Installer resilience

- Installer auto-fallbacks to source build when prebuilt binaries are unavailable. Installer uses `cargo +nightly` instead of assuming default toolchain. TEMP_DIR leak fixed. Config doctor and config edit commands added. ([c7ffb48](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c7ffb48b92b4615ed6805a794b147f998a0f2c10), [76a82c8](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/76a82c8e7e848f14171f8bd3d322e7fa303395b9), [0a5637b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0a5637b5a99c73e187435e26b33e7542337f6f7d))

### CLI modularization

- `commands.rs` split into module directory with dedicated files for daemon, config, workers, queue, agents, and speedscore commands. Command helpers consolidated. `-y`/`--yes` flags for non-interactive use. `config get` and `config set` commands implemented. ([dd9b366](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dd9b366bbfcfd54eb9b890d6707891c52dd5d131), [943fedd](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/943fedd809d01edfdc5456f80e92c89694f60f17), [5fff22f](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5fff22f7ee9cfcc0c647c0b5747df68bb57334e2), [0f09429](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0f694298f6fca460aac22b311af8a9dda129ccbc))

### Security

- Command injection prevention: commands with embedded newlines rejected. Update checksum verification enforced. Hook/daemon input limits hardened. Concurrent backup registry access protected with locks. ([553c064](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/553c06421e497b89f2065b70726d3085c6976a5f), [2caa631](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2caa6311aea71aee01302319b24cbc54ee055ca0), [2f9de73](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2f9de73c94f97c1aa82b29df20e1a3188075ea1d), [c92f867](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c92f867499684bdcb6471c94b8340b9093997f3a))

### Performance

- `Classification` strings switched to `Cow<'static, str>` for zero-allocation hot paths. Timing estimation moved to `spawn_blocking`. Blocking IO moved off async thread in the hook. In-memory cache for `TimingHistory`. ([30503fe](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/30503fe5c38c6e403ee550a4d9c056f3860db952), [071f3d5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/071f3d5bbd90097f2464c6102039020af724deac), [90752e5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/90752e570a6343c658621f4d4ac7439189ccd827), [c4ebdbb](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c4ebdbb905140dffb93f0f77e80958019da74231))

### TUI

- Detail bar showing full content of selected item. Config init wizard flag simplification. ([8e399bc](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8e399bcc676c5e49597d06d6cd9b3b091cf12f68))

### Update system

- Changelog diff computation for multi-version update jumps so users see aggregated changes. ([27a7e78](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/27a7e7877798aec58d90fd5327a3816a4f7805f9), [6e014ee](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6e014eeb86d08b494d1039e8bb9f34988a1e37e9))

### Worker improvements

- Worker selection, health checks, and API robustness refined. Cache affinity uniqueness improved via path hash. Cache age overflow prevented with `saturating_mul`. Preflight checks and transfer handling refined. ([d830790](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d8307901f36e0f25c291692436693334ddd7b672), [16b7de3](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/16b7de3f2a6e822d6e974e2e8f5f721a0250e005), [bd34757](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bd34757aa89442a35f926094586edaccabada8c7))

---

## [v0.1.64] -- 2026-02-01 (tag only)

Anomalous tag pointing to the same commit as the v1.0.1 version-bump. Likely created as a legacy reference; no unique content beyond what v1.0.1 covers.

---

## [v0.1.3] -- 2026-01-28 **(release)** -- "TUI Enhancements & Fleet Deployment"

### TUI enhancements

- Build history panel supports column sorting. Worker drain/enable controls and state selection API added. Help overlay expanded with drain/enable shortcuts. Emoji icons replaced with Unicode symbols for terminal compatibility. Confirmation dialogs restored for destructive worker actions. ([5ccf11a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5ccf11aed530833919676f68748dbe354b34dcc8), [fc94b0a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fc94b0a85229bd316abef5125ee90f2e15dc3647), [3a3e2be](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3a3e2befc403be9884238b6aec59816cc50f287c), [093ec90](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/093ec9072431b5a177464297ee330d1558348d62))

### Fleet deployment progress

- `FleetProgress` struct for parallel deployment tracking, integrated into `FleetExecutor`. Fleet-wide worker binary deployment with Sigstore signature verification. ([126124](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/126124392d04bd8b366baa8619c60f8fed8fbece), [92cc5eb](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/92cc5ebb40b4a67fb1f9bf5fbb6fa0e5a0522834), [54fde73](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/54fde7334a0f52539683ebbf55913d2708cbda3c), [34f5332](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/34f5332787d835b6d46f67cf39836255d891b419))

### Health check command

- New `rch check` command for quick health verification. ([c964f66](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c964f667e62fcd66cda3dea7523bc411b5561731), [0bbf258](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0bbf2588c9f89babeacc42729019bacc95c826e5))

### CLI polish

- Verbose mode with live daemon status for `workers list`. Confirmation prompts for daemon stop/restart. Short flags (`-a` for `--all`, etc.). Drained worker status integrated across all UI layers. Parallel progress display for worker benchmarks. ([6e8ba9b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6e8ba9bcc7e71b56c685dd22367cfbb655bc4612), [0b0b1fc](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0b0b1fc487347a60f68d13264e8ff4b85be2986a), [894ecd8](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/894ecd8309d068503d4d6a4e9d1972cf13331729), [b951c64](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b951c647dfbb06ca1eeef54691979462de68a892), [d1d5ff6](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d1d5ff6672598a345fa032e7947d15e860905892))

### Error system

- Comprehensive error code system with structured diagnostics. SSH key path validation with comprehensive checks. ([17d6d2b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/17d6d2b74b15cb73e1d9095a0daf5ae713a9ac18), [280e835](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/280e835b11b8ebf049928906b00e99eb38a447cf))

### Config validation

- Comprehensive validation for paths, SSH keys, and rsync patterns. ([8f074c5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8f074c53da7023caa2d64cb42a83d2b6a3f6feac))

---

## [v0.1.2] -- 2026-01-27 **(release)** -- "Test Coverage & Stability Improvements"

### Test coverage expansion

- 2000+ lines of new unit tests across all components. Comprehensive proptest fuzz testing for SSH command escaping, config parsing, and command classification. Test coverage added for alerts, telemetry, health checks, self-healing modules, icon system (Unicode/ASCII fallback), and storage. Test performance regression detection infrastructure. Test guard instrumentation across daemon unit tests. ([595c715](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/595c7152058caefd38de1e1603064313434f5ea5), [39be0a5](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/39be0a55bb165323ad335c30eaad7f05b29abe28), [fc3ce1a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fc3ce1af47245efa87b7c5c71b5f2945123375ca), [59d0a75](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/59d0a75dc6cb21b8c00b594ea8d78904990462b2))

### Dashboard and monitoring

- Dashboard non-interactive modes for CI/monitoring environments. Web interface queued builds display and API updates. SpeedScore breakdown passed to badge. Saved-time summary verification script. ([8708a08](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8708a08db5599ab2fc711df96656bdccad16c3c1), [af71615](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/af716151091d40f5eb065bc6de910b97f08dffbf), [0c05d1c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0c05d1c5f5ed0524c1fa03ccb452a527375fa7b3))

### Build intelligence

- Build timing history for intelligent offload gating decisions. Wait-for-worker queueing and timing breakdown support. Remote speedup threshold documented and configurable. ([6aa1f2a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6aa1f2aedd44e873b1933129d8379e0aae2a41f9), [19028fd](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/19028fd8ced9b43e2a5b667b47b6fb3783895041), [8a68ff7](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8a68ff7e2fe5410ded27aefc6eeb9b8572ac2a70))

### Worker health and selection

- Worker health metrics in preflight checks. Cache affinity tracking expanded. Diagnose dry-run, transfer limits, and selection audit log. ([688baeb](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/688baebad4b7f4426bd426d9eae151b3e4c391a8), [2d68fcc](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2d68fccebce45baaded48060544635fd89ab3353), [81a9430](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/81a94302824951e601518503be68fcff84c2c453))

### Alert system

- Webhook dispatch for external notifications (async HTTP client). Daemon alerts surfaced and configurable. ([d16ff8a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d16ff8a7db64268b85936d8e6fe929f07f033bdd), [fd64d1a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fd64d1acbd85787f8e71d37cc4344294b07999be))

### Agent coordination

- `agents_list` and `agents_status` commands for multi-agent coordination. Queued builds exposed in daemon status API. Build queue management in `BuildHistory`. ([fc3ce1a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/23dffa45ff048e851fba342bc999d8e4cb0ee034), [8910de9](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8910de9bb2164e50c4b93dde2b6f24c7fe7795f2), [dbb6b17](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dbb6b17b2416c58d1f4e22596effcc6b5897e0e2))

### Self-healing

- Self-healing hook install hardened. Claude hook creation no longer makes `.claude` directory for non-Claude users. Self-healing cooldown logic tested. ([3909c89](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3909c890e10df4161a5e221e5200c85a3c5710de), [b1a129a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b1a129abc83a1803ae87f98c0a8e83d1386e57c6))

### Miscellaneous

- `.rchignore` support with diagnose reporting. Cache cleanup scheduler. `--help-json` and `--capabilities` CLI flags. Transfer `remote_base` configuration option. SSH keepalive/ControlPersist. Classification cache. C/C++ true-E2E tests. Force-local/force-remote overrides. Retryable transport errors. Doctor auto-starts daemon on `--fix`. ([10140577](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/10140577c17cc98aa16ee392b477a2409e4fd8a1), [d4b7432](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/d4b7432e490e344c66682a214e30d0c6368d51b7), [bdb54e6](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/bdb54e62558b4f8db8c0eaf4cd6a7ee019cac88b), [03c0827](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/03c0827a70cd23c41c4dddcfb4d617f33a2cd5ce), [b93c96e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b93c96e47efb10edb2cdb432561972e7848b1290), [a9c1a1a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a9c1a1a8e107839dbf06784b52d237daedbc9876))

---

## [v0.1.1] -- 2026-01-26 (tag only)

### Daemon and API

- Enhanced daemon with improved health monitoring, hot-reload support (SIGHUP signal handling), and improved selection logic. GET `/status` API endpoint added. Daemon reload command and JSON response handling. ([5b8e8fb](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5b8e8fb1781886a4bdc541dac79ec2967b2e3873), [120b802](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/120b802d214a68ccc71fcdc74c40ceeed5427af6), [433dbc4](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/433dbc450d256f8941ccbea501019ee501bbd3cb), [2da910a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2da910a1f4912a1725026f8af31c2dc0d9cec00b))

### Update system and verification

- Self-update verification and type definitions. Version check caching and improved backup management. Sigstore signing integration. ([54cb30a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/54cb30afc05380cbc1f77d84e556b6f865dc21bc), [c67499a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c67499a2f7c039e9c26c40ebc236928a3bd74adc), [66c2601](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/66c2601c58757c881d5c4f70bd3415d87c82b61c))

### Hook and agent integration

- Celebration UI for successful builds integrated into hook. Profile detection for environment-aware behavior. Hooks module added to `rch-common` for agent integration. Test command classification and structural checks. ([615bbfb](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/615bbfbe42f9e92945df40acdfa8baff9e1c01d9), [5bb56f7](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5bb56f722661d9c3b7ad864d665e7be9c6361515), [059a66c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/059a66c7d6075cb9b3a1fc9bbe496943c34cf83e), [e6e07fb](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/e6e07fb351aa164613af74e8c5f8ee4141ef43b9))

### CLI and TUI

- Queue command and doctor `--dry-run` option. TUI improvements and download reliability. State locking and transfer reliability improved. Doctor diagnostics enhanced. Worker capabilities command and API endpoint. ([4b5fa6e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4b5fa6ed90c1c5bb02bff7bd7366956c3e77fb75), [3361adf](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/3361adf52c71383c71560d84026e463a58cb58ef), [da2c3d9](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/da2c3d96f4b695b75504dcf1bfb8b98eec90a4c9), [08f19c4](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/08f19c424b7154e771fb18a9eb10d8a2e6099bab), [c4506a9](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/c4506a9872b441bd02d0069e15bb72421a629f4f))

### Worker and benchmark

- Local capability probing and version mismatch detection. Benchmark queue and enhanced metrics system. Worker cache and executor improvements. ([acc840a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/acc840a559a04d93a794453959d6c371643e8b96), [6f9847a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/6f9847a4dd04125e274661066637a72351f34f87), [8879c05](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8879c0585da2b024c0b7122e069115b6d5896cc4))

### Testing

- E2E test scripts for API validation and self-healing. Telemetry test coverage for protocol and schema. Comprehensive hook pipeline tests. ([40a203c](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/40a203ce410b62e0c84bc6a17dbc6c2fb125728d), [0e855cb](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0e855cb8b10343973ba025a94cec4544f88fd2da), [a61578b](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/a61578b798ff718b99ea626fc1671e6a8b740d7a))

### Doctor

- Telemetry database integrity checks in doctor. ([eae104e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/eae104e96a84bd9a987c2ffe10a99f9c992d60a0))

### Installer

- Installer prompt tests, service manager detection, non-interactive mode skip, opt-in service and README quick install, systemd unit checks. ([82f53f3](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/82f53f3954cf9cece6eee77150068c43f17f8d15), [de88252](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/de88252e5b8490f4839eee8ba7ad00952acc4abf), [0b4c772](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0b4c7727ddecc2edb3a8534ae04d96ff5d4de5ea))

---

## [v0.1.0] -- 2026-01-25 (tag only)

First tagged version. Marks the project's initial functional milestone after 9 days of development from the initial commit (2026-01-16).

### Core architecture

- Complete Cargo workspace scaffold with five crates: `rch` (hook + CLI), `rchd` (daemon), `rch-wkr` (worker agent), `rch-common` (shared types/protocol), `rch-telemetry` (observability). ([4bfef2d](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/4bfef2db4e4ab4b6c15a55eee219691bfc0da562))

### SSH execution pipeline

- SSH execution and transfer pipeline with rsync-based file synchronization between local and remote workers. ([2da910a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2da910a1f4912a1725026f8af31c2dc0d9cec00b))

### Daemon

- Unix socket API for hook-daemon communication. Worker health monitoring with heartbeats. ([85ef478](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/85ef4784ae5d7e7563dafc5f3608250caf8aff20), [0ea92b1](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0ea92b119fafd4d7d3f76f707f2c2434cf550690))

### Hook system

- PreToolUse hook integration for Claude Code. Remote transfer pipeline for compilation offloading. 5-tier classification pipeline for fast non-compilation rejection. ([8d28e81](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/8d28e8185e3917acc6241539a527dc038a215225))

### Worker configuration

- Worker configuration system with TOML-based worker definitions. ([0d73015](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/0d73015765a481aa15bd472d9b0dbb3699318220))

### CLI

- All CLI subcommand handlers implemented: daemon management, worker operations, status, queue, cancel, hook install/uninstall, diagnose, exec, config, doctor, self-test, update, speedscore, dashboard, completions, schema. ([26a27ac](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/26a27ac2c5f31c7349b400172a30f9de716b836a))

### UI foundations

- UI output abstraction layer with adaptive color system. Structured `SelectionResponse` with graceful local fallback when no worker is available. Circuit breaker types and configuration for fault isolation. Toolchain detection, verification, and auto-installation on workers. ([38a6f80](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/38a6f80ad83e006e60af53bf295a62d3c0c8c64c), [fdc871e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/fdc871e7c74467e78b82f2be5cad0c50d6ec8b00), [f7cd942](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/f7cd942ac3fed09f9ad38f7f218af5e1e9a82ac9), [b010111](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/b010111a82dfcc11e38bf18b96bd14e0e2fc023c))

### Security

- Security hardening for command classification. SSH command execution timeout. ([dcaf422](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/dcaf422c0c7b5984f71c5bb6c2afb7a2ae08fa50), [2fdec3e](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/2fdec3e543821c20de62b8ce32b8e3bffe5ae04c))

### Installation

- `install.sh` script for local setup with `--easy-mode` support. ([5893fae](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/5893faea165c9d0d55e69106c14057ad80e1bfbc))

### Design constraint

- Fail-open architecture: if remote execution is not safe or possible, commands run locally with no blocking or stalling.

---

## Initial Development -- 2026-01-16

- Initial commit: project scaffold, README, and architecture design. ([294d89a](https://github.com/Dicklesworthstone/remote_compilation_helper/commit/294d89af219328d429cbb6370fb7f2b448d87300))

---

## Notes for Agents

- Start with the [Version Timeline](#version-timeline) for chronology and the release-vs-tag
  distinction; the installer and the fleet's nightly updater only ever serve **Releases**.
- Jump into a version section for what actually landed: `Delivered capability` names the
  behavior, `Closed workstreams` gives the intent (search `.beads/issues.jsonl` for the id),
  `Representative commits` are the diffs to read first.
- The two subsystems most worth knowing before touching code: the reliability/remediation
  stack (`v1.0.11` → `v1.0.45`, epics `bd-vvmd` and `bd-session-history-remediation-ocv9i`)
  and RABS (`v1.0.57` → `v1.0.58`, epics `remote_compilation_helper-rabs-root-4pidu.*`).
- Shim versions matter operationally: shim v2 (`v1.0.59`) and v3 (`v1.0.60`) both require
  `rch shim install` after upgrading; `rch shim status` reports staleness.
- Three tags are not what they look like: `v1.0.50` is an unpublished draft, `v1.0.58` has no
  release at all, and `v1.0.32`/`v1.0.48` were never cut.
- Everything below `v1.0.16` in the reference block uses compare links; newer versions link
  straight to their release or tag page in the timeline.

[Unreleased]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.64...HEAD
[v1.0.64]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.63...v1.0.64
[v1.0.63]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.62...v1.0.63
[v1.0.62]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.61...v1.0.62
[v1.0.16]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.15...v1.0.16
[v1.0.15]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.14...v1.0.15
[v1.0.14]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.13...v1.0.14
[v1.0.13]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.12...v1.0.13
[v1.0.12]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.11...v1.0.12
[v1.0.11]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.10...v1.0.11
[v1.0.10]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.9...v1.0.10
[v1.0.9]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.8...v1.0.9
[v1.0.8]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.7...v1.0.8
[v1.0.7]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.6...v1.0.7
[v1.0.6]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.5...v1.0.6
[v1.0.5]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.4...v1.0.5
[v1.0.4]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.3...v1.0.4
[v1.0.3]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.2...v1.0.3
[v1.0.2]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.1...v1.0.2
[v1.0.1]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.0...v1.0.1
[v1.0.0]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v0.1.3...v1.0.0
[v0.1.64]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.0...v0.1.64
[v0.1.3]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v0.1.2...v0.1.3
[v0.1.2]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v0.1.1...v0.1.2
[v0.1.1]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v0.1.0...v0.1.1
[v0.1.0]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/294d89af219328d429cbb6370fb7f2b448d87300...v0.1.0
[v1.0.17]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.16...v1.0.17
[v1.0.18]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.17...v1.0.18
[v1.0.19]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.18...v1.0.19
[v1.0.20]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.19...v1.0.20
[v1.0.21]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.20...v1.0.21
[v1.0.22]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.21...v1.0.22
[v1.0.23]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.22...v1.0.23
[v1.0.24]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.23...v1.0.24
[v1.0.25]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.24...v1.0.25
[v1.0.26]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.25...v1.0.26
[v1.0.27]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.26...v1.0.27
[v1.0.28]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.27...v1.0.28
[v1.0.29]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.28...v1.0.29
[v1.0.30]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.29...v1.0.30
[v1.0.31]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.30...v1.0.31
[v1.0.33]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.31...v1.0.33
[v1.0.34]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.33...v1.0.34
[v1.0.35]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.34...v1.0.35
[v1.0.36]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.35...v1.0.36
[v1.0.37]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.36...v1.0.37
[v1.0.38]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.37...v1.0.38
[v1.0.39]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.38...v1.0.39
[v1.0.40]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.39...v1.0.40
[v1.0.41]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.40...v1.0.41
[v1.0.42]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.41...v1.0.42
[v1.0.43]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.42...v1.0.43
[v1.0.44]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.43...v1.0.44
[v1.0.45]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.44...v1.0.45
[v1.0.46]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.45...v1.0.46
[v1.0.47]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.46...v1.0.47
[v1.0.49]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.47...v1.0.49
[v1.0.50]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.49...v1.0.50
[v1.0.51]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.50...v1.0.51
[v1.0.52]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.51...v1.0.52
[v1.0.53]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.52...v1.0.53
[v1.0.54]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.53...v1.0.54
[v1.0.55]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.54...v1.0.55
[v1.0.56]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.55...v1.0.56
[v1.0.57]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.56...v1.0.57
[v1.0.58]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.57...v1.0.58
[v1.0.59]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.58...v1.0.59
[v1.0.60]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.59...v1.0.60
[v1.0.61]: https://github.com/Dicklesworthstone/remote_compilation_helper/compare/v1.0.60...v1.0.61
