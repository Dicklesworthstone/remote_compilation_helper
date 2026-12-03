# Deploying the RABS toolset over SSH

`rabs-install --ssh HOST` (built from `rabs-cli --features installer`) transfers
and installs all nine native RABS tools (`cargo-rabs`, `rabs-cargo`,
`rabs-wrap`, `rabsd`, `rabs-wkr`, `rabs-cargo-root`, `rabs-recover`,
`rabs-delivery-cas`, and `rabs-install`) together with zero Python on the
dispatcher or workers. The native canonical Cargo frontend, recovery command,
and installer validator are available from the installed generation without a
source checkout. Repeat `--ssh` for up to 32 distinct SSH host aliases. This is
the S7 tool-distribution path: it does **not** turn the host-local dependency
cache into fleet-wide canonical execution, start services, reconfigure Cargo, or
qualify a release to serve cached compiler outputs.

## Produce a complete release archive

After DSR builds the wrapper and daemon profiles, use `rabs-install` to produce
its exact supported archive format:

```sh
rabs-install \
  --from-build /absolute/target/x86_64-unknown-linux-gnu \
  --package /absolute/dist/rabs-x86_64-unknown-linux-gnu.tar.gz \
  --target x86_64-unknown-linux-gnu
```

The output contains exactly nine flat regular native ELF files: `cargo-rabs`,
`rabs-wrap`, `rabsd`, `rabs-wkr`, `rabs-cargo-root`, `rabs-delivery-cas`,
`rabs-recover`, `rabs-cargo`, and `rabs-install`. It does not inherit generic
archive additions or nested `scripts/` paths. An extracted complete toolset can
instead be selected with `--from-bundle`. The explicit target must match all
nine native executables; packaging can run on another architecture because it
never executes them.

The producer captures stable input bytes, writes a gzip/USTAR archive with
deterministic metadata (repeatable bytes under the same packaging runtime),
reads it through the real installer, and checks all nine members before
publishing a new pathname atomically. Existing output files and symlinks are
refused. Its JSON receipt includes the archive SHA-256, byte count, tool
identities, and retained private staging directory. Stages are retained on
failure as well as success for operator inspection.

### Require matching compiled source identities

For release production, set `RCH_BUILD_SOURCE` to the same full, clean Git
commit ID for both DSR build profiles. Then require that identity when packaging
on the native build host:

```sh
RABS_SOURCE_COMMIT=$(git rev-parse --verify HEAD)
rabs-install \
  --from-build /absolute/target/x86_64-unknown-linux-gnu \
  --package /absolute/dist/rabs-x86_64-unknown-linux-gnu.tar.gz \
  --target x86_64-unknown-linux-gnu \
  --require-source "$RABS_SOURCE_COMMIT"
```

This opt-in mode executes each of the nine **captured, trusted native binaries**
with the exact standalone `--rabs-build-info` argument. Reports must identify
the correct tool, agree on the package version, and contain the requested full
commit in both the build identity and the primary compiled `RCH_BUILD_SOURCE`
field. Version-only, shortened, dirty, overlay, mixed, and malformed identities
are refused; an invalid primary stamp cannot be hidden by a fallback identity
variable. Each query has a deadline and a combined output bound. The captured
files are checked again after the probes, and normal archive verification still
runs before publication. Successful receipts include `source_identity`.

Without `--require-source`, packaging checks bytes and architecture, never
executes supplied binaries, and reports `source_identity: null`. Native source
checking is independent of cross-architecture installation and SSH deployment;
neither installation path gains any executable probe.

Run the normal DSR signing and publication steps on the output. The source
check detects inconsistent **compiled stamps and shipped bytes** within a
trusted build chain. It cannot detect a producer deliberately labeling changed
code with a false commit, authenticate a publisher, prove compiler behavior,
or qualify fleet readiness. Packaging does not install anything or change
Cargo configuration.

## Install a trusted release

Verify the release's publisher signature/checksum **before** selecting its
archive. The installer does not download releases or authenticate publishers;
its SHA-256 comparisons detect transfer/copy corruption, not provenance.

```sh
rabs-install \
  --from-archive /absolute/path/to/authenticated-linux-release.tar.gz \
  --ssh worker-a --ssh worker-b
```

For mixed-architecture fleets, pass `--from-target TARGET=TAR_GZ` for each
supported architecture (`x86_64-unknown-linux-gnu` and/or
`aarch64-unknown-linux-gnu`); every archive is validated against its declared
ELF machine before contacting any worker.

Omitting `--bin-dir` selects **each remote user's** `~/.local/bin`, not the
dispatcher's home. An explicit `--bin-dir` must be absolute and is applied on
every selected worker.

Workers require Linux x86-64 or AArch64 and standard POSIX utilities (`sh`,
`df`, `stat`, `readlink`, `flock`, `sha256sum`, `tar`) — **no Python**. The
dispatcher need not share the workers' architecture. The receiver checks native
ELF identity before switching the active generation. Already-running RABS
processes continue running their original generation: installation does not
restart or kill them. Existing daemon configuration is not changed.

An extracted, trusted bundle works with `--from-bundle`. Locally built tools
work with `--from-build /path/to/target/<target-triple>`, which selects
`wrapper-release/{cargo-rabs,rabs-wrap,rabs-cargo,rabs-recover,rabs-install}`
and `daemon-release/{rabsd,rabs-wkr,rabs-cargo-root,rabs-delivery-cas}`. All
nine tools are native Rust executables from the same compiled source identity.
No compiler runs on the deployment path. Missing or malformed tools refuse the
complete installation before activation, preserving the previous generation.

The main installer's `--with-rabs` option builds and installs this same complete
set. Run `rabs-cargo --help` from the installed directory for the native
`--local PROFILE` and `--remote PROFILE` entry points. Its sibling daemon comes
from that same generation; installation does not create a profile or start an
operation. See [canonical Cargo commands](rabs-canonical-cargo.md) for setup.

## Transport and activation

SSH uses existing host aliases/configuration with `-T`, `BatchMode=yes`,
`StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ForwardX11=no`, and
`ClearAllForwardings=yes`. Enroll host keys through the operator's normal
trusted process first. No project source, Cargo environment, or credentials are
included in the transfer.

The dispatcher captures one private `0400` transfer image (`transfer.bin`) per
target containing a 4 KiB JSON header plus a deterministic flat `.tar.gz` of
all nine native tools, verifying source file identities before and after
capture. Every matching worker receives those exact archive bytes over stdin.
The receiver checks staging and destination filesystem headroom (accounting for
overlapping copies when both live on the same device), verifies exact byte
length and SHA-256, extracts and invokes the native `rabs-install` from the
archive, and cleans up its remote temporary staging directory on exit. All
tools become current via one atomic generation symlink switch. Previous
generations and unmanaged installations are retained; an unmanaged destination
is refused rather than overwritten.

`--ssh-timeout SECONDS` bounds each SSH client's complete lifetime (default
600, range 1..3600), including transfer and the installation acknowledgment.
Output streams are bounded. No per-byte timeout can extend the deadline.

`--ssh-reserve-mib MIB` requires capacity above the transfer and installation
payload (default 1024, range 64..65536). Checks cover both remote staging and
destination filesystems (combined when on one device). This is a capacity
**preflight**, not a reservation against other users concurrently filling a
filesystem.

## Outcomes and recovery

The command emits one JSON `rabs-deployed` result. Each worker has either
`state: "installed"`, with a receipt binding the sent file identities and
installed generation, or `state: "failed"`. Exit status is zero only when every
selected worker returns a valid complete receipt. A failed worker does not
prevent attempts on the other distinct, explicitly selected workers.

**A failed/timed-out result is not proof that installation did not happen.** A
connection may fail after the active generation was switched. The command
never retries that worker automatically, invents a rollback, or starts an old
or new daemon to guess the outcome. Use the read-only verification command
below to check whether the intended toolset is now active before considering
another operator-directed installation.

The sender retains the `transfer_image` (or `transfer_images`) path reported in
the JSON result at mode `0400` inside a private `0700` directory so operators
can run lost-acknowledgment recovery even after build outputs change.

### Verify an interrupted activation

Use the `transfer_image` path from the original deployment result and the same
SSH user/host. The image retains the exact bytes sent, even if the original
build directory has subsequently changed:

```sh
rabs-install --verify \
  --from-image /absolute/path/to/rabs-deploy-send-IDENTITY/transfer.bin \
  --ssh worker-a
```

This hashes and verifies every archive member in the retained image against its
header, then asks the worker to inspect its current managed generation strictly
read-only. The remote inspector opens the existing `.rabs-install.lock`
read-only and acquires a non-blocking shared `flock`, checks lock/directory/
symlink ownership and permissions, checks the active generation inventory and
manifest, hashes all nine regular executable files, and rechecks the active
generation symlink and lock identity before finishing. A manifest alone cannot
establish success. No installed executable is run, no destination or lock is
created, and no generation is activated, replaced, repaired or removed. An
installation already holding the exclusive lock produces an `unverified` result
instead of a partial observation.

The original image selects the original destination. If its `bin_dir` was
omitted, verification again uses the remote user's `~/.local/bin`. An explicit
`--bin-dir` that changes the image's destination is refused. For a mixed fleet,
pass `--from-target TARGET=TAR_GZ` for each architecture with `--verify --ssh`
or verify each architecture from its corresponding image in `transfer_images`.
Repeat `--ssh` and use `--ssh-jobs 1..8` to check several hosts with the
existing strict SSH policy, per-host deadline and output cap.

You can instead select an already authenticated release archive, an extracted
bundle, or matching local build outputs:

```sh
rabs-install --verify \
  --from-archive /absolute/path/to/authenticated-linux-release.tar.gz \
  --ssh worker-a --ssh worker-b --ssh-jobs 2

rabs-install --verify \
  --from-bundle /absolute/path/to/trusted-bundle \
  --bin-dir /absolute/path/to/installed/bin
```

Omitting `--ssh` checks the local installation. Expected archives/images must
already be trusted. Comparison hashes detect changed bytes and bind the result
to that selected toolset; they do not authenticate its publisher or establish
Rust build qualification.

An SSH result has `kind: "rabs-verified"`; each worker is `verified` or
`unverified`. A successful receipt names the observed generation and includes
all file hashes and `expected_toolset_sha256` (or
`expected_toolset_sha256_by_target` for `--from-target`). Local verification
emits the same per-installation receipt directly. Exit status is **zero only
when every requested installation currently matches the expected toolset**.
Missing, corrupt, mixed, unsafe, concurrently changing or unreachable
installations produce a nonzero result with a reason. No automatic retry or
rollback follows.

A successful check resolves whether the desired files are active **now**.
The earlier lost acknowledgment remains unconfirmed as a historical event;
verification does not prove which deployment activated those bytes, which
generation a running process uses, or whether coordinator admission and Cargo
serving work. Existing services and Cargo configuration remain untouched.

## Regression coverage

```sh
cargo test -p rabs-cli --features installer --bin rabs-install --test native_installer
```

The SSH regressions replace only the transport process with a local fake-`ssh`
peer. They execute the real bounded transfer-image sealing, strict SSH option
passing, headroom preflight, remote staging cleanup, native `rabs-install`
activation, shared-lock read-only verification, mixed-arch `--from-target`, and
receipt parsing. They use native `true` / `rabs-install` binaries as fixtures,
not fabricated claims of RABS builds. Passing these tests does not establish
real-fleet SSH connectivity, Cargo cache correctness, distributed singleflight,
or production soak evidence. Rust serving, sampling, release qualification,
capture acknowledgment and quarantine gates are unchanged.
