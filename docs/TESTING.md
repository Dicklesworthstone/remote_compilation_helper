# Testing Guide

Run these commands from the workspace root with the toolchain in
[rust-toolchain.toml](../rust-toolchain.toml). The examples use RCH and
refuse local fallback. Check `rch queue` before starting a broad run so
another developer can share an existing result for the same revision.

## Start with the affected code

The first example runs a classifier unit test. The second runs the CLI
output contract against the built binary. Check the number of tests run
when using a name filter. Cargo can succeed with zero matches.

```bash
rch exec --require-remote -- cargo test -p rch-common --lib test_cargo_test_lib
rch exec --require-remote -- cargo test -p rch --test integration_suite cli_envelope_contract_test_json_and_toon_parity
```

To debug a failure, use the affected target and filter with `--nocapture`
and one test thread. This example checks the hook input fixture.

```bash
rch exec --require-remote -- env RUST_BACKTRACE=1 cargo test -p rch --test e2e_hook test_hook_input_fixture_format -- --nocapture --test-threads=1
```

## Workspace checks

Run the formatting check locally. Offload compilation, Clippy and tests.
The default workspace test run includes binary unit tests and integration
tests. Adding `--lib` limits a run to library targets and misses CLI tests.

```bash
cargo fmt --check
rch exec --require-remote -- cargo check --workspace --all-targets
rch exec --require-remote -- cargo clippy --workspace --all-targets -- -D warnings
rch exec --require-remote -- cargo test --workspace
```

The [workspace manifest](../Cargo.toml) lists 18 packages. Use any name in
this table with Cargo's `-p` option to narrow a run.

| Area | Packages |
|---|---|
| Dispatcher CLI and synchronous agent hook | `rch`, `rch-hook` |
| Worker selection, daemon lifecycle and remote execution | `rchd`, `rch-wkr` |
| Shared types, classifier, transport and telemetry | `rch-common`, `rch-telemetry` |
| RABS wire formats, action semantics and keys | `rabs-protocol`, `rabs-action`, `rabs-key` |
| RABS storage, isolation and scheduling | `rabs-cas`, `rabs-sandbox`, `rabs-scheduler` |
| RABS compiler wrapper, operator tools and replay | `rabs-wrap`, `rabs-cli`, `rabs-replay` |
| RABS runtime adapter, coordinator and worker | `rabs-asupersync`, `rabsd`, `rabs-wkr` |

## Run the live-worker suite

The [rch manifest](../rch/Cargo.toml) gates the [true_e2e target](../tests/true_e2e/mod.rs)
behind `true-e2e`. Live cases also carry `#[ignore]`. An ordinary green
workspace run gives no evidence that those cases ran.

1. Pick a trusted RCH runner with SSH access to the test workers. Substitute
   its worker ID for `e2e-runner` below. The runner executes the test binary,
   which opens its own SSH connections to the test fleet.
2. On that runner, prepare a private copy of the
   [worker configuration template](../tests/true_e2e/workers_test.toml).
   Enable at least one real worker and verify its key, writable work directory,
   rsync, zstd and toolchains. Keep private keys outside the source tree.
3. In the dispatcher's shell, set `RCH_E2E_WORKERS_CONFIG` to the absolute
   path of that copy **on the runner**. Pass the test settings after the
   command separator so the worker receives them directly.

```bash
rch exec --require-remote --worker e2e-runner -- env RCH_E2E_WORKERS_CONFIG="$RCH_E2E_WORKERS_CONFIG" RCH_E2E_REQUIRE_WORKERS=1 cargo test -p rch --test true_e2e --features true-e2e -- --include-ignored --test-threads=1
```

`--include-ignored` runs the live cases alongside the ordinary tests.
`RCH_E2E_REQUIRE_WORKERS=1` makes the test harness fail when a required
worker configuration or prerequisite is missing. Inspect the test counts
and any `prereq_missing` records before reporting results.

For scripted checks, [scripts/e2e_test.sh](../scripts/e2e_test.sh) discovers
the [shell suites](../tests/e2e/). With `RCH_MOCK_SSH=1` and no suite options
it runs the mock pipeline. That exercises the simulated transport only.

## Write a regression test

Keep unit tests beside the implementation. Use `#[test]` or
`#[tokio::test]` and cover the normal case, boundaries and failure paths.
Put process-level checks in the owning crate's integration tests. See
[hook behavior](../rch/tests/e2e_hook.rs) and
[daemon lifecycle](../rchd/tests/daemon_lifecycle.rs).

The [RCH test harness](../rch-common/src/e2e/harness.rs) can run the CLI
and check both its status and stdout. The `rch-common` feature `e2e`
provides the harness and the crate exports its macro at the root.

```rust
use rch_common::e2e_test;

e2e_test!(version_identifies_the_cli, |harness| {
    let result = harness.exec_rch(["--version"])?;
    harness.assert_success(&result, "rch --version")?;
    harness.assert_stdout_contains(&result, "rch ", "CLI version")
});
```

For diagnostics, include the test name, input, expected outcome and observed
result. Keep secrets out of logs. Assert the behavior in the test itself.

## Coverage and releases

Replace `coverage-runner` with the ID of a worker provisioned with
`cargo-llvm-cov` and matching LLVM tools. Choose an unused project-relative
output directory and use the same name for retrieval.

```bash
rch exec --worker coverage-runner --require-remote --job --result-dir coverage -- cargo llvm-cov --workspace --html --output-dir coverage
```

Inspect the returned HTML locally. Run validation locally or through RCH.
The project uses DSR (doodlestein_self_releaser) exclusively for CI and releases.
Before tagging, run the [release target gate](../scripts/release_target_gate.sh)
on the Mac release host for the exact candidate commit.
Keep Syft, DSR and jq on the release host's PATH. The gate scans a fresh
archive of that commit, verifies the SPDX and CycloneDX documents with DSR
and checks that both list `rch` and `rabsd` at the workspace version. The
`source/sbom` result names the directory holding both documents. These
describe source dependencies. The release host still needs to verify the
target binaries and packages.

To check the source inventories alone, set `RCH_GATE_DARWIN_ROOT` to a
writable staging directory and pass both `--skip-darwin` and `--skip-linux`.
Even with a passing `source/sbom` result, the skipped builds give a partial
result with exit code 1. Only a complete run can approve a tag.
