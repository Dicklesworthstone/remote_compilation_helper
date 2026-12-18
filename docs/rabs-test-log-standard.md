# RABS Test-Log Standard (v1) — bead T053

Every RABS suite (unit, property, lab, chaos, soak, process/e2e, perf) emits
JSON-line records so a green checkmark is backed by machine-readable evidence.
Library: `rabs_protocol::test_log` (`TestLogger`, `verify_emitted_diagnostics`,
`build_runner_terminal_record`). Format version:
`TEST_LOG_STANDARD_VERSION = 1`.

## Record format

One JSON object per line. Required fields on every record:

| field | meaning |
|---|---|
| `v` | standard version (integer, currently `1`) |
| `suite` | `<family>/<name>`, e.g. `unit/snapshot`, `property/limit_fuzzing`, `lab/sequence_domains`, `chaos/delivery_crashes`, `soak/resource_curves`, `perf/wrapper`, `process/rabs_live_test_canonical` |
| `test` | test function or target name |
| `trace` | causal trace ID, unique per test run, shared by all its records |
| `step` | `start`, `finish`, or a suite-defined step name |
| `elapsed_us` | monotonic microseconds since the test's `start` record |

Build & optional per-record fields:

- `build` — build identity under test (attached automatically via
  `default_build_identity()` or overridden by `RABS_TEST_BUILD_IDENTITY`);
- `seed` — the deterministic-replay seed (REQUIRED whenever the test
  uses randomness, e.g. `property` / `fuzz` suites);
- attribution facets per the G001 tracing contract, emitted ONLY when
  genuinely known (NEVER fabricated): `region`, `authority`, `operation`,
  `generation`, `action`, `attempt`;
- suite-defined string fields (A007-scrubbed and bounded to 2048 bytes);
- `truncated` (`"true"`) + `truncated_original_bytes` whenever any field
  or terminal `evidence` exceeded its byte bound.

The terminal record has `step = "finish"` plus:

- `outcome` — `pass` | `fail` | `timeout` | `cancelled` | `skipped`;
- `evidence` — what was PROVEN or why the run failed/timed out/cancelled/skipped
  (A007-scrubbed and bounded to 4096 bytes);
- `exit_code` — original child process exit code when emitted by a supervising
  runner (retained verbatim; negative values record signal termination);
- `signal` — signal name (e.g. `SIGTERM` / `SIG15`) on cancellation;
- `timeout_ms` — enforced deadline in milliseconds on timeout;
- `missing_evidence` — explicit note whenever expected suite diagnostics were
  absent or incomplete (never silently upgraded to a pass).

## Redaction (A007)

The emission path is the redaction boundary:

- env-shaped observations go through `env_field` (the A007 classifier —
  secret-class values are redacted before serialization);
- path observations go through `path_field` (user home replaced);
- free-text `step` values and terminal `evidence` are scrubbed for secret
  tokens (`Authorization: Bearer ...`, `AWS_SECRET_ACCESS_KEY=...`,
  `--api-key=...`, URL userinfo, `/home/<user>` / `/Users/<user>`) and bounded
  with explicit `truncated` metadata.

A suite MUST NOT bypass the library to print raw JSON (e.g. hand-formatted
`{"v":1,"suite":...}` missing `trace`/`step`/`elapsed_us`/`outcome`).

## Runner integration & equivalent emitters

- Local and DSR test runners (`rabs-live-test` in `rabs-cli/src/live_test_main.rs`)
  set `RABS_TEST_LOG_DIR` and `RABS_TEST_BUILD_IDENTITY`, preserve exact child
  process exit codes and signal deaths, write `<output>/t053-runner.jsonl`, and
  verify suite JSONL files via `verify_emitted_diagnostics` into `run.json`.
- The default `worktrees` suite prepares the daemon, then obtains the wrapper
  and `live_cargo_worktrees` test executable together from Cargo's `test --no-run`
  artifact stream. Both suites list the compiled tests and ignored cases before
  execution and check the prepared executables again afterward.
- Check `independent_validation.corrected_accept` in `run.json` for complete
  acceptance. Cargo can exit successfully for a filter that selects zero tests.
  The independent check requires a compiled inventory, execution, and a matching
  case log for each reported pass in a suite that declares diagnostic families.
  Missing, unrelated or different-build logs cannot establish a pass. Filtered
  runs retain their actual process status and identify skipped runnable cases.
  The runner forwards both process streams, retaining up to 4 MiB of each for
  validation. Incomplete captures and unreadable or empty suite log files
  disqualify the run.
- Equivalent structured emitters (such as `rch_common::e2e::logging` JSONL) are
  accepted and normalized by `parse_test_log_line` without fabricating absent
  `region` or `operation` fields.
- Timing-sensitive tests (such as `rabs-wrap/tests/overhead_live.rs` and
  `rabs-cas/tests/t010_soak_resource_curves.rs`) emit step and finish records
  strictly outside timed / RSS-sampled loops so logging never perturbs measured
  SLOs or resource curves.

## Example

```json
{"v":1,"suite":"unit/snapshot","test":"mutation_retry","trace":"unit-snapshot-mutation_retry-42","step":"start","elapsed_us":2,"build":"rabs-2.1.43","seed":42,"region":"edge"}
{"v":1,"suite":"unit/snapshot","test":"mutation_retry","trace":"unit-snapshot-mutation_retry-42","step":"scan","elapsed_us":180,"build":"rabs-2.1.43","seed":42,"region":"edge","files":"12"}
{"v":1,"suite":"unit/snapshot","test":"mutation_retry","trace":"unit-snapshot-mutation_retry-42","step":"finish","elapsed_us":1834,"build":"rabs-2.1.43","seed":42,"region":"edge","outcome":"pass","evidence":"retry forced; manifest == post-mutation world"}
```
