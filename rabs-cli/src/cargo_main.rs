//! Native selection and one-way handoff of Cargo operations.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod cargo_cache;
#[cfg(target_os = "linux")]
mod cargo_cli;
#[cfg(target_os = "linux")]
mod cargo_profile;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod cargo_rch;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

const HELP: &str = "Run Cargo with native cache preparation, RCH, or a canonical profile.

Usage: rabs-cargo (--local PROFILE | --remote PROFILE) [OPTIONS] [--] [+TOOLCHAIN] [COMMAND ARGS...]
       rabs-cargo --worker PROFILE [OPTIONS] [--] [+TOOLCHAIN] COMMAND [ARGS...]
       rabs-cargo --rch [--] [CARGO ARGS...]
       rabs-cargo --cache [--] [CARGO ARGS...]

Options:
  --rch                  RCH remote execution with the worker-local RABS cache
  --cache                Local Cargo with bounded native RABS cache preparation
  --local PROFILE        Local canonical driver, optionally using its service_socket
  --remote PROFILE       Captured inputs and verified results over pinned TLS
  --worker PROFILE       Direct worker or daemon-owned pool through a canonical-cargo-v1 profile
  --rabsd EXECUTABLE     Explicit native driver (otherwise CARGO_RABS_DAEMON or sibling rabsd)
  --stdin closed|inherit  Supply EOF, or inherit nonterminal input for direct local runtime commands
  --stdin-file RELATIVE  Capture source-relative input for run/test/nextest/bench execution
  -h, --help             Print help without starting any operation
  --version              Print version

RCH mode defaults to build and passes literal Cargo arguments, the selected
toolchain, stdin and inherited jobserver descriptors to RCH unchanged. It
requires Linux or macOS and a matching RCH installation, selected by
CARGO_RABS_RCH, a sibling rch, or PATH. RCH owns source receipts, admission,
execution and artifact return; remote execution is required and no local build
is started by this frontend. Worker-local cache preparation remains best effort.
RCH mode does not use canonical profiles or start a local RABS daemon.

Cache mode requires Linux and a matching rch-wkr, selected by CARGO_RABS_WORKER,
a sibling rch-wkr, or PATH. It runs CARGO (or cargo from PATH) with its original
arguments, cwd, stdin and jobserver descriptors; no arguments means build.
The native worker prepares or attaches to the local RABS daemon, then execs Cargo
once. Confirmed setup failure uses stock Cargo; uncertain cleanup runs no Cargo.
CARGO_RABS_WRAP and CARGO_RABS_DAEMON select installed local helpers. Existing
wrapper opt-outs remain respected. Explicit CARGO_RABS_ROOT_* admission uses the
matching rabs-cargo-root owner and cannot be bypassed by a cache setup failure.
Cache preparation and readiness do not guarantee a cache hit or change serving gates.

Canonical profile commands: check, build, clippy, doc, test, nextest run, run, bench.
Package, workspace, feature, target and profile selectors follow the command.
Literal program/test/lint arguments follow its -- separator. Manifest, jobs,
environment and physical roots remain explicit profile settings. With no
command, retain the profile's command and selection. An explicit command
replaces both, including an empty selection for ordinary Cargo defaults.
Nextest requires captured bin/cargo-nextest. Direct workers use nextest-tree-v1
to deliver the complete target tree. A worker profile with incremental: true
uses nextest-private-incremental-tree-v1 to retain compiler state privately and
deliver the remaining tree; both peers derive the exact Cargo incremental roots.
--cargo-profile selects compilation; --profile selects the nextest runner.
Nextest execution requires explicit --test-threads/--jobs/-j concurrency;
--no-run may omit it. Local/remote profile jobs and worker jobserver_grant control
compilation independently. Admission reserves the larger build or test count
without changing either selection. Direct workers must advertise
nextest-runtime-admission-v1. Test bodies run on every invocation.
Cargo test/bench also reserve explicit --test-threads N or =N after Cargo's --,
up to the harness's own -- separator. Repeated controls reserve their maximum.
These requests require cargo-test-runtime-admission-v1 on direct workers.
Malformed, zero or above-4096 controls refuse, including custom harnesses using
that spelling. Arguments and defaults stay unchanged; default test concurrency
and threads created by test bodies are outside this explicit-control guarantee.

Worker profiles require an explicit command and retain the existing direct-worker
contract: one pinned TLS endpoint, or an ordered worker pool with daemon_socket.
The native driver captures inputs, allocates the request identity, executes once
and returns verified artifacts. A private cargo-ID operation retains spec.json,
operation.json and an optional pool.json for rabs-recover. Worker stdin defaults
to EOF. --stdin-file selects a captured source-relative regular file of at most
16 MiB for run, executing test, nextest or bench; inherited stdin remains unavailable.
The worker must support source-file-stdin-v1. Profiles may select incremental
state, jobserver_grant and live_stderr. TLS credentials remain in the
local driver environment.

Profiles select toolchain_root or toolchain: rustup. A leading +TOOLCHAIN requires
the Rustup profile and a Cargo command. Discovery honors the caller's directory
and environment, never installs a toolchain, and retains only its physical root.
CARGO_RABS_RUSTUP can select the discovery executable instead of PATH.
Remote profiles may use output_root
for a fresh output destination per invocation, or one absent output_destination.
Run and executing bench through a service require explicit closed stdin or a
captured stdin_file. Test defaults to EOF and can explicitly select input when
executing its targets. Runtime outcomes are never cached. Linux is required for
canonical operations; no local fallback or execution retry is performed.
";

fn run(arguments: &[OsString]) -> Result<(), String> {
    if let Some(info) =
        rabs_protocol::release_authorization::build_info_for_args("rabs-cargo", arguments)
    {
        return writeln!(io::stdout().lock(), "{info}").map_err(|_| "output unavailable".into());
    }
    if arguments == [OsString::from("--version")] {
        return writeln!(
            io::stdout().lock(),
            "rabs-cargo {}",
            env!("CARGO_PKG_VERSION")
        )
        .map_err(|_| "output unavailable".into());
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--rch")
    {
        if arguments.len() == 2 && (arguments[1] == "--help" || arguments[1] == "-h") {
            return write!(io::stdout().lock(), "{HELP}").map_err(|_| "output unavailable".into());
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let executable = std::env::current_exe()
                .map_err(|_| "frontend executable identity is unavailable".to_owned())?;
            let arguments = arguments[1..]
                .strip_prefix(&[OsString::from("--")])
                .unwrap_or(&arguments[1..]);
            cargo_rch::reject_frontend_controls(arguments).map_err(|error| error.to_string())?;
            return cargo_rch::run(arguments, &executable).map_err(|error| error.to_string());
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        return Err("RCH remote dispatch requires Linux or macOS".into());
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--cache")
    {
        if arguments.len() == 2 && (arguments[1] == "--help" || arguments[1] == "-h") {
            return write!(io::stdout().lock(), "{HELP}").map_err(|_| "output unavailable".into());
        }
        #[cfg(target_os = "linux")]
        {
            let executable = std::env::current_exe()
                .map_err(|_| "frontend executable identity is unavailable".to_owned())?;
            let arguments = arguments[1..]
                .strip_prefix(&[OsString::from("--")])
                .unwrap_or(&arguments[1..]);
            cargo_rch::reject_frontend_controls(arguments).map_err(|error| error.to_string())?;
            return cargo_cache::run(arguments, &executable, cargo_cache::Policy::default())
                .map_err(|error| error.to_string());
        }
        #[cfg(not(target_os = "linux"))]
        return Err("native local cache preparation requires Linux".into());
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(result) = cargo_profile::run_rustup_guard(arguments) {
            return result.map_err(|error| error.to_string());
        }
        match cargo_cli::parse(arguments).map_err(|error| error.to_string())? {
            cargo_cli::Invocation::Help => {
                write!(io::stdout().lock(), "{HELP}").map_err(|_| "output unavailable".into())
            }
            cargo_cli::Invocation::Run(options) => {
                let executable = std::env::current_exe()
                    .map_err(|_| "frontend executable identity is unavailable".to_owned())?;
                cargo_profile::run(&options, &executable).map_err(|error| error.to_string())
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if arguments == [OsString::from("--help")] || arguments == [OsString::from("-h")] {
            return write!(io::stdout().lock(), "{HELP}").map_err(|_| "output unavailable".into());
        }
        Err("canonical Cargo operations currently require Linux".into())
    }
}

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    match run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(
                io::stderr().lock(),
                "rabs-cargo: refused: {error}; no execution retry"
            );
            ExitCode::from(2)
        }
    }
}
