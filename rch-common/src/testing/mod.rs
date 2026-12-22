//! Test utilities for RCH.
//!
//! Provides structured test logging, output capture, and debugging infrastructure
//! for consistent test output across the codebase.
//!
//! # Features
//!
//! - JSONL test logs for CI debugging
//! - Structured phase markers (TEST START/PASS/FAIL)
//! - Terminal metadata capture
//! - Zero-boilerplate logging with `TestGuard`
//!
//! # Quick Start (Unit Tests)
//!
//! For simple unit tests, use `TestGuard` which auto-logs pass/fail:
//!
//! ```ignore
//! use rch_common::testing::TestGuard;
//!
//! #[test]
//! fn test_simple() {
//!     let _guard = TestGuard::new("test_simple");
//!     // ... test logic ...
//!     // TEST PASS logged automatically on success
//!     // TEST FAIL logged automatically if test panics
//! }
//! ```
//!
//! Or use the macro for automatic name detection:
//!
//! ```ignore
//! use rch_common::test_guard;
//!
//! #[test]
//! fn test_auto_name() {
//!     let _guard = test_guard!();  // Uses "test_auto_name" as the test name
//!     assert_eq!(1 + 1, 2);
//! }
//! ```
//!
//! # Detailed Logging (E2E/Integration Tests)
//!
//! For tests that need detailed phase logging, use `TestLogger`:
//!
//! ```ignore
//! use rch_common::testing::{TestLogger, TestPhase};
//!
//! #[test]
//! fn test_detailed() {
//!     let logger = TestLogger::for_test("test_detailed");
//!     logger.log(TestPhase::Setup, "Initializing test state");
//!     // ... test logic ...
//!     logger.log(TestPhase::Verify, "Checking results");
//!     logger.pass();  // or logger.fail("reason")
//! }
//! ```
//!
//! # Environment Variables
//!
//! - `RCH_TEST_LOGGING=1`: Force enable structured logging
//! - `RCH_TEST_LOGGING=0`: Force disable (fastest, no I/O)
//! - Default: Enabled in CI (`CI=true`), disabled locally

pub mod injection;
mod log;

pub use log::{
    TerminalInfo, TestGuard, TestLogEntry, TestLogger, TestPhase, TestResult,
    init_global_test_logging,
};

/// Compare decoded TOON with JSON and its typed schemas. The TOON decoder
/// uses f64 for numbers. Restore only nonnegative safe integers, leaving
/// fractional measurements and decimal-string job IDs untouched.
pub fn normalize_toon_integral_floats(value: &mut serde_json::Value) {
    use serde_json::Value;
    match value {
        Value::Number(num) if num.is_f64() => {
            if let Some(f) = num.as_f64()
                && (0.0..9_007_199_254_740_992.0).contains(&f)
                && f.fract() == 0.0
            {
                *value = Value::from(f as u64);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalize_toon_integral_floats),
        Value::Object(map) => map.values_mut().for_each(normalize_toon_integral_floats),
        _ => {}
    }
}

/// A private directory for Unix-socket fixtures, short enough for `sun_path`.
///
/// `sockaddr_un::sun_path` holds 108 bytes on Linux (104 on macOS), including
/// the terminating NUL. RCH runs remote commands with
/// `TMPDIR=<remote project root>/.rch-tmp`, and a clean-overlay root is
/// `<remote_base>/<project>/paired-<32 hex>`, so `TMPDIR` alone is 70-90
/// bytes on a worker. A socket placed under `tempfile::tempdir()` there fails
/// to bind with "path must be shorter than SUN_LEN" before the test exercises
/// anything. Production keeps that `TMPDIR`; only socket fixtures move.
///
/// The directory is created directly under `/tmp` with a unique name and mode
/// 0700. The returned guard removes exactly that directory when dropped.
#[cfg(unix)]
#[track_caller]
pub fn short_socket_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    let root = std::path::Path::new("/tmp");
    let root = if root.is_dir() {
        root.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    tempfile::Builder::new()
        .prefix("rch-sock-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(&root)
        .unwrap_or_else(|error| {
            panic!(
                "create a private socket directory in {}: {error}",
                root.display()
            )
        })
}

/// Leave a Unix socket at `path` that refuses every connection.
///
/// A process that a parallel test forks holds a copy of a dropped listener
/// until its exec. A client that connects before that is accepted, and then
/// loses its connection instead of being refused. So wait for the refusal; it
/// is final once it comes.
#[cfg(unix)]
pub fn leave_refusing_socket(path: &std::path::Path) {
    drop(std::os::unix::net::UnixListener::bind(path).expect("bind a socket to abandon"));
    while std::os::unix::net::UnixStream::connect(path).is_ok() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// A temporary directory outside every Git checkout.
///
/// On an RCH worker `TMPDIR` is the project mirror's `.rch-tmp`. Where repo
/// convergence made that mirror a Git checkout, a fixture below it sits inside
/// that checkout: rch's live-checkout guard refuses it, source validation sees
/// the mirror's repository, and `go` stamps its VCS status. Such fixtures move
/// to `/tmp` there; elsewhere `TMPDIR` is kept.
#[track_caller]
pub fn checkout_free_tempdir() -> tempfile::TempDir {
    let in_checkout = |root: &std::path::Path| {
        root.ancestors()
            .any(|directory| std::fs::symlink_metadata(directory.join(".git")).is_ok())
    };
    let mut root = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    if in_checkout(&root) {
        root = std::fs::canonicalize("/tmp").unwrap();
    }
    assert!(
        !in_checkout(&root),
        "every fixture root is inside a Git checkout: {root:?}"
    );
    tempfile::tempdir_in(root).unwrap()
}

/// Write a program that the calling test is about to run.
///
/// A child process does the writing, so the multithreaded test binary never
/// holds a write descriptor for it. A sibling test's fork would inherit that
/// descriptor until its own exec, and running the program in that window fails
/// with `ETXTBSY` ("Text file busy").
#[cfg(unix)]
#[track_caller]
pub fn write_program(path: &std::path::Path, body: impl AsRef<[u8]>, mode: u32) {
    use std::io::Write;

    let mut writer = std::process::Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod \"$2\" \"$1\"", "sh"])
        .arg(path)
        .arg(format!("{mode:o}"))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("start the program writer");
    writer
        .stdin
        .take()
        .expect("program writer stdin")
        .write_all(body.as_ref())
        .expect("send the program text");
    let status = writer.wait().expect("wait for the program writer");
    assert!(status.success(), "write {}: {status}", path.display());
}

/// Pin worker-side protocol tests to the explicitly selected or sibling build.
///
/// Cargo places test executables under either `deps` or the per-unit
/// `build/<package>/<hash>/out` tree. The worker is uplifted into the profile
/// directory by `cargo build -p rch-wkr` before cross-crate protocol tests;
/// an installed worker or PATH fallback could hide regressions.
#[track_caller]
pub fn worker_binary() -> std::path::PathBuf {
    let binary = std::env::var_os("RCH_WKR_BIN").map_or_else(
        || {
            let executable = std::env::current_exe().expect("locate current test executable");
            let profile = executable
                .ancestors()
                .skip(1)
                .take(5)
                .find(|directory| {
                    matches!(
                        directory.file_name().and_then(|name| name.to_str()),
                        Some("deps" | "build")
                    )
                })
                .and_then(std::path::Path::parent)
                .expect("Cargo profile directory; otherwise set RCH_WKR_BIN");
            profile.join(format!("rch-wkr{}", std::env::consts::EXE_SUFFIX))
        },
        std::path::PathBuf::from,
    );
    assert!(
        binary.is_file(),
        "worker protocol tests require the current rch-wkr build at {}; run `cargo build -p rch-wkr` or set RCH_WKR_BIN to that build",
        binary.display()
    );
    binary.canonicalize().expect("resolve worker test binary")
}
