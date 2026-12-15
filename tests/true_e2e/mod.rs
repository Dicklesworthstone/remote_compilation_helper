//! True End-to-End Test Infrastructure
//!
//! This module provides infrastructure for running true E2E tests that
//! execute against real worker machines over SSH.
//!
//! # Features
//!
//! This module is gated behind the `true-e2e` feature flag.
//!
//! ## Running All E2E Tests
//!
//! ```bash
//! # Full command with feature flag
//! cargo test --features true-e2e -p rch --test true_e2e
//! ```
//!
//! ## Filtering Tests
//!
//! ```bash
//! # Run only cargo_build tests
//! cargo test --features true-e2e -p rch --test true_e2e cargo_build
//!
//! # Run SSH tests
//! cargo test --features true-e2e -p rch --test true_e2e ssh_tests
//! ```
//!
//! ## CI Integration
//!
//! E2E tests run in a dedicated CI job (`e2e`) separate from regular unit tests.
//! Regular `cargo test --workspace` does NOT run E2E tests.
//!
//! # Configuration
//!
//! Tests use the configuration in `tests/true_e2e/workers_test.toml`.
//! Override with the `RCH_E2E_WORKERS_CONFIG` environment variable.
//!
//! # Example Usage
//!
//! ```rust,ignore
//! use tests::true_e2e::config::TestWorkersConfig;
//!
//! #[test]
//! fn test_with_real_worker() {
//!     let config = TestWorkersConfig::load().expect("Failed to load config");
//!
//!     if !config.has_enabled_workers() {
//!         eprintln!("Skipping: no workers configured");
//!         return;
//!     }
//!
//!     // Run test against real worker...
//! }
//! ```

pub mod artifact_tests;
pub mod build_rs_fixture_tests;
pub mod c_cpp_compiler_tests;
pub mod cargo_bench_tests;
pub mod cargo_build_tests;
pub mod cargo_check_clippy_tests;
pub mod cargo_nextest_tests;
pub mod cargo_test_tests;
pub mod config;
pub mod error_recovery_tests;
pub mod exit_code_tests;
pub mod failopen_tests;
pub mod output;
pub mod performance_tests;
pub mod ssh_command_tests;
pub mod ssh_tests;

// Re-export common types for convenience
pub use config::{ConfigError, ConfigResult, TestSettings, TestWorkerEntry, TestWorkersConfig};
pub use config::{ENV_SKIP_WORKER_CHECK, ENV_TIMEOUT_SECS, ENV_WORKERS_CONFIG};
pub use config::{expand_path, get_config_path, should_skip_worker_check};
pub use output::{
    BinaryComparison, CapturedOutput, ComparisonResult, NormalizationResult,
    NormalizationTransform, OutputComparison, OutputNormalizer,
};
pub use rch_common::e2e::{ENV_REQUIRE_WORKERS, load_workers_or_skip, should_require_workers};

/// Resolve the workspace's `tests/true_e2e/fixtures` directory regardless of
/// whether Cargo runs `true_e2e` with `cwd = rch/` (`CARGO_MANIFEST_DIR`) or
/// workspace root.
pub fn fixtures_dir() -> std::path::PathBuf {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir.parent() {
        let candidate = workspace_root.join("tests/true_e2e/fixtures");
        if candidate.is_dir() {
            return candidate;
        }
    }
    manifest_dir.join("tests/true_e2e/fixtures")
}

/// Per-test isolated copy of a workspace fixture (excluding any local `target/`
/// directory) so parallel `true_e2e` tests never collide on `fixtures/*/target`.
pub struct IsolatedFixture {
    dir: tempfile::TempDir,
}

impl std::ops::Deref for IsolatedFixture {
    type Target = std::path::Path;

    fn deref(&self) -> &Self::Target {
        self.dir.path()
    }
}

impl AsRef<std::path::Path> for IsolatedFixture {
    fn as_ref(&self) -> &std::path::Path {
        self.dir.path()
    }
}

fn copy_fixture_tree_skip_target(
    src: &std::path::Path,
    dst: &std::path::Path,
) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == std::ffi::OsStr::new("target") || name == std::ffi::OsStr::new("build") {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_fixture_tree_skip_target(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Copy `tests/true_e2e/fixtures/<name>` into a fresh temporary directory.
pub fn isolated_fixture(name: &str) -> IsolatedFixture {
    let src = fixtures_dir().join(name);
    assert!(
        src.is_dir(),
        "true_e2e fixture directory does not exist: {}",
        src.display()
    );
    let dir = tempfile::tempdir().expect("create isolated fixture tempdir");
    copy_fixture_tree_skip_target(&src, dir.path())
        .unwrap_or_else(|e| panic!("failed to copy fixture {} into tempdir: {e}", src.display()));
    IsolatedFixture { dir }
}

/// Handle a missing test prerequisite inside a `true_e2e` test.
///
/// Under `RCH_E2E_REQUIRE_WORKERS=1`, missing fixtures, compilers, SSH agents,
/// or enabled workers MUST panic instead of returning a silent fake green `ok`.
/// Outside strict mode, emit a structured JSONL skip record before returning.
pub fn skip_or_fail_prereq(test_name: &str, prereq: &str, reason: &str) {
    let strict = should_require_workers();
    let record = serde_json::json!({
        "test": test_name,
        "event": "prereq_missing",
        "prereq": prereq,
        "reason": reason,
        "strict": strict,
    });
    eprintln!("{record}");
    if strict {
        panic!(
            "{test_name}: prerequisite `{prereq}` missing under {ENV_REQUIRE_WORKERS}=1: {reason}"
        );
    }
}
