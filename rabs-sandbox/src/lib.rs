//! # rabs-sandbox — snapshots, canonical execroot, isolation, observation
//!
//! Owns (Epics D and E): mutation-safe coherent source snapshot capture with
//! retry (I2); the canonical virtual execroot — fixed visible paths under
//! `/__rabs/...` with hidden attempt-specific physical backing roots
//! (I1/I20); Linux mount/user/pid/network namespaces and cgroup v2
//! envelopes; canonical Cargo-driver launch (I19 — the Cargo *process* runs
//! inside the canonical namespace for workspace authority); immutable source
//! mounts and closed authoritative input views with abort-on-new-read (I3);
//! toolchain/sysroot/SDK mounts; stable `CARGO_HOME`/`HOME`/`OUT_DIR`/
//! incremental/temp/locale/hostname/secret-slot surfaces; complete explicit
//! environment construction (I21 — never `getenv` tracing); filesystem
//! read/failed-open/enumeration/symlink/subprocess/network observation;
//! strict-hermetic versus host-audit isolation profiles with recorded
//! enforcement evidence (I25/I28); path-leak detection; output-path and
//! side-effect enforcement; source-capture confidentiality policy (I38 —
//! `.gitignore` is never a security boundary); cleanup and failure bundles.
//!
//! Platform truth this crate must never forget: macOS APFS clones do not
//! give concurrent processes one canonical visible path (risk R47); vDSO
//! clock and multi-interface entropy escape syscall tracers (risk R46);
//! a Unix process group is not a descendant boundary — cgroup/PID-namespace
//! or VM containment backs any no-orphans claim (risk R90).
//!
//! ## Dependency rules (binding; enforced by dependency-direction CI, bead A002)
//!
//! - May depend on `rabs-protocol` (and, as Epics D/E land, explicitly
//!   reviewed nix/namespace crates).
//! - **No Tokio, no Asupersync** here; async orchestration adapts in
//!   `rabs-asupersync`.
//! - Any privileged operation lives in a separate, audited, bounded helper
//!   binary listed in the unsafe-boundary ledger — never in this library.

pub mod artifact_tree;
pub mod canonical_mounts;
pub mod canonical_namespace;
pub mod captured_stdin;
pub mod cargo_artifacts;
pub mod cargo_check;
pub mod cargo_home;
pub mod cargo_target;
pub mod cgroup_envelope;
pub mod dependency_context;
pub mod edit_watcher;
#[cfg(feature = "experimental-unwired-models")]
pub mod env_builder;
pub mod equality_suite;
pub mod external_inputs;
pub mod generated_source;
pub mod landlock;
pub mod layout;
pub mod leak_scanner;
pub mod loader_directories;
#[cfg(feature = "experimental-unwired-models")]
pub mod metadata_policy;
pub mod native_archive;
pub mod network_isolation;
pub mod observation;
pub mod path_remap;
pub mod process_context;
pub mod pseudo_files;
#[cfg(unix)]
pub mod regular_input;
pub mod runtime_cohort;
pub mod runtime_path_scanner;
pub mod snapshot_capture;
#[cfg(unix)]
pub mod socket_endpoint;
pub mod source_cache;
pub mod source_capture;
pub mod source_transfer;
pub mod toolchain_cache;
pub mod toolchain_dataset;
pub mod toolchain_file_cache;
pub mod toolchain_transfer;
pub mod unit_convergence;
#[cfg(feature = "experimental-unwired-models")]
pub mod unit_mappings;
pub mod upload_policy;

#[cfg(all(test, unix))]
mod unix_fixtures {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileTypeExt;
    use std::path::Path;

    pub fn non_ascii_name(prefix: &str, suffix: &str) -> OsString {
        let mut name = OsString::from(prefix);
        // APFS requires valid UTF-8. Exercise opaque bytes where supported.
        if cfg!(target_vendor = "apple") {
            name.push("λ");
        } else {
            name.push(OsStr::from_bytes(b"\xff"));
        }
        name.push(suffix);
        name
    }

    pub fn make_fifo(path: &Path) {
        use std::fs;

        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{CWD, Mode, mkfifoat};
            mkfifoat(CWD, path, Mode::RUSR | Mode::WUSR).unwrap();
        }
        #[cfg(not(target_os = "linux"))]
        assert!(
            std::process::Command::new("mkfifo")
                .args(["-m", "600"])
                .arg(path)
                .status()
                .unwrap()
                .success()
        );
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_fifo());
    }
}
