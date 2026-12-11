//! Bounded, read-only mirror-tree ownership scanner (`rch-wkr mirror-ownership`).
//!
//! Walks a worker's canonical mirror root on a single filesystem (`-xdev`),
//! prunes high-cardinality build/cache/VCS directories (`.rch-target-*`,
//! `target`, `.git`, `node_modules`, `.rch-tmp`), enforces hard wall-clock and
//! entry-count limits, and reports explicit sentinels:
//!
//! - `RCH_OWNERSHIP_OK` — complete scan found zero foreign-owned entries and
//!   zero unreadable directories.
//! - `RCH_OWNERSHIP_DRIFT:count=N` — complete scan found `N` foreign-owned entries.
//! - `RCH_OWNERSHIP_PARTIAL:count=N:scanned=M` — hard entry or time bound was
//!   reached after scanning `M` entries (having observed `N` foreign-owned entries).
//! - stderr `RCH_OWNERSHIP_UNREADABLE:dirs=D` + `RCH_OWNERSHIP_CHECK_UNAVAILABLE`
//!   — scan hit unreadable directories without confirming drift, so it refuses
//!   to report false-healthy.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, Instant};

const DEFAULT_MAX_MILLIS: u64 = 2_000;
const DEFAULT_MAX_ENTRIES: u64 = 100_000;

/// Directories pruned from mirror-ownership walks because they contain massive
/// build/VCS/package/cache trees rather than synced source roots.
pub(crate) fn should_prune_dir(name: &OsStr) -> bool {
    let Some(s) = name.to_str() else {
        return false;
    };
    matches!(
        s,
        "target"
            | ".git"
            | "node_modules"
            | ".venv"
            | "venv"
            | ".cargo"
            | "vendor"
            | ".next"
            | ".cache"
            | "__pycache__"
    ) || s.starts_with(".rch-")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScanReport {
    pub(crate) drift_count: u64,
    pub(crate) scanned_entries: u64,
    pub(crate) unreadable_dirs: u64,
    pub(crate) partial: bool,
}

#[cfg(unix)]
pub(crate) fn scan_mirror_ownership(
    root: &Path,
    foreign_uid: u32,
    max_duration: Duration,
    max_entries: u64,
) -> std::io::Result<ScanReport> {
    use std::os::unix::fs::MetadataExt as _;

    let root_meta = match std::fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ScanReport {
                drift_count: 0,
                scanned_entries: 0,
                unreadable_dirs: 0,
                partial: false,
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return Ok(ScanReport {
                drift_count: 0,
                scanned_entries: 0,
                unreadable_dirs: 1,
                partial: false,
            });
        }
        Err(err) => return Err(err),
    };

    let started = Instant::now();
    let root_dev = root_meta.dev();
    let mut drift_count = 0u64;
    let mut scanned_entries = 0u64;
    let mut unreadable_dirs = 0u64;
    let mut partial = false;

    if root_meta.uid() == foreign_uid {
        drift_count = drift_count.saturating_add(1);
    }
    scanned_entries = scanned_entries.saturating_add(1);

    // Breadth-first traversal ensures every repo root and shallow directory is
    // inspected before spending the budget inside deep source trees.
    let mut queue = VecDeque::new();
    if root_meta.is_dir() {
        queue.push_back(root.to_path_buf());
    }

    while let Some(dir) = queue.pop_front() {
        if scanned_entries >= max_entries || started.elapsed() >= max_duration {
            partial = true;
            break;
        }

        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                unreadable_dirs = unreadable_dirs.saturating_add(1);
                continue;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable_dirs = unreadable_dirs.saturating_add(1);
                continue;
            }
        };

        for entry_res in entries {
            if scanned_entries >= max_entries || started.elapsed() >= max_duration {
                partial = true;
                break;
            }
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    unreadable_dirs = unreadable_dirs.saturating_add(1);
                    continue;
                }
                Err(_) => continue,
            };

            let name = entry.file_name();
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    unreadable_dirs = unreadable_dirs.saturating_add(1);
                    continue;
                }
                Err(_) => continue,
            };

            // Preserve `-xdev` semantics: never cross mount boundaries.
            if meta.dev() != root_dev {
                continue;
            }

            if meta.is_dir() && should_prune_dir(&name) {
                continue;
            }

            scanned_entries = scanned_entries.saturating_add(1);
            if meta.uid() == foreign_uid {
                drift_count = drift_count.saturating_add(1);
            }

            if meta.is_dir() {
                queue.push_back(path);
            }
        }

        if partial {
            break;
        }
    }

    Ok(ScanReport {
        drift_count,
        scanned_entries,
        unreadable_dirs,
        partial,
    })
}

pub(crate) fn format_report(report: &ScanReport) -> (Option<String>, Option<String>) {
    if report.partial {
        let stderr = (report.unreadable_dirs > 0)
            .then(|| format!("RCH_OWNERSHIP_UNREADABLE:dirs={}", report.unreadable_dirs));
        return (
            Some(format!(
                "RCH_OWNERSHIP_PARTIAL:count={}:scanned={}",
                report.drift_count, report.scanned_entries
            )),
            stderr,
        );
    }
    if report.drift_count > 0 {
        let stderr = (report.unreadable_dirs > 0)
            .then(|| format!("RCH_OWNERSHIP_UNREADABLE:dirs={}", report.unreadable_dirs));
        return (
            Some(format!("RCH_OWNERSHIP_DRIFT:count={}", report.drift_count)),
            stderr,
        );
    }
    if report.unreadable_dirs > 0 {
        return (
            None,
            Some(format!(
                "RCH_OWNERSHIP_UNREADABLE:dirs={}\nRCH_OWNERSHIP_CHECK_UNAVAILABLE",
                report.unreadable_dirs
            )),
        );
    }
    (Some("RCH_OWNERSHIP_OK".to_string()), None)
}

pub(crate) fn main(args: &[std::ffi::OsString]) -> i32 {
    let mut root: Option<std::path::PathBuf> = None;
    let mut max_millis: u64 = DEFAULT_MAX_MILLIS;
    let mut max_entries: u64 = DEFAULT_MAX_ENTRIES;
    let mut foreign_uid: u32 = 0;

    let mut idx = 0usize;
    while idx < args.len() {
        let flag = args[idx].to_string_lossy();
        match flag.as_ref() {
            "--root" => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("mirror-ownership: --root requires a value");
                    return 2;
                };
                root = Some(std::path::PathBuf::from(val));
                idx += 2;
            }
            "--max-millis" => {
                let Some(val) = args.get(idx + 1).and_then(|v| v.to_str()) else {
                    eprintln!("mirror-ownership: --max-millis requires an integer");
                    return 2;
                };
                match val.parse::<u64>() {
                    Ok(v) if v > 0 => max_millis = v,
                    _ => {
                        eprintln!("mirror-ownership: invalid --max-millis value: {val}");
                        return 2;
                    }
                }
                idx += 2;
            }
            "--max-entries" => {
                let Some(val) = args.get(idx + 1).and_then(|v| v.to_str()) else {
                    eprintln!("mirror-ownership: --max-entries requires an integer");
                    return 2;
                };
                match val.parse::<u64>() {
                    Ok(v) if v > 0 => max_entries = v,
                    _ => {
                        eprintln!("mirror-ownership: invalid --max-entries value: {val}");
                        return 2;
                    }
                }
                idx += 2;
            }
            "--foreign-uid" => {
                let Some(val) = args.get(idx + 1).and_then(|v| v.to_str()) else {
                    eprintln!("mirror-ownership: --foreign-uid requires an integer");
                    return 2;
                };
                match val.parse::<u32>() {
                    Ok(v) => foreign_uid = v,
                    Err(_) => {
                        eprintln!("mirror-ownership: invalid --foreign-uid value: {val}");
                        return 2;
                    }
                }
                idx += 2;
            }
            other => {
                eprintln!("mirror-ownership: unknown argument: {other}");
                return 2;
            }
        }
    }

    let Some(root) = root else {
        eprintln!("mirror-ownership: missing required --root");
        return 2;
    };

    #[cfg(unix)]
    {
        match scan_mirror_ownership(
            &root,
            foreign_uid,
            Duration::from_millis(max_millis),
            max_entries,
        ) {
            Ok(report) => {
                let (stdout, stderr) = format_report(&report);
                if let Some(err) = stderr {
                    eprintln!("{err}");
                }
                if let Some(out) = stdout {
                    println!("{out}");
                }
                0
            }
            Err(err) => {
                eprintln!("RCH_OWNERSHIP_CHECK_UNAVAILABLE: {err}");
                0
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (root, max_millis, max_entries, foreign_uid);
        eprintln!("RCH_OWNERSHIP_CHECK_UNAVAILABLE");
        0
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    #[test]
    fn prunes_build_vcs_and_cache_noise_directories() {
        let dir = tempfile::tempdir().unwrap();
        let uid = std::fs::symlink_metadata(dir.path()).unwrap().uid();

        // Plant files inside pruned directories — even when matching foreign_uid,
        // pruned directories must not be descended or counted.
        for pruned in [
            "proj/.rch-target-hz4-pool-1234",
            "proj/target/debug",
            "proj/.git/objects/ab",
            "proj/node_modules/pkg",
            "proj/.rch-tmp/scratch",
        ] {
            let p = dir.path().join(pruned);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("noise.o"), b"noise").unwrap();
        }
        // Plant one real source file outside pruned dirs.
        let src = dir.path().join("proj/src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("lib.rs"), b"pub fn f() {}").unwrap();

        let report =
            scan_mirror_ownership(dir.path(), uid, Duration::from_secs(5), 10_000).unwrap();
        assert!(!report.partial);
        // Expected entries: root, proj, proj/src, proj/src/lib.rs = 4 (none from pruned dirs).
        assert_eq!(report.scanned_entries, 4, "pruned dirs leaked: {report:?}");
        assert_eq!(report.drift_count, 4);
    }

    #[test]
    fn detects_healthy_when_no_entries_match_foreign_uid() {
        let dir = tempfile::tempdir().unwrap();
        let uid = std::fs::symlink_metadata(dir.path()).unwrap().uid();
        let unrelated_uid = if uid == 0 { 65_534 } else { 0 };
        std::fs::write(dir.path().join("file.rs"), b"fn main() {}").unwrap();

        let report =
            scan_mirror_ownership(dir.path(), unrelated_uid, Duration::from_secs(5), 10_000)
                .unwrap();
        assert_eq!(report.drift_count, 0);
        assert!(!report.partial);
        assert_eq!(report.unreadable_dirs, 0);
        assert_eq!(
            format_report(&report),
            (Some("RCH_OWNERSHIP_OK".to_string()), None)
        );
    }

    #[test]
    fn entry_bound_emits_bounded_partial_sentinel() {
        let dir = tempfile::tempdir().unwrap();
        let uid = std::fs::symlink_metadata(dir.path()).unwrap().uid();
        for idx in 0..25 {
            std::fs::write(dir.path().join(format!("f_{idx}.rs")), b"x").unwrap();
        }

        let report = scan_mirror_ownership(dir.path(), uid, Duration::from_secs(5), 5).unwrap();
        assert!(
            report.partial,
            "expected entry bound to trigger: {report:?}"
        );
        assert_eq!(report.scanned_entries, 5);
        let (stdout, _) = format_report(&report);
        assert_eq!(
            stdout.as_deref(),
            Some("RCH_OWNERSHIP_PARTIAL:count=5:scanned=5")
        );
    }

    #[test]
    fn unreadable_directory_never_reports_false_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let uid = std::fs::symlink_metadata(dir.path()).unwrap().uid();
        if uid == 0 {
            // Root ignores 0o000 directory permissions; verify formatting path directly.
            let report = ScanReport {
                drift_count: 0,
                scanned_entries: 1,
                unreadable_dirs: 1,
                partial: false,
            };
            let (stdout, stderr) = format_report(&report);
            assert!(stdout.is_none());
            assert!(
                stderr
                    .as_deref()
                    .unwrap_or_default()
                    .contains("RCH_OWNERSHIP_CHECK_UNAVAILABLE")
            );
            return;
        }

        let locked = dir.path().join("locked_subdir");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("inner.rs"), b"x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let report = scan_mirror_ownership(dir.path(), 0, Duration::from_secs(5), 10_000).unwrap();

        // Restore permissions immediately so tempdir cleans up cleanly.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(report.drift_count, 0);
        assert!(report.unreadable_dirs >= 1, "{report:?}");
        let (stdout, stderr) = format_report(&report);
        assert!(
            stdout.is_none(),
            "unreadable dir must not emit RCH_OWNERSHIP_OK: {stdout:?}"
        );
        let err = stderr.unwrap_or_default();
        assert!(err.contains("RCH_OWNERSHIP_UNREADABLE"));
        assert!(err.contains("RCH_OWNERSHIP_CHECK_UNAVAILABLE"));
    }
}
