//! Real shell protocol checks for source-registry storage health.
//!
//! Executes the exact production `rchd/src/source_registry_health.sh` helper
//! with fault injection directly from Rust (RULE 0.75 / `bd-ymtg5`).
#![cfg(unix)]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const SCRIPT: &str = include_str!("../src/source_registry_health.sh");
const SENTINEL: &[u8] = b"health_check\n";
const ERROR: &[u8] = b"RCH_SOURCE_REGISTRY_UNWRITABLE";

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    registry: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // Canonical /tmp rather than ambient TMPDIR: remote workers point
        // TMPDIR into the pooled target directory, and uid 65534 need not be
        // able to reach it (on vmi1149989 /data/tmp is 0700 root). The
        // unprivileged probe then could not enter its working directory and
        // spawning it failed with EACCES.
        let tmp = fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"));
        let temp = tempfile::Builder::new()
            .prefix("rch-registry-health-")
            .tempdir_in(tmp)
            .expect("create registry health fixture root");
        let root = temp.path().to_path_buf();
        let registry = root.join("authority").join("claims-v1");
        Self {
            _temp: temp,
            root,
            registry,
        }
    }

    fn shell() -> String {
        std::env::var("RCH_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned())
    }

    fn run_probe(&self, prefix: &str, registry: Option<&Path>, user: Option<u32>) -> Output {
        let target = registry.unwrap_or(&self.registry);
        let program = format!("{prefix}\n{SCRIPT}\nrch_source_registry_health \"$1\"");
        let mut command = Command::new(Self::shell());
        command
            .arg("-c")
            .arg(program)
            .arg("rch-registry-health")
            .arg(target)
            .current_dir(&self.root)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Some(uid) = user {
            command.uid(uid).gid(uid);
        }
        let mut child = command.spawn().expect("spawn source registry health probe");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait().expect("poll probe child") {
                Some(_) => return child.wait_with_output().expect("collect probe output"),
                None if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                None => {
                    let _ = child.kill();
                    let out = child.wait_with_output().expect("reap timed-out probe");
                    panic!(
                        "source_registry_health probe timed out after 10s:\nstdout={}\nstderr={}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr),
                    );
                }
            }
        }
    }

    fn has_leftover_probes(&self) -> bool {
        fn walk(dir: &Path) -> bool {
            let Ok(entries) = fs::read_dir(dir) else {
                return false;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with(".health-probe.") {
                    return true;
                }
                if entry.file_type().is_ok_and(|ft| ft.is_dir()) && walk(&entry.path()) {
                    return true;
                }
            }
            false
        }
        walk(&self.root)
    }

    fn assert_healthy(&self, result: &Output) {
        assert_eq!(
            result.status.code(),
            Some(0),
            "expected healthy exit 0: stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            result.stdout,
            SENTINEL,
            "unexpected stdout: stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            result.stderr.is_empty(),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            !self.has_leftover_probes(),
            "leftover .health-probe.* files under {}",
            self.root.display()
        );
    }

    fn assert_refused(&self, result: &Output, reason: Option<&[u8]>) {
        assert_eq!(
            result.status.code(),
            Some(74),
            "expected exit 74: stdout={} stderr={}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            !bytes_contains(&result.stdout, b"health_check"),
            "refused probe must never emit health_check sentinel: {}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert!(
            bytes_contains(&result.stderr, ERROR),
            "missing RCH_SOURCE_REGISTRY_UNWRITABLE in stderr: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if let Some(reason) = reason {
            assert!(
                bytes_contains(&result.stderr, reason),
                "missing expected reason {:?} in stderr: {}",
                String::from_utf8_lossy(reason),
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }

    fn seed_registry(&self) -> BTreeMap<PathBuf, (Vec<u8>, u64)> {
        for directory in [
            self.registry.clone(),
            self.registry.join("released"),
            self.registry.join("cancelled"),
            self.registry.join("quarantine"),
        ] {
            fs::create_dir_all(&directory).expect("create seeded registry dir");
        }
        let records: [(&str, &[u8]); 6] = [
            ("aa.bb.claim", b"/a/live/project\n"),
            ("cc.dd.pending", b"incomplete legacy bytes"),
            ("ee.ff.cancelling", b"/a/cancelling/project\n"),
            ("released/11.22.claim", b"/a/released/project\n"),
            ("cancelled/33.44.claim", b"/a/cancelled/project\n"),
            ("quarantine/55.66.pending", b"incomplete evidence"),
        ];
        let mut seeded = BTreeMap::new();
        for (name, content) in records {
            let path = self.registry.join(name);
            fs::write(&path, content).expect("write seeded record");
            let inode = fs::metadata(&path).expect("stat seeded record").ino();
            seeded.insert(path, (content.to_vec(), inode));
        }
        seeded
    }

    fn assert_records_unchanged(records: &BTreeMap<PathBuf, (Vec<u8>, u64)>) {
        for (path, (content, inode)) in records {
            assert_eq!(fs::read(path).expect("read seeded record"), *content);
            assert_eq!(
                fs::metadata(path).expect("stat seeded record").ino(),
                *inode
            );
        }
    }
}

fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn mode_bits(path: &Path) -> u32 {
    fs::metadata(path).expect("stat path").mode()
}

#[test]
fn first_probe_creates_private_registry_directories() {
    let fixture = Fixture::new();
    fixture.assert_healthy(&fixture.run_probe("", None, None));
    for path in [
        fixture.registry.parent().unwrap().to_path_buf(),
        fixture.registry.clone(),
        fixture.registry.join("released"),
        fixture.registry.join("cancelled"),
        fixture.registry.join("quarantine"),
    ] {
        assert!(path.is_dir(), "expected dir: {}", path.display());
        assert_eq!(mode_bits(&path) & 0o777, 0o700, "{}", path.display());
    }
}

#[test]
fn missing_temp_root_is_created_like_mkdir_p() {
    let fixture = Fixture::new();
    let temp_root = fixture.root.join("missing").join("var-tmp");
    let registry = temp_root
        .join("rch-source-authority-locks")
        .join("claims-v1");
    fixture.assert_healthy(&fixture.run_probe("", Some(&registry), None));
    assert_eq!(mode_bits(&temp_root) & 0o7777, 0o1777);
    assert_eq!(mode_bits(&fixture.root.join("missing")) & 0o777, 0o755);
    for path in [
        registry.parent().unwrap().to_path_buf(),
        registry.clone(),
        registry.join("released"),
    ] {
        assert_eq!(mode_bits(&path) & 0o777, 0o700);
    }
    fixture.assert_healthy(&fixture.run_probe("", Some(&registry), None));
}

#[test]
fn existing_temp_root_permissions_are_not_repaired() {
    let fixture = Fixture::new();
    let temp_root = fixture.root.join("private-tmp");
    fs::create_dir(&temp_root).unwrap();
    fs::set_permissions(&temp_root, Permissions::from_mode(0o700)).unwrap();
    let registry = temp_root.join("authority").join("claims-v1");
    fixture.assert_healthy(&fixture.run_probe("", Some(&registry), None));
    assert_eq!(mode_bits(&temp_root) & 0o7777, 0o700);
}

#[test]
fn dangling_temp_root_symlink_is_not_created_through() {
    let fixture = Fixture::new();
    let temp_root = fixture.root.join("var-tmp");
    symlink(fixture.root.join("absent"), &temp_root).unwrap();
    let registry = temp_root.join("authority").join("claims-v1");
    fixture.assert_refused(
        &fixture.run_probe("", Some(&registry), None),
        Some(b"mkdir"),
    );
    assert!(!fixture.root.join("absent").exists());
}

#[test]
fn temp_root_creation_failure_is_not_a_healthy_echo() {
    let fixture = Fixture::new();
    let registry = fixture
        .root
        .join("missing")
        .join("authority")
        .join("claims-v1");
    fixture.assert_refused(
        &fixture.run_probe("mkdir() { return 1; }", Some(&registry), None),
        Some(b"missing: mkdir"),
    );
}

#[test]
fn existing_records_and_inodes_are_untouched() {
    let fixture = Fixture::new();
    let records = fixture.seed_registry();
    fixture.assert_healthy(&fixture.run_probe("", None, None));
    Fixture::assert_records_unchanged(&records);
}

#[test]
fn does_not_repair_existing_directory_permissions() {
    let fixture = Fixture::new();
    fixture.seed_registry();
    fs::set_permissions(&fixture.registry, Permissions::from_mode(0o750)).unwrap();
    fixture.assert_healthy(&fixture.run_probe("", None, None));
    assert_eq!(mode_bits(&fixture.registry) & 0o777, 0o750);
}

#[test]
fn success_is_repeatable_and_leaves_no_probe_files() {
    let fixture = Fixture::new();
    for _ in 0..5 {
        fixture.assert_healthy(&fixture.run_probe("", None, None));
    }
}

#[test]
fn parallel_initialization_and_probes_do_not_collide() {
    let fixture = Fixture::new();
    let results: Vec<Output> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    [
                        fixture.run_probe("", None, None),
                        fixture.run_probe("", None, None),
                    ]
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().expect("probe worker thread"))
            .collect()
    });
    for result in &results {
        fixture.assert_healthy(result);
    }
}

#[test]
fn probe_does_not_wait_for_registry_flock() {
    let fixture = Fixture::new();
    fixture.seed_registry();
    let lock = File::create(fixture.registry.join(".registry.lock")).unwrap();
    lock.try_lock()
        .expect("acquire exclusive flock on .registry.lock");
    fixture.assert_healthy(&fixture.run_probe("", None, None));
    let _ = lock.unlock();
}

#[test]
fn path_arguments_are_not_evaluated_as_shell() {
    let fixture = Fixture::new();
    let authority = fixture.root.join("a ' quoted; $(touch INJECTED) authority");
    fixture.assert_healthy(&fixture.run_probe("", Some(&authority.join("claims-v1")), None));
    assert!(!fixture.root.join("INJECTED").exists());
}

#[test]
fn authority_symlink_is_not_followed() {
    let fixture = Fixture::new();
    let outside = fixture.root.join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, fixture.registry.parent().unwrap()).unwrap();
    fixture.assert_refused(&fixture.run_probe("", None, None), Some(b"symlink"));
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn registry_symlink_is_not_followed() {
    let fixture = Fixture::new();
    let outside = fixture.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(fixture.registry.parent().unwrap()).unwrap();
    symlink(&outside, &fixture.registry).unwrap();
    fixture.assert_refused(&fixture.run_probe("", None, None), Some(b"symlink"));
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn terminal_and_quarantine_symlinks_are_not_followed() {
    let fixture = Fixture::new();
    for name in ["released", "cancelled", "quarantine"] {
        let registry = fixture.root.join(name).join("claims-v1");
        fs::create_dir_all(&registry).unwrap();
        let outside = fixture.root.join(format!("{name}-outside"));
        fs::create_dir(&outside).unwrap();
        symlink(&outside, registry.join(name)).unwrap();
        fixture.assert_refused(
            &fixture.run_probe("", Some(&registry), None),
            Some(b"symlink"),
        );
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}

#[test]
fn dangling_directory_symlink_is_rejected() {
    let fixture = Fixture::new();
    symlink(
        fixture.root.join("absent"),
        fixture.registry.parent().unwrap(),
    )
    .unwrap();
    fixture.assert_refused(&fixture.run_probe("", None, None), Some(b"symlink"));
    assert!(!fixture.root.join("absent").exists());
}

#[test]
fn non_directory_registry_is_preserved() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.registry.parent().unwrap()).unwrap();
    fs::write(&fixture.registry, b"do not replace").unwrap();
    fixture.assert_refused(&fixture.run_probe("", None, None), Some(b"mkdir"));
    assert_eq!(fs::read(&fixture.registry).unwrap(), b"do not replace");
}

#[test]
fn non_directory_terminal_storage_is_preserved() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.registry).unwrap();
    let path = fixture.registry.join("released");
    fs::write(&path, b"do not replace").unwrap();
    fixture.assert_refused(&fixture.run_probe("", None, None), Some(b"mkdir"));
    assert_eq!(fs::read(&path).unwrap(), b"do not replace");
}

#[test]
fn registry_fifo_is_rejected_without_opening_it() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.registry.parent().unwrap()).unwrap();
    let status = Command::new("mkfifo")
        .arg(&fixture.registry)
        .status()
        .expect("create registry fifo");
    assert!(status.success(), "mkfifo failed: {status}");
    fixture.assert_refused(&fixture.run_probe("", None, None), Some(b"mkdir"));
    assert!(fixture.registry.exists());
}

#[test]
fn mkdir_failure_is_not_a_healthy_echo() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &fixture.run_probe("mkdir() { return 1; }", None, None),
        Some(b"mkdir"),
    );
}

#[test]
fn create_failure_is_not_a_healthy_echo() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &fixture.run_probe("mktemp() { return 1; }", None, None),
        Some(b"create"),
    );
}

#[test]
fn every_receipt_directory_is_actually_probed() {
    let fixture = Fixture::new();
    for name in ["released", "cancelled", "quarantine"] {
        let prefix = format!(
            "mktemp() {{\n    case \"$2\" in */{name}/.health-probe.*) return 1 ;; esac\n    command mktemp \"$@\"\n}}"
        );
        fixture.assert_refused(&fixture.run_probe(&prefix, None, None), Some(b"create"));
        assert!(!fixture.has_leftover_probes());
    }
}

#[test]
fn actual_full_device_write_failure_is_not_a_healthy_echo() {
    if !Path::new("/dev/full").exists() {
        return;
    }
    let fixture = Fixture::new();
    let prefix = r#"printf() {
    if [ "${2-}" = RCH_SOURCE_REGISTRY_HEALTH_V1 ]; then
        command printf '%s\n' "$2" > /dev/full
    else
        command printf "$@"
    fi
}"#;
    fixture.assert_refused(&fixture.run_probe(prefix, None, None), Some(b"write"));
    assert!(!fixture.has_leftover_probes());
}

#[test]
fn partial_write_with_error_is_rejected_and_cleaned() {
    let fixture = Fixture::new();
    let prefix = r#"printf() {
    if [ "${2-}" = RCH_SOURCE_REGISTRY_HEALTH_V1 ]; then
        command printf partial; return 1
    fi
    command printf "$@"
}"#;
    fixture.assert_refused(&fixture.run_probe(prefix, None, None), Some(b"write"));
    assert!(!fixture.has_leftover_probes());
}

#[test]
fn silent_truncation_is_caught_by_readback() {
    let fixture = Fixture::new();
    let prefix = r#"printf() {
    if [ "${2-}" = RCH_SOURCE_REGISTRY_HEALTH_V1 ]; then
        command printf partial; return 0
    fi
    command printf "$@"
}"#;
    fixture.assert_refused(&fixture.run_probe(prefix, None, None), Some(b"readback"));
    assert!(!fixture.has_leftover_probes());
}

#[test]
fn rename_failure_is_rejected_and_cleaned() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &fixture.run_probe("mv() { return 1; }", None, None),
        Some(b"rename"),
    );
    assert!(!fixture.has_leftover_probes());
}

#[test]
fn read_failure_is_rejected_and_cleaned() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &fixture.run_probe("cat() { return 1; }", None, None),
        Some(b"read"),
    );
    assert!(!fixture.has_leftover_probes());
}

#[test]
fn wrong_readback_is_rejected_and_cleaned() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &fixture.run_probe("cat() { printf wrong; }", None, None),
        Some(b"readback"),
    );
    assert!(!fixture.has_leftover_probes());
}

#[test]
fn remove_failure_prevents_success() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &fixture.run_probe("rm() { return 1; }", None, None),
        Some(b"cleanup"),
    );
}

#[test]
fn directory_cleanup_failure_prevents_success() {
    let fixture = Fixture::new();
    fixture.assert_refused(
        &fixture.run_probe("rmdir() { return 1; }", None, None),
        Some(b"cleanup"),
    );
}

#[test]
fn failure_preserves_all_ownership_evidence() {
    let fixture = Fixture::new();
    let records = fixture.seed_registry();
    fixture.assert_refused(
        &fixture.run_probe("mv() { return 1; }", None, None),
        Some(b"rename"),
    );
    Fixture::assert_records_unchanged(&records);
}

#[test]
fn storage_recovery_restores_success_without_repairing_claims() {
    let fixture = Fixture::new();
    let records = fixture.seed_registry();
    fixture.assert_refused(
        &fixture.run_probe("mv() { return 1; }", None, None),
        Some(b"rename"),
    );
    fixture.assert_healthy(&fixture.run_probe("", None, None));
    Fixture::assert_records_unchanged(&records);
}

#[test]
fn real_permission_denial_is_not_a_healthy_echo() {
    if !nix::unistd::Uid::effective().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fs::set_permissions(&fixture.root, Permissions::from_mode(0o755)).unwrap();
    let parent = fixture.registry.parent().unwrap();
    fs::create_dir(parent).unwrap();
    fs::set_permissions(parent, Permissions::from_mode(0o500)).unwrap();
    fixture.assert_refused(&fixture.run_probe("", None, Some(65534)), Some(b"mkdir"));
}

#[test]
fn low_headroom_reports_exact_pressure_protocol() {
    let fixture = Fixture::new();
    let result = fixture.run_probe("RCH_REGISTRY_MIN_FREE_KB=999999999999", None, None);
    assert_eq!(
        result.status.code(),
        Some(75),
        "stderr={}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stdout.is_empty());
    let expected = format!(
        "RCH_SOURCE_REGISTRY_PRESSURE {}: insufficient-headroom\n",
        fixture.registry.display()
    );
    assert_eq!(result.stderr, expected.as_bytes());
    assert!(!fixture.has_leftover_probes());
}
