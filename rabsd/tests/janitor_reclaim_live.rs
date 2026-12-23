//! Exercise periodic physical GC through the real daemon, with actual CAS bytes.
//! Uses the prebuilt Cargo test binary, never a nested Cargo build. No SSH,
//! compiler execution, served-cache hit, or fleet qualification is claimed.
#![cfg(unix)]

use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, RAW_PROFILE_V1, put_if_absent};
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::metadata_store::{RabsMetadataStore, digest_key};
use rabsd::janitor::store::mount_and_reconcile;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Seeded {
    root: tempfile::TempDir,
    orphan: PathBuf,
    pinned: PathBuf,
    orphan_key: String,
}

fn private_root() -> tempfile::TempDir {
    // A worker's TMPDIR is too long for the sockets the daemon binds here.
    let root = tempfile::tempdir_in("/tmp").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    root
}

fn seed() -> Seeded {
    let root = private_root();
    let cas = root.path().join("cas");
    seed_store(root, &cas)
}

fn seed_store(root: tempfile::TempDir, cas: &Path) -> Seeded {
    let cas = mount_and_reconcile(cas).unwrap();
    let mut store = cas.store().lock().unwrap();
    let mut paths = Vec::new();
    let mut orphan_key = String::new();
    for (index, bytes) in [
        b"collect these raw bytes".as_slice(),
        b"retain pinned raw bytes",
    ]
    .into_iter()
    .enumerate()
    {
        let object = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        put_if_absent(
            cas.layout(),
            &mut *store,
            &object,
            &mut &bytes[..],
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        paths.push(
            cas.layout()
                .published_path(&object, RAW_PROFILE_V1, &object),
        );
        if index == 0 {
            orphan_key = digest_key(&object);
        } else {
            store
                .create_pin(
                    71,
                    &object,
                    "coordinator",
                    "action-publication",
                    None,
                    None,
                    true,
                    "fixture retained root",
                )
                .unwrap();
        }
    }
    drop(store);
    drop(cas);
    Seeded {
        root,
        orphan: paths[0].clone(),
        pinned: paths[1].clone(),
        orphan_key,
    }
}

fn boot(root: &Path, reclaim: &str) -> Output {
    // Files hold logs so a full stdout pipe cannot deadlock this regression.
    // Bound the outer process too: shutdown regressions must fail, not hang CI.
    let stdout = root.join(format!("gc-{reclaim}-stdout"));
    let stderr = root.join(format!("gc-{reclaim}-stderr"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .args(["--run-for-ms", "4500"])
        .env("RABS_SOCKET_PATH", root.join("edge.sock"))
        .env("RABS_BOOT_MARKER", root.join("boot.marker"))
        .env("RABS_STATE_DIR", root)
        .env("RABS_CONFIG", root.join("no-config.toml"))
        .env("RABS_LIVE_DEPENDENCY", "0")
        .env("RABS_GC_RECLAIM", reclaim)
        .env("RABS_GC_INTERVAL_SECS", "1")
        .env("RABS_GC_GRACE_SECS", "1")
        .env("RABS_GC_MAX_LOCATIONS", "1")
        .env("RABS_QUOTA_BYTES", "10")
        .env_remove("RABS_LAB_COORD_DOWN")
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout).unwrap())
        .stderr(fs::File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            // This is the exact child created by this test, not a PID search.
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "janitor daemon did not stop; stderr: {}",
                fs::read_to_string(&stderr).unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: fs::read(stdout).unwrap(),
        stderr: fs::read(stderr).unwrap(),
    }
}

fn events(output: &Output) -> Vec<Value> {
    assert!(
        output.status.success(),
        "daemon failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

#[test]
fn running_daemon_reclaims_after_grace_preserves_pins_and_repeats_without_double_accounting() {
    let fixture = seed();
    let output = boot(fixture.root.path(), "1");
    let records = events(&output);
    let sweeps: Vec<_> = records
        .iter()
        .filter(|row| row["kind"] == "janitor-physical-gc")
        .collect();
    assert!(sweeps.len() >= 3, "periodic sweeps missing: {records:?}");
    assert!(
        sweeps
            .iter()
            .any(|row| row["observed"] == 1 && row["unlinked_files"] == 0),
        "no separate mark/grace observation: {records:?}"
    );
    assert_eq!(
        sweeps
            .iter()
            .map(|row| row["unlinked_files"].as_u64().unwrap())
            .sum::<u64>(),
        1
    );
    assert_eq!(
        sweeps
            .iter()
            .map(|row| row["unlinked_bytes"].as_u64().unwrap())
            .sum::<u64>(),
        b"collect these raw bytes".len() as u64
    );
    assert!(
        !fixture.orphan.exists(),
        "metadata-only GC left the physical payload behind"
    );
    assert_eq!(
        fs::read(&fixture.pinned).unwrap(),
        b"retain pinned raw bytes"
    );
    assert!(
        records
            .iter()
            .filter(|row| row["kind"] == "janitor-store-usage")
            .count()
            >= 3
    );
    // Child shutdown joins maintenance and releases the real mount. Verify
    // retained metadata directly, not from a log's claimed reclaimed count.
    let reopened = mount_and_reconcile(&fixture.root.path().join("cas")).unwrap();
    assert!(!reopened.serving_refused);
    let mut store = reopened.store().lock().unwrap();
    let rows = store
        .query(
            "SELECT store_path FROM object_locations WHERE object_key = ?1",
            &[rabs_cas::metadata_store::SqlValue::Text(fixture.orphan_key)],
        )
        .unwrap();
    assert!(rows.is_empty());
    assert_eq!(store.gc_snapshot(999).unwrap().pinned_roots.len(), 1);
}

#[test]
fn recurring_accounting_and_quota_breach_never_enable_physical_deletion_implicitly() {
    let fixture = seed();
    let output = boot(fixture.root.path(), "0");
    let records = events(&output);
    assert!(records.iter().any(|row| row["kind"] == "janitor-gc-sweep"));
    assert!(
        records
            .iter()
            .filter(|row| row["kind"] == "janitor-store-usage")
            .count()
            >= 3
    );
    assert!(
        records
            .iter()
            .any(|row| row["kind"] == "janitor-quota-exceeded")
    );
    assert!(
        !records
            .iter()
            .any(|row| row["kind"] == "janitor-physical-gc")
    );
    assert_eq!(
        fs::read(&fixture.orphan).unwrap(),
        b"collect these raw bytes"
    );
    assert_eq!(
        fs::read(&fixture.pinned).unwrap(),
        b"retain pinned raw bytes"
    );
    assert!(mount_and_reconcile(&fixture.root.path().join("cas")).is_ok());
}

/// A canonical compile service in its own folder, with a one second scrub
/// interval. Its output goes to files, so no pipe can fill up.
#[cfg(target_os = "linux")]
struct Service {
    child: std::process::Child,
    stdout: PathBuf,
    stderr: PathBuf,
}

#[cfg(target_os = "linux")]
impl Service {
    fn start(root: &Path, scrub_objects: &str) -> Self {
        Self::start_with(root, scrub_objects, &[])
    }

    fn start_with(root: &Path, scrub_objects: &str, settings: &[(&str, &str)]) -> Self {
        let profile = root.join("service.json");
        fs::write(
            &profile,
            serde_json::json!({
                "version": "canonical-compile-service-v1",
                "state_root": root,
                "socket": root.join("service.sock"),
                "max_roots": 1,
                "jobs_per_root": 1,
            })
            .to_string(),
        )
        .unwrap();
        let (stdout, stderr) = (root.join("service-stdout"), root.join("service-stderr"));
        let child = Command::new(env!("CARGO_BIN_EXE_rabsd"))
            .arg("--canonical-compile-service")
            .arg(&profile)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RABS_CONFIG", root.join("no-config.toml"))
            .env("RABS_SCRUB_INTERVAL_SECS", "1")
            .env("RABS_GC_INTERVAL_SECS", "1")
            .env("RABS_SCRUB_MAX_OBJECTS", scrub_objects)
            .envs(settings.iter().copied())
            .stdin(Stdio::null())
            .stdout(fs::File::create(&stdout).unwrap())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        Self {
            child,
            stdout,
            stderr,
        }
    }

    fn events(&self, kind: &str) -> Vec<Value> {
        fs::read_to_string(&self.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|row| row["kind"] == kind)
            .collect()
    }

    fn scrubs(&self) -> Vec<Value> {
        self.events("janitor-cas-scrub")
    }

    fn stop(mut self) {
        let pid = i32::try_from(self.child.id()).unwrap();
        let pid = rustix::process::Pid::from_raw(pid).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        self.wait_until("the shutdown", |service| {
            service.child.try_wait().unwrap().is_some()
        });
        assert!(self.child.wait().unwrap().success());
    }

    fn wait_until(&mut self, what: &str, done: impl Fn(&mut Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done(self) {
            assert!(
                Instant::now() < deadline,
                "{what} never happened: {:?}\n{}",
                self.scrubs(),
                fs::read_to_string(&self.stderr).unwrap()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Service {
    fn drop(&mut self) {
        // This is the exact child this test created. It has usually exited.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_running_compile_service_finds_damage_in_its_own_store() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let root = private_root();
    let state = root.path().join("canonical-compile-v1");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let fixture = seed_store(root, &state.join("cas"));
    // Same size, one changed byte, and no healthy copy to repair it from.
    let mut bytes = fs::read(&fixture.pinned).unwrap();
    bytes[0] ^= 1;
    fs::set_permissions(&fixture.pinned, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&fixture.pinned, &bytes).unwrap();

    let mut service = Service::start(fixture.root.path(), "16");
    service.wait_until("a completed scrub", |service| {
        assert!(service.child.try_wait().unwrap().is_none());
        service
            .scrubs()
            .iter()
            .any(|row| row["state"] == "completed")
    });
    let scrubs = service.scrubs();
    let first = scrubs.iter().find(|row| row["state"] == "completed");
    assert_eq!(first.unwrap()["scanned_locations"], 2, "{scrubs:?}");
    assert_eq!(first.unwrap()["quarantined_locations"], 1, "{scrubs:?}");
    assert_eq!(first.unwrap()["repaired_locations"], 0, "{scrubs:?}");

    service.stop();

    let reopened = mount_and_reconcile(&state.join("cas")).unwrap();
    let mut store = reopened.store().lock().unwrap();
    let held = store
        .query(
            "SELECT subject FROM quarantines WHERE scope = 'location'",
            &[],
        )
        .unwrap();
    assert_eq!(
        held,
        [[rabs_cas::metadata_store::SqlValue::Text(
            fixture.pinned.to_str().unwrap().into()
        )]]
    );
    assert_eq!(fs::read(&fixture.pinned).unwrap(), bytes);
    assert!(fixture.orphan.exists());
}

/// The owner of the index backs it up while it runs, says so when it cannot,
/// goes on when it can again, and keeps its rhythm across a restart.
#[cfg(target_os = "linux")]
#[test]
fn a_running_compile_service_backs_up_its_index_and_recovers_from_a_blocked_directory() {
    use rabs_cas::metadata_backup::{
        create_backup_directory, last_failure, list_backups, verify_backup,
    };
    use std::os::unix::fs::DirBuilderExt;

    const DONE: &str = "janitor-metadata-backup";
    const FAILED: &str = "janitor-metadata-backup-failed";
    let root = private_root();
    let state = root.path().join("canonical-compile-v1");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let fixture = seed_store(root, &state.join("cas"));
    let backups = fixture.root.path().join("backups");
    let directory = backups.to_str().unwrap();
    let every_second = [
        ("RABS_BACKUP_DIR", directory),
        ("RABS_BACKUP_INTERVAL_SECS", "1"),
        ("RABS_BACKUP_KEEP", "2"),
    ];
    // Without the directory, for example because its disk is not mounted, the
    // service reports that, creates nothing and tries again.
    let mut service = Service::start_with(fixture.root.path(), "16", &every_second);
    service.wait_until("a reported failure", |service| {
        !service.events(FAILED).is_empty()
    });
    let first = &service.events(FAILED)[0];
    assert_eq!(first["code"], "destination-unusable", "{first}");
    assert!(first["newest_backup_age_seconds"].is_null(), "{first}");
    assert!(!backups.exists());
    create_backup_directory(&state.join("cas"), &backups).unwrap();
    service.wait_until("a third backup", |service| service.events(DONE).len() >= 3);
    assert_eq!(service.events(DONE)[0]["problems"], 0);

    // Another run holds the directory. Nothing is lost and it is reported.
    let held = fs::File::open(&backups).unwrap();
    held.lock().unwrap();
    let failures = service.events(FAILED).len();
    service.wait_until("two reported failures", |service| {
        service.events(FAILED).len() >= failures + 2
    });
    let failed = service.events(FAILED);
    let last = failed.last().unwrap();
    assert_eq!(last["code"], "destination-unusable", "{last}");
    assert!(last["newest_backup_age_seconds"].is_u64(), "{last}");
    assert!(last["failures"].as_u64().unwrap() >= 2, "{last}");
    let before = service.events(DONE).len();
    let generations = list_backups(&backups).unwrap();
    assert!(generations.iter().all(|entry| entry.manifest.is_ok()));
    drop(held);
    service.wait_until("a backup after the failures", |service| {
        service.events(DONE).len() > before
    });
    service.stop();

    let kept = list_backups(&backups).unwrap();
    assert_eq!(kept.len(), 2, "{kept:?}");
    for entry in &kept {
        let manifest = verify_backup(&backups, Some(entry.generation), &|| false).unwrap();
        assert_eq!(manifest.facts.objects, 2);
        assert_eq!(manifest.facts.live_pins, 1);
        assert!(manifest.facts.authority_term > 0);
    }
    assert_eq!(last_failure(&backups).unwrap(), None);

    // A restart with an hourly rhythm has a recent backup and makes no other.
    let hourly = [
        ("RABS_BACKUP_DIR", directory),
        ("RABS_BACKUP_INTERVAL_SECS", "3600"),
    ];
    let mut service = Service::start_with(fixture.root.path(), "16", &hourly);
    service.wait_until("three usage reports", |service| {
        service.events("janitor-store-usage").len() >= 3
    });
    assert!(service.events(DONE).is_empty());
    assert!(service.events(FAILED).is_empty());
    service.stop();
    assert_eq!(list_backups(&backups).unwrap(), kept);
}

#[cfg(target_os = "linux")]
#[test]
fn a_compile_service_refuses_unusable_maintenance_settings_before_it_listens() {
    let root = private_root();
    let mut service = Service::start_with(
        root.path(),
        "16",
        &[("RABS_BACKUP_DIR", "relative/backups")],
    );
    service.wait_until("the refusal", |service| {
        service.child.try_wait().unwrap().is_some()
    });
    assert_eq!(service.child.wait().unwrap().code(), Some(2));
    let stderr = fs::read_to_string(&service.stderr).unwrap();
    assert!(stderr.contains("RABS_BACKUP_DIR"), "{stderr}");
    drop(service);

    let root = private_root();
    let mut service = Service::start(root.path(), "0");
    service.wait_until("the refusal", |service| {
        service.child.try_wait().unwrap().is_some()
    });
    assert_eq!(service.child.wait().unwrap().code(), Some(2));
    let stderr = fs::read_to_string(&service.stderr).unwrap();
    assert!(stderr.contains("RABS_SCRUB_MAX_OBJECTS"), "{stderr}");
    assert!(!stderr.contains("canonical-service-listening"), "{stderr}");
}
