//! Native staging collection, including the exact dispatcher's witness,
//! custody and filesystem regression suite against the real worker binary.

#![cfg(unix)]
#![forbid(unsafe_code)]

#[path = "../../rch/src/cache_gc.rs"]
pub mod dispatcher;

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A build can write inside deps/ while its top directory is old enough for
/// the transfer's shallow age filter. Run the worker's actual CLI on the batch.
#[test]
fn transfer_cache_gc_preserves_active_descendants_through_a_project_alias() {
    let root = tempfile::tempdir().unwrap();
    let physical = root.path().join("physical project");
    let alias = root.path().join("alias");
    let pool = ".rch-target-worker-pool-abc";
    let cache = "rch-cargo-cache-worker";
    let job = ".rch-target-worker-job-1";
    for name in [pool, cache, job] {
        let path = physical.join(name);
        fs::create_dir_all(path.join("deps")).unwrap();
        fs::write(path.join("deps/artifact"), b"current build").unwrap();
        fs::File::open(path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
    }
    std::os::unix::fs::symlink(&physical, &alias).unwrap();
    let run = |args: &[&str], paths: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("collect-idle-caches")
            .args(args)
            .args(paths.iter().map(|name| alias.join(name)))
            .env("TMPDIR", root.path())
            .output()
            .unwrap()
    };
    let caches = run(&["1440"], &[pool, cache]);
    let sibling = run(&["--per-job", "60"], &[job]);
    for output in [&caches, &sibling] {
        assert!(output.status.success(), "{output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("RCH_GC_GATES "));
    }
    for (result, name, trigger) in [
        (&caches, pool, "pooled-ttl"),
        (&caches, cache, "cache-ttl"),
        (&sibling, job, "ttl"),
    ] {
        let stdout = String::from_utf8_lossy(&result.stdout);
        let path = physical.join(name).canonicalize().unwrap();
        assert!(
            stdout.contains(&format!("RCH_GC_SKIP {trigger} active {}", path.display())),
            "{stdout}"
        );
        assert_eq!(
            fs::read(path.join("deps/artifact")).unwrap(),
            b"current build"
        );
    }
    assert!(!run(&["1"], &[pool]).status.success());
    assert!(!run(&["1440"], &["src"]).status.success());
    assert!(!run(&["--per-job", "10080"], &[pool]).status.success());
    let link = ".rch-target-worker-pool-link";
    std::os::unix::fs::symlink(physical.join(pool), physical.join(link)).unwrap();
    assert!(!run(&["1440"], &[link]).status.success());
    assert!(physical.join(link).is_symlink());
    assert!(physical.join(pool).join("deps/artifact").is_file());

    let cleanup = |hours: &str, paths: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .args(["cleanup", "--max-age-hours", hours])
            .args(paths.iter().map(|name| alias.join(name)))
            .env("TMPDIR", root.path())
            .output()
            .unwrap()
    };
    let mixed = cleanup("24", &[pool, cache, job]);
    assert!(mixed.status.success(), "{mixed:?}");
    let stdout = String::from_utf8(mixed.stdout).unwrap();
    for (name, trigger) in [(pool, "pooled-ttl"), (cache, "cache-ttl"), (job, "ttl")] {
        let path = physical.join(name).canonicalize().unwrap();
        assert!(
            stdout.contains(&format!("RCH_GC_SKIP {trigger} active {}", path.display())),
            "{stdout}"
        );
        assert_eq!(
            fs::read(path.join("deps/artifact")).unwrap(),
            b"current build"
        );
    }
    assert!(stdout.contains("RCH_WORKER_REAP_METRICS removed=0"));
    for (hours, names) in [
        ("23", vec![job, pool]),
        ("0", vec![job]),
        ("18446744073709551615", vec![job]),
        ("168", vec![pool, link]),
    ] {
        let refused = cleanup(hours, &names);
        assert!(!refused.status.success(), "{refused:?}");
        assert!(
            refused.stdout.is_empty(),
            "batch started before validation: {refused:?}"
        );
    }
}

#[test]
fn scratch_prune_refuses_stamp_aliases_shared_state_and_other_directory_names() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = root.path().join("unrelated");
    let held = fs::File::create(&outside).unwrap();
    held.set_modified(std::time::UNIX_EPOCH).unwrap();
    let real = root.path().join("actual/.rch-tmp");
    fs::create_dir_all(&real).unwrap();
    for kind in [
        "link",
        "hardlink",
        "content",
        "scratch-link",
        "state",
        "marker",
        "wrong",
    ] {
        let project = root.path().join(kind);
        fs::create_dir(&project).unwrap();
        let path = project.join(if kind == "wrong" { "tmp" } else { ".rch-tmp" });
        if kind == "scratch-link" {
            symlink(&real, &path).unwrap();
        } else {
            fs::create_dir(&path).unwrap();
        }
        let stamp = path.join(".rch-prune-stamp");
        match kind {
            "link" => symlink(&outside, &stamp).unwrap(),
            "hardlink" => fs::hard_link(&outside, &stamp).unwrap(),
            "content" => fs::write(&stamp, b"caller").unwrap(),
            "marker" => symlink("missing", project.join(".rch-retention-v1")).unwrap(),
            _ => {}
        }
        let output = Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .args(["prune-scratch", "--"])
            .arg(&path)
            .env(
                "RABS_STATE_DIR",
                if kind == "state" { &project } else { &real },
            )
            .output()
            .unwrap();
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{kind} {output:?}"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_SCRATCH_PRUNE_REFUSED"));
        assert_eq!(
            held.metadata().unwrap().modified().unwrap(),
            std::time::UNIX_EPOCH
        );
        match kind {
            "link" => assert_eq!(fs::read_link(stamp).unwrap(), outside),
            "hardlink" => assert_eq!(
                stamp.metadata().unwrap().ino(),
                held.metadata().unwrap().ino()
            ),
            "content" => assert_eq!(fs::read(stamp).unwrap(), b"caller"),
            _ => assert!(!stamp.exists()),
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn scratch_prune_protects_a_live_descriptor_even_when_lsof_would_miss_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let scratch = root.path().join(".rch-tmp");
    fs::create_dir(&scratch).unwrap();
    let live = scratch.join("active transfer");
    let idle = scratch.join("idle transfer");
    for path in [&live, &idle] {
        fs::write(path, b"still needed").unwrap();
        fs::File::open(path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
    }
    let guard = fs::File::open(&live).unwrap();
    // A partial listing can include the worker's own open directory and
    // still omit the test process's live artifact.
    let lsof = root.path().join("lsof");
    fs::write(
        &lsof,
        b"#!/bin/sh\necho invoked >> \"$HOME/attempts\"\nprintf 'p1\\000\\nn%s\\000\\n' \"$HOME/.rch-tmp\"\n",
    )
    .unwrap();
    fs::set_permissions(&lsof, fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
        .args(["prune-scratch", "--"])
        .arg(&scratch)
        .env("HOME", root.path())
        .env("PATH", root.path())
        .env("RABS_STATE_DIR", root.path().join("state"))
        .output()
        .unwrap();
    assert!(!root.path().join("attempts").exists(), "{output:?}");
    assert!(scratch.join(".rch-prune-stamp").is_file(), "{output:?}");
    assert_eq!(
        live.metadata().unwrap().ino(),
        guard.metadata().unwrap().ino()
    );
    assert_eq!(fs::read(&live).unwrap(), b"still needed");
    if output.status.success() {
        assert!(!idle.exists(), "{output:?}");
    } else {
        // A login without cross-user visibility must retain both entries.
        assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_SCRATCH_PRUNE_REFUSED"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("RCH_CONTROL_CAPTURE_REFUSED"));
        assert_eq!(fs::read(idle).unwrap(), b"still needed");
    }
}

#[test]
fn cleanup_never_infers_disposable_hashes_from_shared_cache_layout() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join(".cache/rch");
    let empty = shared.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let run = |paths: &[&Path]| {
        Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("cleanup")
            .args(paths)
            .env("HOME", root.path())
            .env("XDG_CACHE_HOME", root.path().join(".cache"))
            .output()
            .unwrap()
    };
    let mut inputs = Vec::new();
    for name in [
        "rabs-state/cas",
        "rabs-state/prepared-operations",
        "recovery/abc123",
        "private/.rch-target",
        "project/0123456789abcdef",
    ] {
        let dir = shared.join(name);
        fs::create_dir_all(&dir).unwrap();
        let input = dir.join("evidence");
        fs::write(&input, name).unwrap();
        for path in [&input, &dir] {
            fs::File::open(path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH)
                .unwrap();
        }
        inputs.push((dir, name));
    }
    let bare = run(&[]);
    assert_eq!(bare.status.code(), Some(2), "{bare:?}");
    assert!(String::from_utf8_lossy(&bare.stderr).contains("<PATH>"));
    for (dir, name) in inputs {
        let requested = run(&[&dir]);
        assert!(!requested.status.success(), "{requested:?}");
        assert_eq!(fs::read_to_string(dir.join("evidence")).unwrap(), name);
    }
    assert!(empty.is_dir());
}

struct Fixture {
    root: PathBuf,
    base: PathBuf,
    tree: PathBuf,
    /// Removes the folder. Kept on a worker, the markers in it would hold the
    /// whole mirror for good (bd-q7vsu).
    _guard: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let guard = tempfile::Builder::new()
            .prefix("rch-native-staging-")
            .tempdir()
            .unwrap();
        let root = guard.path().canonicalize().unwrap();
        let base = root.join("base with ' quotes");
        let tree = base.join("project/hash");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("input"), b"retain unless fully authorized").unwrap();
        Self {
            root,
            base,
            tree,
            _guard: guard,
        }
    }

    fn witness(&self) -> String {
        let identity = |path: &std::path::Path| {
            let metadata = fs::symlink_metadata(path).unwrap();
            serde_json::json!({"device":metadata.dev(), "inode":metadata.ino()})
        };
        // Preview binds identities without reading contents. The intentionally
        // false metadata digest must never authorize the apply operation.
        serde_json::json!({
            "canonical_base": self.base,
            "base": identity(&self.base),
            "parent": identity(self.tree.parent().unwrap()),
            "tree": identity(&self.tree),
            "metadata_digest": "0".repeat(64),
        })
        .to_string()
    }

    fn arguments(&self, mode: &str) -> Vec<OsString> {
        vec![
            "--protocol".into(),
            "v1".into(),
            self.tree.as_os_str().to_owned(),
            self.base.as_os_str().to_owned(),
            mode.into(),
            self.witness().into(),
            "0".into(),
            self.tree.as_os_str().to_owned(),
        ]
    }

    fn run(&self, arguments: &[OsString]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("staging-gc")
            .args(arguments)
            .env_clear()
            .env("PATH", "")
            .env("TOKIO_WORKER_THREADS", "0")
            .env("TMPDIR", self.root.join("absent"))
            .env("RCH_LOG_FILE", self.root.join("absent/log"))
            .output()
            .unwrap()
    }

    fn assert_retained(&self) {
        assert_eq!(
            fs::read(self.tree.join("input")).unwrap(),
            b"retain unless fully authorized"
        );
        assert!(!self.root.join("absent").exists());
    }
}

#[test]
fn native_staging_gc_refuses_a_store_with_matching_directory_identities() {
    let mut fixture = Fixture::new();
    fixture.tree = fixture.base.join("rabs-state/cas");
    fs::create_dir_all(&fixture.tree).unwrap();
    fs::write(
        fixture.tree.join("input"),
        b"retain unless fully authorized",
    )
    .unwrap();
    let preview = fixture.run(&fixture.arguments("preview"));
    assert!(preview.status.success(), "{preview:?}");
    assert_eq!(preview.stdout, b"changed\n");
    fixture.assert_retained();
}

#[test]
fn native_preview_needs_no_runtime_interpreter_or_writable_scratch() {
    let fixture = Fixture::new();
    let result = fixture.run(&fixture.arguments("preview"));
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"ready\n");
    assert!(result.stderr.is_empty(), "{result:?}");
    fixture.assert_retained();
}

#[test]
fn native_apply_refuses_unverified_metadata() {
    let fixture = Fixture::new();
    let result = fixture.run(&fixture.arguments("apply"));
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"changed\n");
    fixture.assert_retained();
}

#[test]
fn native_protocol_refuses_unknown_or_ambiguous_inputs() {
    let fixture = Fixture::new();
    for (index, value) in [
        (1, "v2"),
        (4, "delete"),
        (5, "{}"),
        (6, "-1"),
        (6, "+1"),
        (6, "1.5"),
        (6, "340282366920938463463374607431768211456"),
    ] {
        let mut arguments = fixture.arguments("apply");
        arguments[index] = value.into();
        let result = fixture.run(&arguments);
        assert_eq!(result.status.code(), Some(73), "{index}:{value} {result:?}");
        assert_eq!(result.stdout, b"unavailable\n", "{result:?}");
        fixture.assert_retained();
    }
}

#[test]
fn native_preview_refuses_foreign_claim_and_replaced_parent() {
    let fixture = Fixture::new();
    let mut arguments = fixture.arguments("preview");
    arguments[7] = fixture.root.join("foreign/project/hash").into_os_string();
    let result = fixture.run(&arguments);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"changed\n");
    fixture.assert_retained();

    let arguments = fixture.arguments("preview");
    let retained = fixture.root.join("retained-project");
    fs::rename(fixture.tree.parent().unwrap(), &retained).unwrap();
    std::os::unix::fs::symlink(&retained, fixture.tree.parent().unwrap()).unwrap();
    let result = fixture.run(&arguments);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"changed\n");
    fixture.assert_retained();
}

fn force_resync_custody(fixture: &Fixture) -> (PathBuf, PathBuf) {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::fs::PermissionsExt as _;

    let registry = fixture.root.join("claims");
    fs::create_dir_all(&registry).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
    let bytes = format!("{}\n", fixture.tree.parent().unwrap().display());
    let digest: String = Sha256::digest(bytes.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let claim = registry.join(format!(
        "fc-12345678-1234-1234-1234-123456789abc.{digest}.claim"
    ));
    fs::write(&claim, bytes).unwrap();
    fs::set_permissions(&claim, fs::Permissions::from_mode(0o600)).unwrap();
    (registry, claim)
}

fn force_resync_command(fixture: &Fixture, operation: &str, witness: Option<&str>) -> Command {
    let mut command = if operation == "apply" {
        let (registry, claim) = force_resync_custody(fixture);
        let flock = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|directory| directory.join("flock"))
            .find(|path| path.is_file())
            .expect("native custody fixture requires the worker's flock dependency");
        let mut command = Command::new("/bin/sh");
        // Establish the real inherited transaction descriptor, including the
        // permissive lock-file mode produced by a normal fleet umask.
        command
            .args([
                "-c",
                "umask 002; exec 8>\"$1/metadata.lock\" || exit 73; \"$2\" -x 8 || exit 73; shift 2; exec \"$@\"",
                "force-resync-fixture",
            ])
            .arg(&registry)
            .arg(flock)
            .arg(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("force-resync")
            .arg(operation)
            .arg(fixture.tree.parent().unwrap())
            .arg(witness.expect("apply witness"))
            .arg(registry)
            .arg(claim);
        command
    } else {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rch-wkr"));
        command
            .arg("force-resync")
            .arg(operation)
            .arg(fixture.tree.parent().unwrap());
        command
    };
    command
        .current_dir(&fixture.base)
        .env_clear()
        .env("PATH", "")
        .env("TOKIO_WORKER_THREADS", "0")
        .env("TMPDIR", fixture.root.join("absent"))
        .env("RCH_LOG_FILE", fixture.root.join("absent/log"));
    command
}

fn force_resync_witness(fixture: &Fixture) -> String {
    let result = force_resync_command(fixture, "inspect", None)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

#[test]
fn force_resync_owns_native_deletion_without_spawning_an_unlabelled_rm() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let fixture = Fixture::new();
    let outside = fixture.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), b"outside cache").unwrap();
    symlink(&outside, fixture.tree.join("nested-link")).unwrap();
    let tools = fixture.root.join("tools");
    fs::create_dir(&tools).unwrap();
    let poison = tools.join("rm");
    fs::write(
        &poison,
        "#!/bin/sh\nprintf invoked > \"$RCH_TEST_RM_MARKER\"\nexit 74\n",
    )
    .unwrap();
    fs::set_permissions(&poison, fs::Permissions::from_mode(0o700)).unwrap();
    let marker = fixture.root.join("rm-invoked");
    let witness = force_resync_witness(&fixture);
    let mut command = force_resync_command(&fixture, "apply", Some(&witness));
    command
        .env("PATH", &tools)
        .env("RCH_TEST_RM_MARKER", &marker);
    // The native process retains this ordinary argv field until its own
    // descriptor-relative deletion has completed; it never execs a child rm.
    assert!(
        command
            .get_args()
            .any(|argument| argument == fixture.tree.parent().unwrap().as_os_str())
    );
    let result = command.output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"removed\n");
    assert!(!fixture.tree.parent().unwrap().exists());
    assert_eq!(
        fs::read(outside.join("sentinel")).unwrap(),
        b"outside cache"
    );
    assert!(!marker.exists());
    assert!(!fixture.root.join("absent").exists());
    assert_eq!(
        fs::metadata(fixture.root.join("claims/metadata.lock"))
            .unwrap()
            .mode()
            & 0o777,
        0o664
    );
}

#[test]
fn force_resync_requires_inherited_lock_and_exact_active_claim() {
    for failure in ["missing-fd", "foreign-fd", "changed-claim"] {
        let fixture = Fixture::new();
        let witness = force_resync_witness(&fixture);
        let (registry, claim) = force_resync_custody(&fixture);
        let mut command = if failure == "changed-claim" {
            let command = force_resync_command(&fixture, "apply", Some(&witness));
            fs::write(&claim, b"/another/source\n").unwrap();
            command
        } else {
            fs::write(registry.join("metadata.lock"), b"").unwrap();
            let script = if failure == "missing-fd" {
                "exec 8>&-; shift; exec \"$@\""
            } else {
                "exec 8>\"$1\"; shift; exec \"$@\""
            };
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", script, "force-resync-custody"])
                .arg(fixture.root.join("foreign.lock"))
                .arg(env!("CARGO_BIN_EXE_rch-wkr"))
                .arg("force-resync")
                .arg("apply")
                .arg(fixture.tree.parent().unwrap())
                .arg(&witness)
                .arg(&registry)
                .arg(&claim)
                .current_dir(&fixture.base)
                .env_clear()
                .env("PATH", "")
                .env("TOKIO_WORKER_THREADS", "0");
            command
        };
        let result = command.output().unwrap();
        assert_eq!(result.status.code(), Some(73), "{failure}: {result:?}");
        assert!(result.stdout.is_empty(), "{failure}: {result:?}");
        fixture.assert_retained();
    }
}

/// A tmpfs stands for a loop image a test left mounted in the mirror
/// (bd-lpmnt). Force-resync removes nothing from the tree until it is
/// unmounted, then removes all of it.
#[cfg(target_os = "linux")]
#[test]
fn force_resync_keeps_a_tree_with_a_mounted_filesystem() {
    use rch_common::testing::{TestMount, in_private_mounts};

    if !in_private_mounts(concat!(
        module_path!(),
        "::force_resync_keeps_a_tree_with_a_mounted_filesystem"
    )) {
        return;
    }
    let fixture = Fixture::new();
    let point = fixture.tree.join("mnt");
    fs::create_dir(&point).unwrap();
    let guard = TestMount::tmpfs(&point);
    fs::write(point.join("held"), b"inside the mount").unwrap();
    let witness = force_resync_witness(&fixture);

    let refused = force_resync_command(&fixture, "apply", Some(&witness))
        .output()
        .unwrap();
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(fs::read(point.join("held")).unwrap(), b"inside the mount");
    fixture.assert_retained();

    drop(guard);
    let removed = force_resync_command(&fixture, "apply", Some(&witness))
        .output()
        .unwrap();
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(removed.stdout, b"removed\n");
    assert!(!fixture.tree.parent().unwrap().exists());
}

#[test]
fn force_resync_rejects_changed_or_malformed_native_witnesses() {
    let fixture = Fixture::new();
    let original = force_resync_witness(&fixture);
    for field in ["base", "tree"] {
        let mut witness: serde_json::Value = serde_json::from_str(&original).unwrap();
        witness[field]["inode"] = serde_json::json!(0);
        let result = force_resync_command(&fixture, "apply", Some(&witness.to_string()))
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(73), "{field}: {result:?}");
        assert!(result.stdout.is_empty(), "{result:?}");
        fixture.assert_retained();
    }
    for witness in ["{}".to_owned(), "x".repeat(16 * 1024 + 1)] {
        let result = force_resync_command(&fixture, "apply", Some(&witness))
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(73), "{result:?}");
        assert!(result.stdout.is_empty(), "{result:?}");
        fixture.assert_retained();
    }
}

#[test]
fn force_resync_preserves_replaced_base_and_original_tree() {
    let fixture = Fixture::new();
    let witness = force_resync_witness(&fixture);
    let retained = fixture.root.join("retained-base");
    fs::rename(&fixture.base, &retained).unwrap();
    fs::create_dir_all(&fixture.tree).unwrap();
    fs::write(fixture.tree.join("input"), b"replacement cache").unwrap();
    let result = force_resync_command(&fixture, "apply", Some(&witness))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(73), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    assert_eq!(
        fs::read(fixture.tree.join("input")).unwrap(),
        b"replacement cache"
    );
    assert_eq!(
        fs::read(retained.join("project/hash/input")).unwrap(),
        b"retain unless fully authorized"
    );
}

#[test]
fn force_resync_preserves_replaced_target_and_refuses_a_symlink_leaf() {
    for substitute_symlink in [false, true] {
        let fixture = Fixture::new();
        let witness = force_resync_witness(&fixture);
        let candidate = fixture.tree.parent().unwrap();
        let retained = fixture.root.join("retained-project");
        fs::rename(candidate, &retained).unwrap();
        if substitute_symlink {
            std::os::unix::fs::symlink(&retained, candidate).unwrap();
        } else {
            fs::create_dir_all(&fixture.tree).unwrap();
            fs::write(fixture.tree.join("input"), b"replacement cache").unwrap();
        }
        let result = force_resync_command(&fixture, "apply", Some(&witness))
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(73), "{result:?}");
        assert!(result.stdout.is_empty(), "{result:?}");
        assert_eq!(
            fs::read(retained.join("hash/input")).unwrap(),
            b"retain unless fully authorized"
        );
        assert!(candidate.exists());
        if substitute_symlink {
            let inspected = force_resync_command(&fixture, "inspect", None)
                .output()
                .unwrap();
            assert_eq!(inspected.status.code(), Some(73), "{inspected:?}");
        } else {
            assert_eq!(
                fs::read(fixture.tree.join("input")).unwrap(),
                b"replacement cache"
            );
        }
    }
}

fn invalidation_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;

    let temporary = tempfile::Builder::new()
        .prefix("rch-force-resync-")
        .tempdir()
        .unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let base = root.join("managed ' $HOME α");
    let candidate = base.join("project");
    let registry = root.join("claims");
    fs::create_dir_all(&candidate).unwrap();
    fs::create_dir(&registry).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(candidate.join("output"), b"retain recovery output").unwrap();
    (temporary, base, candidate, registry)
}

fn run_invalidation_fixture(base: &Path, candidate: &Path, registry: &Path) -> Output {
    let script = rch_common::force_resync::remote_invalidation_script(
        candidate,
        base,
        registry.to_str().unwrap(),
    )
    .unwrap();
    Command::new("/bin/sh")
        .args(["-c", &script])
        .env("RCH_WKR_BIN", env!("CARGO_BIN_EXE_rch-wkr"))
        .env_remove("RCH_RECOVERY_RESERVE_FD")
        .env_remove("RCH_LEGACY_SOURCE_CLAIM_REGISTRY")
        .output()
        .unwrap()
}

#[test]
fn invalidation_preserves_active_pending_and_retained_recovery_trees() {
    use sha2::{Digest as _, Sha256};

    for (extension, scope) in [
        ("claim", "exact"),
        ("claim", "ancestor"),
        ("claim", "descendant"),
        ("pending", "exact"),
        ("pending", "descendant"),
    ] {
        let (_temporary, base, candidate, registry) = invalidation_fixture();
        let path = match scope {
            "ancestor" => base.clone(),
            "descendant" => candidate.join("nested"),
            _ => candidate.clone(),
        };
        let bytes = format!("{}\n", path.display());
        let digest: String = Sha256::digest(bytes.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let record = registry.join(format!("aa.{digest}.{extension}"));
        fs::write(&record, &bytes).unwrap();
        let result = run_invalidation_fixture(&base, &candidate, &registry);
        assert_eq!(
            result.status.code(),
            Some(73),
            "{extension}/{scope}: {result:?}"
        );
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("source-or-retention-1"),
            "{result:?}"
        );
        assert_eq!(fs::read(&record).unwrap(), bytes.as_bytes());
        assert_eq!(
            fs::read(candidate.join("output")).unwrap(),
            b"retain recovery output"
        );
        assert!(!String::from_utf8_lossy(&result.stdout).contains("RCH_SYNC_INVALIDATED"));
    }
    for marker in [".rch-retention-v1", ".sbh-protect"] {
        let (_temporary, base, candidate, registry) = invalidation_fixture();
        let marker = base.join(marker);
        fs::write(&marker, b"retain").unwrap();
        let result = run_invalidation_fixture(&base, &candidate, &registry);
        assert_eq!(result.status.code(), Some(73), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("source-or-retention-3"),
            "{result:?}"
        );
        assert_eq!(fs::read(&marker).unwrap(), b"retain");
        assert_eq!(
            fs::read(candidate.join("output")).unwrap(),
            b"retain recovery output"
        );
    }
}

#[test]
fn invalidation_refuses_symlinked_base_or_leaf_without_following_it() {
    for substitute_base in [false, true] {
        let (temporary, base, candidate, registry) = invalidation_fixture();
        let original = if substitute_base { &base } else { &candidate };
        let retained = temporary.path().join("retained-original");
        fs::rename(original, &retained).unwrap();
        std::os::unix::fs::symlink(&retained, original).unwrap();
        let result = run_invalidation_fixture(&base, &candidate, &registry);
        assert_eq!(result.status.code(), Some(73), "{result:?}");
        assert!(fs::symlink_metadata(original).unwrap().is_symlink());
        assert_eq!(
            fs::read(candidate.join("output")).unwrap(),
            b"retain recovery output"
        );
        assert!(!String::from_utf8_lossy(&result.stdout).contains("RCH_SYNC_INVALIDATED"));
    }
}

#[test]
fn invalidation_absence_is_not_a_confirmed_removal() {
    let (_temporary, base, _candidate, registry) = invalidation_fixture();
    let absent = base.join("missing-project");
    let result = run_invalidation_fixture(&base, &absent, &registry);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"RCH_SYNC_INVALIDATED absent\n");
    assert_eq!(fs::read_dir(&registry).unwrap().count(), 0);
}

/// Put an entry that nothing has changed since 1970 into a scratch folder.
fn idle_entry(scratch: &Path, name: &str, file: &str) {
    let path = scratch.join(name).join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, vec![1_u8; 8192]).unwrap();
    for old in path.ancestors().take_while(|old| *old != scratch) {
        fs::File::open(old)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
    }
}

/// bd-igg12: what a test left mounted in its folder does not belong to the
/// folder, although a bind mount can have the same device number.
#[cfg(target_os = "linux")]
#[test]
fn native_cleaners_never_enter_what_is_mounted_in_a_folder() {
    use rch_common::stale_target_reap::{ScratchFolder, parse_scratch_report};
    use rch_common::testing::{TestMount, in_private_mounts};

    if !in_private_mounts(concat!(
        module_path!(),
        "::native_cleaners_never_enter_what_is_mounted_in_a_folder"
    )) {
        return;
    }
    let fixture = Fixture::new();
    idle_entry(&fixture.root, "outside", "artifact");
    let outside = fixture.root.join("outside");
    let foreign = outside.join("artifact");

    let base = fixture.root.join("projects");
    let scratch = base.join("project/.rch-tmp");
    for entry in ["above", "be low", "file", "free"] {
        idle_entry(&scratch, entry, "deep/artifact");
    }
    let mounts = [
        TestMount::bind(&outside, &scratch.join("above")),
        TestMount::bind(&outside, &scratch.join("be low/deep")),
        TestMount::bind(&foreign, &scratch.join("file/deep/artifact")),
    ];
    let scratch_gc = |arguments: &[&str]| -> Vec<ScratchFolder> {
        let output = Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("scratch-gc")
            .args(arguments)
            .arg("--")
            .arg(&base)
            .env("RABS_STATE_DIR", fixture.root.join("state"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        parse_scratch_report(&String::from_utf8(output.stdout).unwrap()).unwrap()
    };
    for (arguments, removed) in [(&[][..], 0), (&["--apply"][..], 1)] {
        let found = scratch_gc(arguments).remove(0);
        assert_eq!((found.status.as_str(), found.entries), ("ok", 4));
        assert_eq!((found.idle, found.removed), (1, removed), "{found:?}");
        assert_eq!(
            found.mounted,
            ["above", "be\\040low/deep", "file/deep/artifact"]
                .map(|point| format!("{}/{point}", scratch.display()))
        );
        assert!(foreign.is_file() && scratch.join("be low/deep").is_dir());
        assert!(scratch.join("file/deep/artifact").is_file());
        assert_eq!(scratch.join("free").exists(), removed == 0);
    }
    drop(mounts);
    let found = scratch_gc(&["--apply"]).remove(0);
    assert_eq!((found.removed, found.mounted.len()), (3, 0), "{found:?}");
    assert!(foreign.is_file());

    // Another project's temp folder that a test left mounted in a mirror, or in
    // place of its own, is not the mirror's. A project on a disk of its own is
    // cleaned as every other.
    let [other, volume] = ["other", "volume"].map(|name| fixture.root.join(name));
    for project in [&other, &volume] {
        idle_entry(&project.join(".rch-tmp"), "free", "artifact");
    }
    let [nested, replaced, own_disk] =
        ["project/nested", "replaced/.rch-tmp", "volume"].map(|name| base.join(name));
    for point in [&nested, &replaced, &own_disk] {
        fs::create_dir_all(point).unwrap();
    }
    let mounts = [
        TestMount::bind(&other, &nested),
        TestMount::bind(&other.join(".rch-tmp"), &replaced),
        TestMount::bind(&volume, &own_disk),
    ];
    let found = scratch_gc(&["--apply"]);
    let folders: Vec<_> = found
        .iter()
        .map(|folder| (folder.path.as_str(), folder.removed, folder.mounted.len()))
        .collect();
    let [project, replaced, volume_scratch] =
        [scratch.clone(), replaced, own_disk.join(".rch-tmp")]
            .map(|path| path.to_str().unwrap().to_string());
    assert_eq!(
        folders,
        [
            (project.as_str(), 0, 0),
            (replaced.as_str(), 0, 1),
            (volume_scratch.as_str(), 1, 0)
        ]
    );
    assert_eq!(found[1].mounted, [replaced]);
    assert!(other.join(".rch-tmp/free/artifact").is_file());
    drop(mounts);

    // The script around this command stops at a mount before. The command
    // itself must not enter one either.
    fs::create_dir(fixture.tree.join("mnt")).unwrap();
    let witness = force_resync_witness(&fixture);
    let mount = TestMount::bind(&outside, &fixture.tree.join("mnt"));
    let resync = || {
        force_resync_command(&fixture, "apply", Some(&witness))
            .output()
            .unwrap()
    };
    let refused = resync();
    assert_eq!(refused.status.code(), Some(73), "{refused:?}");
    assert!(foreign.is_file());
    drop(mount);
    assert_eq!(resync().stdout, b"removed\n");
    assert!(!fixture.tree.exists() && foreign.is_file());

    let (temporary, base, candidate, registry) = invalidation_fixture();
    fs::create_dir(candidate.join("mnt")).unwrap();
    let mount = TestMount::bind(&outside, &candidate.join("mnt"));
    let refused = run_invalidation_fixture(&base, &candidate, &registry);
    assert_eq!(refused.status.code(), Some(73), "{refused:?}");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("/project/mnt (mounted)"), "{stderr}");
    assert!(foreign.is_file() && candidate.join("output").is_file());
    drop(mount);
    drop(temporary);
}

/// The daemon's periodic sweep (bd-8p44a): the same rules as an upload, for
/// every mirror, within its time, the longest unchecked folder first.
#[test]
fn scratch_sweep_is_bounded_hourly_and_starts_with_the_longest_unchecked_folder() {
    use std::time::{Duration, SystemTime};

    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap().join("projects");
    let [a, b, marked] = ["a", "b", "marked"].map(|name| base.join(name).join(".rch-tmp"));
    for scratch in [&a, &b, &marked] {
        idle_entry(scratch, "idle", "deep/artifact");
        fs::write(scratch.join("fresh"), b"in use today").unwrap();
    }
    idle_entry(&a, "clone", ".git/HEAD");
    fs::write(base.join("marked/.sbh-protect"), b"").unwrap();

    let run = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("scratch-gc")
            .args(arguments)
            .arg("--")
            .arg(&base)
            .env("RABS_STATE_DIR", root.path().join("state"))
            .output()
            .unwrap()
    };
    // Every folder in the order of the sweep: its project, status and removals.
    let sweep = |seconds: &str| -> Vec<(String, String, u64)> {
        let output = run(&["--sweep-secs", seconds]);
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        rch_common::stale_target_reap::parse_scratch_report(&stdout)
            .unwrap()
            .into_iter()
            .map(|folder| {
                let project = Path::new(&folder.path).parent().unwrap();
                let project = project.file_name().unwrap().to_str().unwrap();
                (project.to_string(), folder.status, folder.removed)
            })
            .collect()
    };
    let row =
        |project: &str, status: &str, removed| (project.to_string(), status.to_string(), removed);
    let kept = || {
        for path in [
            a.join("fresh"),
            a.join("clone/.git/HEAD"),
            b.join("fresh"),
            marked.join("idle/deep/artifact"),
        ] {
            assert!(path.is_file(), "{} must stay", path.display());
        }
    };

    // Without time it reports every folder and touches none.
    assert_eq!(
        sweep("0"),
        [
            row("a", "later", 0),
            row("b", "later", 0),
            row("marked", "protected", 0)
        ]
    );
    assert!(!a.join(".rch-prune-stamp").exists());
    assert!(a.join("idle").exists() && b.join("idle").exists());

    let swept = sweep("600");
    kept();
    // As in the operator's removal: this login cannot see all open files.
    if swept.iter().any(|(_, status, _)| status == "refused") {
        assert_eq!(std::env::consts::OS, "linux", "{swept:?}");
        assert!(!Path::new("/usr/local/libexec/rch/gc-proc-references-v1").exists());
        assert!(a.join("idle").exists() && b.join("idle").exists());
        return;
    }
    assert_eq!(
        swept,
        [
            row("a", "ok", 1),
            row("b", "ok", 1),
            row("marked", "protected", 0)
        ]
    );
    assert!(!a.join("idle").exists() && !b.join("idle").exists());

    // Within the hour nothing is checked again. After it, `b` waited longest.
    for scratch in [&a, &b] {
        idle_entry(scratch, "idle", "deep/artifact");
    }
    let mut again = sweep("600");
    again.sort();
    assert_eq!(
        again,
        [
            row("a", "recent", 0),
            row("b", "recent", 0),
            row("marked", "protected", 0)
        ]
    );
    assert!(a.join("idle").exists() && b.join("idle").exists());
    for (scratch, hours) in [(&a, 2), (&b, 3)] {
        fs::File::open(scratch.join(".rch-prune-stamp"))
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(hours * 3600))
            .unwrap();
    }
    assert_eq!(
        sweep("600"),
        [
            row("marked", "protected", 0),
            row("b", "ok", 1),
            row("a", "ok", 1)
        ]
    );
    kept();
    assert_eq!(
        run(&["--apply", "--sweep-secs", "1"]).status.code(),
        Some(2)
    );
}

/// `rch gc --scratch` (bd-1qs3l): a preview changes nothing at all, and an
/// explicit removal takes only entries that pass every scratch rule.
#[test]
fn scratch_gc_previews_first_and_removes_only_idle_unprotected_entries() {
    use rch_common::stale_target_reap::{ScratchFolder, parse_scratch_report};

    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap().join("projects");
    let plain = base.join("plain/.rch-tmp");
    let nested = base.join(".worktrees/inner/.rch-tmp");
    let marked = base.join("marked/.rch-tmp");
    for scratch in [&plain, &nested, &marked] {
        idle_entry(scratch, "idle", "deep/artifact");
        fs::write(scratch.join("fresh"), b"in use today").unwrap();
    }
    idle_entry(&plain, "clone", ".git/HEAD");
    idle_entry(&plain, "rch-cargo-cache-worker", "registry/crate");
    fs::write(base.join("marked/.sbh-protect"), b"").unwrap();

    let run = |arguments: &[&str]| -> Vec<ScratchFolder> {
        let output = Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("scratch-gc")
            .args(arguments)
            .arg("--")
            .arg(&base)
            .env("RABS_STATE_DIR", root.path().join("state"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        parse_scratch_report(&String::from_utf8(output.stdout).unwrap()).unwrap()
    };
    let kept = || {
        for path in [
            plain.join("fresh"),
            plain.join("clone/.git/HEAD"),
            plain.join("rch-cargo-cache-worker/registry/crate"),
            nested.join("fresh"),
            marked.join("fresh"),
            marked.join("idle/deep/artifact"),
        ] {
            assert!(path.is_file(), "{} must stay", path.display());
        }
        assert!(!marked.join(".rch-prune-stamp").exists());
    };

    let preview = run(&[]);
    let of = |folders: &[ScratchFolder], scratch: &Path| {
        folders
            .iter()
            .find(|folder| Path::new(&folder.path) == scratch)
            .unwrap_or_else(|| panic!("{} is missing: {folders:?}", scratch.display()))
            .clone()
    };
    assert_eq!(preview.len(), 3, "{preview:?}");
    kept();
    for scratch in [&plain, &nested] {
        assert!(scratch.join("idle/deep/artifact").is_file());
        assert!(!scratch.join(".rch-prune-stamp").exists());
    }
    assert_eq!(of(&preview, &marked).status, "protected");
    assert_eq!(of(&preview, &marked).entries, 0);

    // Without the census helper a non-root Linux login cannot rule out other
    // users' open files, so nothing may count as idle.
    if of(&preview, &plain).status == "refused" {
        assert_eq!(std::env::consts::OS, "linux", "{preview:?}");
        assert!(!Path::new("/usr/local/libexec/rch/gc-proc-references-v1").exists());
        assert!(run(&["--apply"]).iter().all(|folder| folder.removed == 0));
        assert!(plain.join("idle/deep/artifact").is_file());
        kept();
        return;
    }
    let found = of(&preview, &plain);
    assert_eq!((found.status.as_str(), found.entries), ("ok", 3));
    assert_eq!((found.idle, found.removed, found.removed_kb), (1, 0, 0));
    assert!(found.idle_kb >= 8, "{found:?}");

    // An operator's removal does not wait for the hourly upload stamp.
    for _ in 0..2 {
        let applied = run(&["--apply"]);
        for scratch in [&plain, &nested] {
            let found = of(&applied, scratch);
            assert_eq!((found.status.as_str(), found.removed), ("ok", 1));
            assert!(!scratch.join("idle").exists());
            assert!(scratch.join(".rch-prune-stamp").is_file());
            idle_entry(scratch, "idle", "deep/artifact");
        }
        assert_eq!(of(&applied, &marked).status, "protected");
        kept();
    }
}
