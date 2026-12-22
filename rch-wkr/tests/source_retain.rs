//! Run the actual native source-retirement command against real directories.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::process::{Command, Output, Stdio};

const IDENTITY: &str = "1234567890abcdef1234567890abcdef";

fn retain_command(source: &Path, retained: &Path, identity: &str, allow_absent: bool) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rch-wkr"));
    command
        .args(["source-retain", "retain"])
        .arg(source)
        .arg(retained)
        .arg(identity)
        .arg(if allow_absent { "1" } else { "0" })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn assert_refused(output: &Output) {
    assert_eq!(output.status.code(), Some(74), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).starts_with("RCH_SOURCE_RETENTION_REFUSED:"),
        "{output:?}",
    );
}

#[test]
fn capability_reports_real_linux_no_replace_support_without_runtime_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
        .args(["source-retain", "probe"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"rch-wkr source-retain v1\n");
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn worker_moves_exact_source_once_and_retains_its_sealed_identity() {
    let owner = tempfile::tempdir().unwrap();
    let source = owner.path().join("source α ' \" $literal `path`");
    let retained = owner.path().join("retained α ' \" $literal `path`");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("input"), b"\0complete source\xff").unwrap();
    symlink("input", source.join("link")).unwrap();
    let inode = std::fs::metadata(&source).unwrap().ino();
    for _ in 0..2 {
        let output = retain_command(&source, &retained, IDENTITY, false)
            .env("PATH", owner.path().join("no-tools"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"RCH_SOURCE_RETAINED\n");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert!(!source.exists());
        assert_eq!(std::fs::metadata(&retained).unwrap().ino(), inode);
        assert_eq!(
            std::fs::read(retained.join("input")).unwrap(),
            b"\0complete source\xff"
        );
        assert_eq!(
            std::fs::read_link(retained.join("link")).unwrap(),
            Path::new("input")
        );
        assert!(retained.join(".rch-retention-v1").is_symlink());
    }
    let output = retain_command(
        &source,
        &retained,
        "abcdef1234567890abcdef1234567890",
        false,
    )
    .output()
    .unwrap();
    assert_refused(&output);
    assert_eq!(std::fs::metadata(retained).unwrap().ino(), inode);
}

#[test]
fn absence_is_explicit_and_symlinks_or_invalid_requests_never_report_completion() {
    let owner = tempfile::tempdir().unwrap();
    let source = owner.path().join("source");
    let retained = owner.path().join("retained");
    assert_refused(
        &retain_command(&source, &retained, IDENTITY, false)
            .output()
            .unwrap(),
    );
    let absent = retain_command(&source, &retained, IDENTITY, true)
        .output()
        .unwrap();
    assert!(absent.status.success(), "{absent:?}");
    assert_eq!(absent.stdout, b"RCH_SOURCE_ABSENT_BEFORE_MATERIALIZATION\n");
    assert!(absent.stderr.is_empty(), "{absent:?}");
    symlink("missing", &source).unwrap();
    assert_refused(
        &retain_command(&source, &retained, IDENTITY, true)
            .output()
            .unwrap(),
    );
    assert_refused(
        &retain_command(&source, &retained, "invalid", true)
            .output()
            .unwrap(),
    );
    assert!(source.is_symlink());
    assert!(!retained.exists());
}

#[test]
fn competing_retirements_never_overwrite_the_winning_tree() {
    let owner = tempfile::tempdir().unwrap();
    let first = owner.path().join("first");
    let second = owner.path().join("second");
    let retained = owner.path().join("retained");
    for (source, bytes) in [
        (&first, b"first".as_slice()),
        (&second, b"second".as_slice()),
    ] {
        std::fs::create_dir(source).unwrap();
        std::fs::write(source.join("input"), bytes).unwrap();
    }
    let first_child = retain_command(&first, &retained, IDENTITY, false)
        .spawn()
        .unwrap();
    let second_child = retain_command(&second, &retained, IDENTITY, false)
        .spawn()
        .unwrap();
    let first_output = first_child.wait_with_output().unwrap();
    let second_output = second_child.wait_with_output().unwrap();
    assert_ne!(
        first_output.status.success(),
        second_output.status.success(),
        "{first_output:?}\n{second_output:?}"
    );
    let (winner, loser, refused) = if first_output.status.success() {
        (b"first".as_slice(), &second, &second_output)
    } else {
        (b"second".as_slice(), &first, &first_output)
    };
    assert_refused(refused);
    assert_eq!(std::fs::read(retained.join("input")).unwrap(), winner);
    assert!(loser.join("input").is_file());
}

/// The automatic retirement pass (bd-psywj) against copies sealed by the real
/// `source-retain`, a private claim registry and this build's own worker.
mod retirement {
    use super::*;
    use rch_common::recovery_reserve::with_worker_binary;
    use rch_common::stale_target_reap::{
        RETAINED_SOURCE_MIN_AGE_MINUTES, RetainedSourceSweep, parse_gc_skips,
        parse_retained_source_sweep, retained_source_retirement_command_with_registry,
    };
    use std::path::PathBuf;
    use std::time::Duration;

    const KEY: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

    struct Fleet {
        _owner: tempfile::TempDir,
        root: PathBuf,
        base: PathBuf,
        registry: PathBuf,
        copies: u32,
    }

    impl Fleet {
        fn new() -> Self {
            let owner = tempfile::tempdir().unwrap();
            let root = owner.path().canonicalize().unwrap();
            let (base, registry) = (root.join("staging/rch"), root.join("claims"));
            for directory in [&base, &registry] {
                std::fs::create_dir_all(directory).unwrap();
            }
            // As production's `umask 077` creates them: the recovery reserve
            // refuses a registry, or a parent of it, that the group can write to.
            for directory in [&root, &registry] {
                let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
                std::fs::set_permissions(directory, private).unwrap();
            }
            Self {
                _owner: owner,
                root,
                base,
                registry,
                copies: 0,
            }
        }

        /// Seal `<base>/<name>` exactly as a finished job does.
        fn retain(&mut self, name: &str) -> PathBuf {
            self.copies += 1;
            let identity = format!("{:032x}", 0xabc0_0000_u32 + self.copies);
            let source = self.base.join(name);
            std::fs::create_dir_all(source.join("src")).unwrap();
            std::fs::write(source.join("src/input"), b"source").unwrap();
            let retained = self.base.join(format!("{name}.retained-{identity}"));
            let output = retain_command(&source, &retained, &identity, false)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            retained
        }

        fn claim(&self, token: &str, path: &Path, extension: &str) {
            use sha2::{Digest as _, Sha256};
            let payload = format!("{}\n", path.display());
            let digest: String = Sha256::digest(&payload)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let record = format!("{token}.{digest}.{extension}");
            std::fs::write(self.registry.join(record), payload).unwrap();
        }

        fn sweep(
            &self,
            min_age_minutes: u64,
            path: Option<&Path>,
        ) -> (RetainedSourceSweep, String) {
            self.sweep_under(min_age_minutes, path, 0)
        }

        /// `io_stall` replaces the host's own reading, so a busy test machine
        /// cannot end a pass early.
        fn sweep_under(
            &self,
            min_age_minutes: u64,
            path: Option<&Path>,
            io_stall: u32,
        ) -> (RetainedSourceSweep, String) {
            let pressure = self.root.join("io-pressure");
            std::fs::write(
                &pressure,
                format!(
                    "some avg10=99.00 avg60=0.00 avg300=0.00 total=1\n\
                     full avg10={io_stall}.40 avg60=0.00 avg300=0.00 total=1\n"
                ),
            )
            .unwrap();
            let command = retained_source_retirement_command_with_registry(
                self.base.to_str().unwrap(),
                self.registry.to_str().unwrap(),
                min_age_minutes,
            )
            .unwrap();
            let command = with_worker_binary(&command, Path::new(env!("CARGO_BIN_EXE_rch-wkr")));
            let mut shell = Command::new("sh");
            shell
                .args(["-c", &command])
                .env("TMPDIR", &self.root)
                .env("RCH_GC_IO_PRESSURE", &pressure);
            if let Some(first) = path {
                let rest = std::env::var("PATH").unwrap();
                shell.env("PATH", format!("{}:{rest}", first.display()));
            }
            let output = shell.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            // The pass reads every process on the host. When it refuses a
            // listing, only stderr says why; a failed test prints it.
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
            let stdout = String::from_utf8(output.stdout).unwrap();
            let sweep = parse_retained_source_sweep(&stdout)
                .unwrap_or_else(|| panic!("no totals: {stdout}"));
            (sweep, stdout)
        }

        /// Every grant this pass published was retired again.
        fn assert_no_grant_left(&self) {
            for entry in std::fs::read_dir(&self.registry).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                assert!(!name.starts_with("fc-"), "leftover grant {name}");
            }
        }
    }

    /// Let real ctimes fall behind a zero-minute limit.
    fn age() {
        std::thread::sleep(Duration::from_secs(2));
    }

    #[test]
    fn removes_every_unused_copy_and_keeps_each_kind_it_must() {
        let mut fleet = Fleet::new();
        let short = &KEY[..16];
        let gone = [
            fleet.retain(&format!("source-content-pair-{KEY}")),
            fleet.retain(&format!("project/paired-{KEY}")),
            fleet.retain(&format!("project/{short}")),
            fleet.retain(&format!("offroot/project/{short}")),
        ];

        let own = fleet.retain(&format!("own/paired-{KEY}"));
        fleet.claim("aa01", &own, "claim");
        let below = fleet.retain(&format!("below/paired-{KEY}"));
        fleet.claim("aa02", &below.join("src"), "pending");
        let above = fleet.retain(&format!("above/paired-{KEY}"));
        fleet.claim("aa03", above.parent().unwrap(), "claim");

        let protected = fleet.retain(&format!("protected/paired-{KEY}"));
        std::fs::write(protected.join("src/.sbh-protect"), b"").unwrap();
        let repository = fleet.retain(&format!("repository/paired-{KEY}"));
        std::fs::create_dir_all(repository.join("src/clone/.git")).unwrap();
        // A second seal below the root still belongs to some other owner.
        let nested = fleet.retain(&format!("nested/paired-{KEY}"));
        symlink("anything", nested.join("src/.rch-retention-v1")).unwrap();
        let sealed = fleet.retain(&format!("foreign/paired-{KEY}"));
        let foreign = fleet
            .base
            .join(format!("foreign/paired-{KEY}.retained-{IDENTITY}"));
        std::fs::rename(sealed, &foreign).unwrap();
        let unsealed = fleet
            .base
            .join(format!("unsealed/paired-{KEY}.retained-{IDENTITY}"));
        std::fs::create_dir_all(&unsealed).unwrap();

        let open = fleet.retain(&format!("open/paired-{KEY}"));
        let _open = std::fs::File::open(open.join("src/input")).unwrap();
        // Mapped only: no descriptor, no cwd, and no path in its arguments.
        let mapped = fleet.retain(&format!("mapped/paired-{KEY}"));
        // A child does the copying: see `rch_common::testing::write_program`.
        let copied = Command::new("cp")
            .arg("/bin/sleep")
            .arg(mapped.join("src/sleep"))
            .status()
            .unwrap();
        assert!(copied.success());
        let mut runner = {
            use std::os::unix::process::CommandExt as _;
            Command::new(mapped.join("src/sleep"))
                .arg0("sleep")
                .arg("60")
                .current_dir("/")
                .stdin(Stdio::null())
                .spawn()
                .unwrap()
        };

        // Neither the name nor the shape of a retained copy.
        let unrelated = fleet.base.join("project/notes.retained-by-hand");
        std::fs::create_dir_all(&unrelated).unwrap();
        let live = fleet.base.join(format!("project/paired-{KEY}"));
        std::fs::create_dir_all(&live).unwrap();

        age();
        let (sweep, stdout) = fleet.sweep(0, None);
        runner.kill().unwrap();
        runner.wait().unwrap();

        for copy in &gone {
            assert!(!copy.exists(), "{} stayed: {stdout}", copy.display());
        }
        let skips = parse_gc_skips(&stdout);
        for (copy, reason) in [
            (&own, "source-ownership"),
            (&below, "source-ownership"),
            (&above, "source-ownership"),
            (&protected, "marker"),
            (&repository, "marker"),
            (&nested, "marker"),
            (&foreign, "marker"),
            (&unsealed, "marker"),
            (&open, "gate"),
            (&mapped, "mapped"),
        ] {
            assert!(copy.is_dir(), "{} was removed: {stdout}", copy.display());
            assert!(
                skips.iter().any(|skip| skip.trigger == "retained-source"
                    && skip.reason == reason
                    && Path::new(&skip.path) == copy),
                "{} was not kept as {reason}: {stdout}",
                copy.display()
            );
        }
        assert!(unrelated.is_dir() && live.is_dir(), "{stdout}");
        assert_eq!(
            (
                sweep.seen,
                sweep.removed,
                sweep.claimed,
                sweep.held,
                sweep.busy
            ),
            (14, 4, 3, 5, 2),
            "{stdout}"
        );
        assert_eq!((sweep.unknown, sweep.failed), (0, 0), "{stdout}");
        assert_eq!(sweep.stopped, "no", "{stdout}");
        fleet.assert_no_grant_left();
    }

    #[test]
    fn a_recent_rename_keeps_a_copy_whose_files_are_old() {
        let mut fleet = Fleet::new();
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        let long_ago = std::time::SystemTime::now() - Duration::from_secs(10 * 24 * 3600);
        std::fs::File::open(&copy)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        let (sweep, stdout) = fleet.sweep(RETAINED_SOURCE_MIN_AGE_MINUTES, None);
        assert!(copy.is_dir(), "{stdout}");
        assert_eq!((sweep.seen, sweep.young), (1, 1), "{stdout}");
    }

    #[test]
    fn a_stalled_disk_ends_the_pass_before_any_removal() {
        let mut fleet = Fleet::new();
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        age();
        let (sweep, stdout) = fleet.sweep_under(0, None, 50);
        assert!(copy.join("src/input").is_file(), "{stdout}");
        assert_eq!(sweep.stopped, "io-pressure", "{stdout}");
        assert_eq!(fleet.sweep_under(0, None, 49).0.removed, 1);
        assert!(!copy.exists());
    }

    #[test]
    fn an_aliased_project_is_never_a_second_way_to_a_copy() {
        let mut fleet = Fleet::new();
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        fleet.claim("aa01", &copy, "claim");
        symlink(copy.parent().unwrap(), fleet.base.join("alias")).unwrap();
        age();
        let (sweep, stdout) = fleet.sweep(0, None);
        assert!(copy.is_dir(), "{stdout}");
        assert_eq!((sweep.unknown, sweep.claimed), (1, 1), "{stdout}");
    }

    #[test]
    fn a_failed_process_listing_keeps_every_copy_and_ends_the_pass() {
        let mut fleet = Fleet::new();
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        let tools = fleet.root.join("tools");
        std::fs::create_dir(&tools).unwrap();
        rch_common::testing::write_program(&tools.join("ps"), "#!/bin/sh\nexit 1\n", 0o755);
        age();
        let (sweep, stdout) = fleet.sweep(0, Some(&tools));
        assert!(copy.join("src/input").is_file(), "{stdout}");
        assert_eq!(sweep.stopped, "no-snapshot", "{stdout}");
        assert_eq!((sweep.removed, sweep.busy), (0, 1), "{stdout}");
        fleet.assert_no_grant_left();
        // The same copy goes once the listing works.
        let (sweep, stdout) = fleet.sweep(0, None);
        assert!(!copy.exists(), "{stdout}");
        assert_eq!(sweep.removed, 1, "{stdout}");
    }
}
