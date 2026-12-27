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
        /// The `rch-wkr` that runs a sweep.
        worker: PathBuf,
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
            // The listing of open files covers every process on the host and is
            // refused when one of them cannot be read. Here other programs do
            // that: a compiler that takes long to exit, or another run of RCH's
            // tests with a newline in a path. None of them can use this private
            // folder, so only a refusal about this process counts.
            let worker = root.join("private-rch-wkr");
            let program = format!(
                "#!/bin/sh\n\
                 if [ \"$*\" = 'control-capture proc-references' ]; then\n\
                 for try in 1 2 3 4 5 6 7 8 9; do\n\
                 if list=$('{0}' \"$@\" 2>\"$0.refused\") ||\n\
                 {{ grep -q '^{1}' \"$0.refused\" && ! grep -q '\"pid\":{2},' \"$0.refused\"; }}; then\n\
                 printf '%s\\n' \"$list\"; exit 0; fi\n\
                 sleep 0.3\n\
                 done; fi\n\
                 exec '{0}' \"$@\"\n",
                env!("CARGO_BIN_EXE_rch-wkr"),
                rch_common::stale_target_reap::GcCensusBlocker::PREFIX,
                std::process::id(),
            );
            rch_common::testing::write_program(&worker, &program, 0o755);
            Self {
                _owner: owner,
                root,
                base,
                registry,
                worker,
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
            let command = with_worker_binary(&command, &self.worker);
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

    /// `rch-wkr source-retain` with `arguments`: its answer without the line end.
    fn ask(arguments: &[&std::ffi::OsStr]) -> Result<String, Output> {
        let output = Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
            .arg("source-retain")
            .args(arguments)
            .output()
            .unwrap();
        if !output.status.success() {
            return Err(output);
        }
        assert!(output.stderr.is_empty(), "{output:?}");
        let answer = String::from_utf8(output.stdout).unwrap();
        Ok(answer.strip_suffix('\n').unwrap().to_owned())
    }

    fn plan(fleet: &Fleet, newer_than_secs: &str) -> String {
        ask(&[
            "share-plan".as_ref(),
            fleet.base.as_os_str(),
            newer_than_secs.as_ref(),
        ])
        .unwrap()
    }

    fn share(copy: &Path, earlier: &Path, limit_secs: &str) -> Result<String, Output> {
        ask(&[
            "share".as_ref(),
            copy.as_os_str(),
            earlier.as_os_str(),
            limit_secs.as_ref(),
        ])
    }

    fn pair(copy: &Path, earlier: &Path) -> String {
        format!("RCH_SOURCE_PAIR {} {}", copy.display(), earlier.display())
    }

    /// The answer of [`share`] without the amount of space, which depends on the
    /// file system.
    fn counts(answer: &str) -> String {
        let words = answer.split(' ').filter(|word| !word.starts_with("kib="));
        words.collect::<Vec<_>>().join(" ")
    }

    /// bd-ojagc: files that agree in path, content, mode and owner become one
    /// file with two names. Everything else stays two files.
    #[test]
    fn copies_share_their_identical_files_and_keep_every_other() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut fleet = Fleet::new();
        let earlier = fleet.retain(&format!("project/paired-{KEY}"));
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        let large = vec![7u8; 300 * 1024];
        let mut large_but_last = large.clone();
        *large_but_last.last_mut().unwrap() = 8;
        // Path, the content in the earlier copy and in the new one, shared or not.
        let files: [(&str, &[u8], &[u8], bool); 10] = [
            ("top", b"same", b"same", true),
            ("src/deep/same", b"same", b"same", true),
            ("src/large", &large, &large, true),
            ("src/large-but-last", &large, &large_but_last, false),
            ("src/same-size", b"aaaa", b"bbbb", false),
            ("src/longer", b"aaaa", b"aaaaa", false),
            ("src/empty", b"", b"", false),
            ("src/mode", b"same", b"same", false),
            // Its change time tells whether the marker came with the source.
            ("src/.sbh-protect", b"same", b"same", false),
            (".rch-tmp/output", b"same", b"same", false),
        ];
        for (path, first, second, _) in files {
            for (root, content) in [(&earlier, first), (&copy, second)] {
                let file = root.join(path);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, content).unwrap();
            }
        }
        std::fs::set_permissions(
            copy.join("src/mode"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        for root in [&earlier, &copy] {
            std::fs::write(root.join("src/linked"), b"two names").unwrap();
            symlink("linked", root.join("src/symlink")).unwrap();
        }
        std::fs::hard_link(copy.join("src/linked"), copy.join("src/second-name")).unwrap();
        std::fs::write(copy.join("src/only-here"), b"new").unwrap();
        let inode = |root: &Path, path: &str| std::fs::metadata(root.join(path)).unwrap().ino();
        let earlier_inodes = files.map(|(path, ..)| inode(&earlier, path));

        assert_eq!(plan(&fleet, "3600"), pair(&copy, &earlier));
        let answer = share(&copy, &earlier, "60").unwrap();
        // The three above and `src/input` of every fixture.
        assert!(
            answer.starts_with("RCH_SOURCE_SHARED files=4 kib="),
            "{answer}"
        );
        assert!(answer.ends_with(" refused=0 complete=yes"), "{answer}");
        assert_eq!(plan(&fleet, "3600"), "", "a compared copy comes up again");

        for ((path, first, second, shared), before) in files.into_iter().zip(earlier_inodes) {
            assert_eq!(std::fs::read(earlier.join(path)).unwrap(), first, "{path}");
            assert_eq!(std::fs::read(copy.join(path)).unwrap(), second, "{path}");
            assert_eq!(inode(&earlier, path), before, "{path}");
            assert_eq!(inode(&copy, path) == before, shared, "{path}");
        }
        let mode = std::fs::metadata(copy.join("src/mode")).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            inode(&copy, "src/linked"),
            inode(&copy, "src/second-name"),
            "the copy's own hard link was split"
        );
        assert_ne!(inode(&copy, "src/linked"), inode(&earlier, "src/linked"));
        assert_eq!(
            std::fs::read_link(copy.join("src/symlink")).unwrap(),
            Path::new("linked")
        );
        assert_eq!(std::fs::read(copy.join("src/only-here")).unwrap(), b"new");
        assert!(!copy.join("src/.rch-share-v1").exists());

        // The earlier copy goes first. The new one keeps all of its files.
        std::fs::remove_dir_all(&earlier).unwrap();
        assert_eq!(std::fs::read(copy.join("src/large")).unwrap(), large);
        assert_eq!(std::fs::read(copy.join("top")).unwrap(), b"same");
    }

    #[test]
    fn a_step_out_of_time_goes_on_where_the_last_one_ended() {
        let mut fleet = Fleet::new();
        let earlier = fleet.retain(&format!("project/paired-{KEY}"));
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        for root in [&earlier, &copy] {
            std::fs::create_dir(root.join("own")).unwrap();
            std::fs::write(root.join("own/file"), b"same").unwrap();
            std::fs::write(root.join("too-large"), vec![7u8; 300 * 1024]).unwrap();
        }
        // Killed between the link and the rename.
        std::fs::hard_link(earlier.join("src/input"), copy.join("src/.rch-share-v1")).unwrap();
        // A file of that name which rch did not make, with a second name of its own.
        std::fs::write(copy.join("own/.rch-share-v1"), b"not a link").unwrap();
        std::fs::hard_link(copy.join("own/.rch-share-v1"), copy.join("own/name")).unwrap();
        // File times advance in steps.
        std::thread::sleep(Duration::from_millis(20));
        let next_project = [
            fleet.retain(&format!("other/paired-{KEY}")),
            fleet.retain(&format!("other/paired-{KEY}")),
        ];
        let first = pair(&copy, &earlier);
        let second = pair(&next_project[1], &next_project[0]);
        assert_eq!(plan(&fleet, "3600"), format!("{first}\n{second}"));

        // Without any time, a step gets past one entry: `own`, `own/file`,
        // `own/name`, `src`, `src/input` and `too-large`.
        for (step, answer) in [
            "files=0 refused=0 complete=no",
            "files=0 refused=1 complete=no",
            "files=0 refused=0 complete=no",
            "files=0 refused=0 complete=no",
            "files=1 refused=0 complete=no",
            // Its first part is equal, and a whole step is over after that.
            "files=0 refused=1 complete=yes",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                counts(&share(&copy, &earlier, "0").unwrap()),
                format!("RCH_SOURCE_SHARED {answer}"),
                "step {step}"
            );
            let planned = if answer.ends_with("yes") {
                second.clone()
            } else {
                // What is not finished no longer goes before the others.
                format!("{second}\n{first}")
            };
            assert_eq!(plan(&fleet, "3600"), planned, "step {step}");
        }
        let inode = |path: std::path::PathBuf| std::fs::metadata(path).unwrap().ino();
        assert_ne!(
            inode(copy.join("too-large")),
            inode(earlier.join("too-large"))
        );
        assert_eq!(
            inode(copy.join("src/input")),
            inode(earlier.join("src/input"))
        );
        assert!(!copy.join("src/.rch-share-v1").exists());
        assert_eq!(
            std::fs::read(copy.join("own/.rch-share-v1")).unwrap(),
            b"not a link"
        );
        assert_ne!(
            inode(copy.join("own/file")),
            inode(earlier.join("own/file"))
        );
        assert_eq!(std::fs::read(copy.join("own/file")).unwrap(), b"same");
    }

    /// Root can read every folder, so only another login is refused here.
    #[test]
    fn a_folder_without_access_costs_only_its_own_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut fleet = Fleet::new();
        let earlier = fleet.retain(&format!("project/paired-{KEY}"));
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        for (root, folder) in [(&earlier, "a"), (&copy, "a"), (&earlier, "b"), (&copy, "b")] {
            std::fs::create_dir(root.join(folder)).unwrap();
            std::fs::write(root.join(folder).join("file"), b"same").unwrap();
        }
        // They can be listed, but nothing in them can be looked at.
        let closed = [copy.join("a"), earlier.join("b")];
        let mode = |mode| {
            for folder in &closed {
                std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        mode(0o444);
        let answer = share(&copy, &earlier, "60");
        mode(0o755);
        let root = std::fs::metadata(&copy).unwrap().uid() == 0;
        let (files, refused) = if root { (3, 0) } else { (1, 2) };
        assert_eq!(
            counts(&answer.unwrap()),
            format!("RCH_SOURCE_SHARED files={files} refused={refused} complete=yes")
        );
    }

    #[test]
    fn only_new_sealed_copies_of_the_same_project_are_paired() {
        let mut fleet = Fleet::new();
        let other_key = KEY.replace('0', "1");
        let in_base = [
            fleet.retain(&format!("source-content-pair-{KEY}")),
            fleet.retain(&format!("source-content-pair-{other_key}")),
            fleet.retain(&format!("source-content-pair-{KEY}")),
        ];
        // Their names do not sort by age, and file times advance in steps.
        let step = || std::thread::sleep(Duration::from_millis(20));
        let first = fleet.retain(&format!("project/paired-{KEY}"));
        step();
        let second = fleet.retain(&format!("project/{}", &KEY[..16]));
        step();
        let third = fleet.retain(&format!("project/paired-{other_key}"));
        let in_project = [first, second, third];
        let off_root = [
            fleet.retain(&format!("offroot/project/paired-{KEY}")),
            fleet.retain(&format!("offroot/project/paired-{KEY}")),
        ];
        fleet.retain(&format!("alone/paired-{KEY}"));
        std::fs::create_dir_all(fleet.base.join("project/notes.retained-by-hand")).unwrap();
        std::fs::create_dir_all(fleet.base.join(format!("project/paired-{KEY}"))).unwrap();

        let planned = plan(&fleet, "3600");
        let mut lines: Vec<&str> = planned.lines().collect();
        lines.sort_unstable();
        let mut expected = [
            pair(&in_base[2], &in_base[0]),
            pair(&in_project[1], &in_project[0]),
            pair(&in_project[2], &in_project[1]),
            pair(&off_root[1], &off_root[0]),
        ];
        expected.sort_unstable();
        assert_eq!(lines, expected);
        age();
        // What sharing does to the top folder does not make a copy new again.
        std::fs::write(in_project[1].join("top"), b"").unwrap();
        assert_eq!(plan(&fleet, "1"), "", "an old copy would stay longer");

        // The seal names the identity of the copy, so another name is refused.
        let renamed = fleet
            .base
            .join(format!("project/paired-{KEY}.retained-{IDENTITY}"));
        std::fs::rename(&in_project[2], &renamed).unwrap();
        for (copy, earlier) in [
            (&renamed, &in_project[0]),
            (&in_project[1], &renamed),
            (&in_project[1], &in_project[1]),
            (&fleet.base.join("alone"), &in_project[0]),
        ] {
            assert_refused(&share(copy, earlier, "60").unwrap_err());
        }
        assert_ne!(
            std::fs::metadata(in_project[1].join("src/input"))
                .unwrap()
                .ino(),
            std::fs::metadata(in_project[0].join("src/input"))
                .unwrap()
                .ino()
        );
    }

    #[test]
    fn a_pass_shares_new_copies_and_counts_shared_space_once() {
        let mut fleet = Fleet::new();
        let large = [7u8; 256 * 1024];
        let mut copies = |project: &str| -> Vec<PathBuf> {
            (0..3)
                .map(|_| {
                    let copy = fleet.retain(&format!("{project}/paired-{KEY}"));
                    std::fs::write(copy.join("src/large"), large).unwrap();
                    copy
                })
                .collect()
        };
        let plain = copies("plain");
        // In each of these, only the copy in the middle is special.
        let claimed = copies("claimed");
        let protected = copies("protected");
        let open = copies("open");
        fleet.claim("aa01", &claimed[1], "claim");
        std::fs::write(protected[1].join("src/.sbh-protect"), b"").unwrap();
        let handle = std::fs::File::open(open[1].join("src/input")).unwrap();
        let inode = |copy: &Path| std::fs::metadata(copy.join("src/large")).unwrap().ino();
        let shares = |copies: &[PathBuf]| {
            (
                inode(&copies[1]) == inode(&copies[0]),
                inode(&copies[2]) == inode(&copies[1]),
            )
        };

        let (sweep, stdout) = fleet.sweep_under(60, None, 50);
        assert_eq!((sweep.seen, sweep.young, sweep.shared), (12, 12, 0));
        assert_eq!(sweep.sharing, "io-pressure", "{stdout}");
        let tools = fleet.root.join("tools");
        std::fs::create_dir(&tools).unwrap();
        rch_common::testing::write_program(&tools.join("ps"), "#!/bin/sh\nexit 1\n", 0o755);
        let (sweep, stdout) = fleet.sweep(60, Some(&tools));
        assert_eq!(sweep.sharing, "no-snapshot", "{stdout}");
        assert_eq!((sweep.shared, shares(&plain)), (0, (false, false)));

        let (sweep, stdout) = fleet.sweep(60, None);
        assert_eq!(sweep.sharing, "yes", "{stdout}");
        assert_eq!(shares(&plain), (true, true), "{stdout}");
        // A write to a shared file would change both copies, so a claimed, open or
        // protected copy is neither the new nor the earlier one.
        for copies in [&claimed, &open, &protected] {
            assert_eq!(shares(copies), (false, false), "{stdout}");
        }
        assert_eq!((sweep.removed, sweep.shared), (0, 2), "{stdout}");
        assert!(sweep.shared_kb >= 2 * 256, "{stdout}");
        let skips = parse_gc_skips(&stdout);
        for (copy, reason) in [
            (&claimed[1], "source-ownership"),
            (&claimed[2], "earlier-ownership"),
            (&protected[1], "marker"),
            (&protected[2], "earlier-marker"),
            (&open[1], "gate"),
            (&open[2], "gate"),
        ] {
            assert!(
                skips
                    .iter()
                    .any(|skip| skip.reason == reason && Path::new(&skip.path) == *copy),
                "no {reason} for {}: {stdout}",
                copy.display()
            );
        }
        fleet.assert_no_grant_left();

        // Nothing uses it any more: all three share.
        drop(handle);
        let (sweep, stdout) = fleet.sweep(60, None);
        assert_eq!((sweep.shared, shares(&open)), (2, (true, true)), "{stdout}");
        let (sweep, stdout) = fleet.sweep(60, None);
        assert_eq!(
            (sweep.shared, sweep.sharing.as_str()),
            (0, "yes"),
            "{stdout}"
        );

        for copy in plain.iter().chain(&claimed).chain(&protected).chain(&open) {
            assert_eq!(std::fs::read(copy.join("src/input")).unwrap(), b"source");
            assert_eq!(std::fs::read(copy.join("src/large")).unwrap(), large);
        }
        age();
        let (sweep, stdout) = fleet.sweep(0, None);
        assert_eq!((sweep.seen, sweep.removed), (12, 10), "{stdout}");
        // Large files that no remaining copy holds: the one of all three `plain`
        // copies, that of all three `open` ones, and two each of `claimed` and
        // `protected`, whose copies in the middle stay.
        let files = 1 + 1 + 2 + 2;
        assert!(
            (files * 256..(files + 1) * 256).contains(&sweep.freed_kb),
            "{stdout}"
        );
        assert_eq!(std::fs::read(claimed[1].join("src/large")).unwrap(), large);
    }

    /// Every build on the worker waits for the registry lock, so no pass may read
    /// a new copy for the first time, or compare it, while holding that lock.
    #[test]
    fn builds_never_wait_for_the_comparison_and_an_unreadable_copy_costs_only_its_pair() {
        let mut fleet = Fleet::new();
        let unreadable = [(); 2].map(|()| fleet.retain(&format!("a/paired-{KEY}")));
        let copies = [(); 2].map(|()| fleet.retain(&format!("b/paired-{KEY}")));
        let tools = fleet.root.join("tools");
        std::fs::create_dir(&tools).unwrap();
        let log = fleet.root.join("log");
        let note = format!(
            "note() {{ if flock -n -x '{}' true; then echo \"$1 free\"; else echo \"$1 held\"; fi \
             >> '{}'; }}\n",
            fleet.registry.join("metadata.lock").display(),
            log.display(),
        );
        let find = format!(
            "#!/bin/sh\n{note}PATH='{}'\ncase \"$1\" in *.retained-*) note \"$1\";; esac\n\
             if [ \"$1\" = '{}' ]; then echo 'find: permission denied' >&2; exit 1; fi\n\
             exec find \"$@\"\n",
            std::env::var("PATH").unwrap(),
            unreadable[1].display(),
        );
        rch_common::testing::write_program(&tools.join("find"), &find, 0o755);
        // It also writes a line that is no pair, as a program loader can.
        let worker = format!(
            "#!/bin/sh\n{note}case \"$1 $2\" in\n'source-retain share') note share;;\n\
             'source-retain share-plan') echo 'a warning of five words' >&2;;\nesac\n\
             exec '{}' \"$@\"\n",
            fleet.worker.display(),
        );
        fleet.worker = fleet.root.join("rch-wkr");
        rch_common::testing::write_program(&fleet.worker, &worker, 0o755);

        let (sweep, stdout) = fleet.sweep(60, Some(&tools));
        assert_eq!(
            (sweep.seen, sweep.shared, sweep.sharing.as_str()),
            (4, 1, "yes"),
            "{stdout}"
        );
        assert!(
            parse_gc_skips(&stdout)
                .iter()
                .any(|skip| skip.reason == "marker" && Path::new(&skip.path) == unreadable[1]),
            "{stdout}"
        );
        let inode = |copy: &Path| std::fs::metadata(copy.join("src/input")).unwrap().ino();
        assert_eq!(inode(&copies[0]), inode(&copies[1]));
        assert_ne!(inode(&unreadable[0]), inode(&unreadable[1]));
        fleet.assert_no_grant_left();

        let log = std::fs::read_to_string(&log).unwrap();
        for name in [&copies[0], &copies[1]].map(|copy| copy.to_str().unwrap()) {
            let first = log.lines().find(|line| line.starts_with(name));
            assert_eq!(first, Some(format!("{name} free").as_str()), "{log}");
        }
        // The check under the lock is still there, and this log can show it.
        let checked = format!("{} held", copies[1].display());
        assert!(log.lines().any(|line| line == checked), "{log}");
        let comparisons: Vec<&str> = log.lines().filter(|l| l.starts_with("share ")).collect();
        assert_eq!(comparisons, ["share free"], "{log}");
    }

    #[test]
    fn a_worker_without_the_share_step_still_sweeps() {
        let mut fleet = Fleet::new();
        let old = fleet.retain(&format!("project/paired-{KEY}"));
        fleet.retain(&format!("project/paired-{KEY}"));
        let worker = fleet.worker.clone();
        let share_plan = |fleet: &mut Fleet, answer: &str| {
            fleet.worker = fleet.root.join("rch-wkr");
            let program = format!(
                "#!/bin/sh\ncase \"$1 $2\" in 'source-retain share-plan') \
                 echo 'RCH_SOURCE_RETENTION_REFUSED: {answer}' >&2; exit 74;; esac\n\
                 exec '{}' \"$@\"\n",
                worker.display()
            );
            rch_common::testing::write_program(&fleet.worker, &program, 0o755);
        };
        share_plan(&mut fleet, "invalid retention arguments");
        let (sweep, stdout) = fleet.sweep(60, None);
        assert_eq!(
            (sweep.young, sweep.sharing.as_str()),
            (2, "unsupported"),
            "{stdout}"
        );
        share_plan(&mut fleet, "read the clock");
        let (sweep, stdout) = fleet.sweep(60, None);
        assert_eq!(sweep.sharing, "failed", "{stdout}");
        age();
        let (sweep, stdout) = fleet.sweep(0, None);
        assert_eq!(
            (sweep.removed, sweep.stopped.as_str()),
            (2, "no"),
            "{stdout}"
        );
        assert!(!old.exists());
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

    /// bd-zi8zr: a project's own marker and the repositories that its tests made
    /// kept every copy for good. What somebody may have put there still does.
    #[test]
    fn a_marker_of_the_project_or_a_repository_of_the_build_keeps_no_copy() {
        const MARKER: &str = ".sbh-protect";
        type Names = &'static [&'static str];
        let mut fleet = Fleet::new();
        // What is uploaded, the first folder that a job makes, what comes later,
        // and what keeps the copy. A name with `.git` at its end is a folder.
        let cases: [(Names, &str, Names, Option<&str>); 14] = [
            (&[MARKER], ".rch-tmp", &[], None),
            (&["src/.pgo/.sbh-protect"], "src/.rch-tmp", &[], None),
            (&["src/.sbh-protect", MARKER], ".rch-target-w", &[], None),
            (
                &[MARKER],
                ".rch-tmp",
                &[
                    ".rch-tmp/a/.git",
                    "lib/.rch-target-w/b/.git",
                    ".rch-go/c/.git",
                    "target/tests/d/.git",
                    "src/target/tests/e/.git",
                ],
                None,
            ),
            (&[], ".rch-tmp", &[MARKER], Some(MARKER)),
            (
                &[],
                ".rch-tmp",
                &["src/.sbh-protect"],
                Some("src/.sbh-protect"),
            ),
            // The project's own marker, and one more.
            (&["src/.sbh-protect"], ".rch-tmp", &[MARKER], Some(MARKER)),
            (
                &[],
                ".rch-tmp",
                &[".rch-tmp/.sbh-protect"],
                Some(".rch-tmp/.sbh-protect"),
            ),
            // No job ran, or only in another part of the copy.
            (&[MARKER], "", &[], Some(MARKER)),
            (&[MARKER], "src/.rch-tmp", &[], Some(MARKER)),
            // A repository that was there before the job, and others beside its
            // folders: one can hold work that is nowhere else.
            (
                &["src/target/lib/.git"],
                ".rch-tmp",
                &[],
                Some("src/target/lib/.git"),
            ),
            // The search names markers first, so the project's own comes first here.
            (&[MARKER], ".rch-tmp", &["src/.git"], Some("src/.git")),
            (
                &[],
                ".rch-tmp",
                &["src/target/.git"],
                Some("src/target/.git"),
            ),
            (
                &[],
                ".rch-tmp",
                &["src/my-target/a/.git"],
                Some("src/my-target/a/.git"),
            ),
        ];
        let put = |copy: &Path, name: &str| {
            let path = copy.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            if name.ends_with(".git") {
                std::fs::create_dir(path).unwrap();
            } else {
                // An empty file is never shared.
                std::fs::write(path, b"keep").unwrap();
            }
        };
        let copies = cases.map(|_| {
            // Their order is that of their seals, and file times advance in steps.
            std::thread::sleep(Duration::from_millis(20));
            fleet.retain(&format!("project/paired-{KEY}"))
        });
        for (copy, (uploaded, ..)) in copies.iter().zip(&cases) {
            uploaded.iter().for_each(|name| put(copy, name));
        }
        // `stat` counts whole seconds.
        age();
        for (copy, (_, job, ..)) in copies.iter().zip(&cases) {
            std::fs::create_dir_all(copy.join(job)).unwrap();
        }
        age();
        for (copy, (_, _, later, _)) in copies.iter().zip(&cases) {
            later.iter().for_each(|name| put(copy, name));
        }
        // Touching the project's own marker keeps a finished copy.
        let touched = fleet.retain(&format!("touched/paired-{KEY}"));
        put(&touched, MARKER);
        age();
        std::fs::create_dir(touched.join(".rch-tmp")).unwrap();
        age();
        let marker = std::fs::File::options()
            .write(true)
            .open(touched.join(MARKER))
            .unwrap();
        marker.set_modified(std::time::SystemTime::now()).unwrap();
        drop(marker);
        // A marker above the copies holds all of them, whatever came first.
        let below = fleet.retain(&format!("marked/paired-{KEY}"));
        put(&below, MARKER);
        std::fs::write(fleet.base.join("marked/.sbh-protect"), b"").unwrap();
        age();
        std::fs::create_dir(below.join(".rch-tmp")).unwrap();
        // This link is a marker too, but nothing tells when somebody made it.
        let linked = fleet.retain(&format!("linked/paired-{KEY}"));
        symlink("anything", linked.join(MARKER)).unwrap();
        age();
        std::fs::create_dir(linked.join(".rch-tmp")).unwrap();

        // Copies that nothing keeps share files, and that must not make the
        // project's marker look new: the next pass still removes them.
        let (sweep, stdout) = fleet.sweep(60, None);
        assert_eq!((sweep.young, sweep.shared), (17, 3), "{stdout}");
        age();
        let (sweep, stdout) = fleet.sweep(0, None);
        for (copy, (.., keeps)) in copies.iter().zip(&cases) {
            assert_eq!(copy.is_dir(), keeps.is_some(), "{keeps:?}: {stdout}");
        }
        for copy in [&touched, &below, &linked] {
            assert!(copy.is_dir(), "{} was removed: {stdout}", copy.display());
        }
        assert_eq!(
            (sweep.seen, sweep.removed, sweep.held),
            (17, 4, 13),
            "{stdout}"
        );
        assert_eq!((sweep.unknown, sweep.failed), (0, 0), "{stdout}");
        fleet.assert_no_grant_left();

        // The guard names what holds each copy.
        for (copy, (.., keeps)) in copies.iter().zip(&cases) {
            let Some(marker) = keeps else { continue };
            let identity = copy.to_str().unwrap().rsplit_once(".retained-").unwrap().1;
            let output = Command::new("sh")
                .args(["-c", &format!(
                    "{}\nrch_retained_source_gc_hold \"$1\" && printf '%s' \"$rch_retained_marker\"",
                    rch_common::stale_target_reap::RETAINED_SOURCE_GC_GUARD
                )])
                .arg("guard")
                .arg(copy)
                .env("rch_retiring_identity", identity)
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                copy.join(marker).to_str().unwrap(),
                "{output:?}"
            );
        }
    }

    /// bd-igg12: `rm -rf` would empty what a test left mounted in its copy.
    #[test]
    fn a_copy_with_something_mounted_in_it_stays_until_that_is_unmounted() {
        use rch_common::testing::{TestMount, in_private_mounts};

        if !in_private_mounts(concat!(
            module_path!(),
            "::a_copy_with_something_mounted_in_it_stays_until_that_is_unmounted"
        )) {
            return;
        }
        let mut fleet = Fleet::new();
        let [before, mounted, after] =
            std::array::from_fn(|_| fleet.retain(&format!("project/paired-{KEY}")));
        let outside = fleet.root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("input"), b"not RCH's").unwrap();
        let mount = TestMount::bind(&outside, &mounted.join("src"));
        let reason = format!("mounted:{}/src", mounted.display());
        let skips = |stdout: &str| -> Vec<_> {
            parse_gc_skips(stdout)
                .into_iter()
                .map(|skip| (skip.reason, PathBuf::from(skip.path)))
                .collect()
        };

        // Too young to go, and it shares no files with its neighbours.
        let (sweep, stdout) = fleet.sweep(60, None);
        assert_eq!((sweep.young, sweep.shared), (3, 0), "{stdout}");
        assert_eq!(
            skips(&stdout),
            [
                (reason.clone(), mounted.clone()),
                (format!("earlier-{reason}"), after.clone()),
            ],
            "{stdout}"
        );

        age();
        let (sweep, stdout) = fleet.sweep(0, None);
        assert!(outside.join("input").is_file(), "{stdout}");
        assert!(mounted.is_dir(), "{stdout}");
        assert!(!before.exists() && !after.exists(), "{stdout}");
        assert_eq!(
            (sweep.seen, sweep.removed, sweep.busy, sweep.held),
            (3, 2, 1, 0),
            "{stdout}"
        );
        assert_eq!(skips(&stdout), [(reason, mounted.clone())], "{stdout}");

        drop(mount);
        let (sweep, stdout) = fleet.sweep(0, None);
        assert_eq!(sweep.removed, 1, "{stdout}");
        assert!(!mounted.exists() && outside.join("input").is_file());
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

    /// bd-rk4tn: the daemon's own limit is 12 hours. The clock of the pass runs
    /// ahead, because no program can set the change time of a folder.
    #[test]
    fn a_copy_goes_after_twelve_hours_and_never_while_it_is_claimed() {
        const TWELVE_HOURS: u64 = 12 * 60 * 60;
        let mut fleet = Fleet::new();
        let copy = fleet.retain(&format!("project/paired-{KEY}"));
        let claimed = fleet.retain(&format!("claimed/paired-{KEY}"));
        fleet.claim("aa01", &claimed, "claim");
        let clock = |ahead_secs: u64| {
            let tools = fleet.root.join(format!("ahead-{ahead_secs}"));
            std::fs::create_dir(&tools).unwrap();
            let body = format!(
                "#!/bin/sh\n[ \"$*\" = +%s ] || exec /bin/date \"$@\"\n\
                 echo \"$(($(/bin/date +%s) + {ahead_secs}))\"\n"
            );
            rch_common::testing::write_program(&tools.join("date"), body, 0o755);
            tools
        };

        let (sweep, stdout) = fleet.sweep(
            RETAINED_SOURCE_MIN_AGE_MINUTES,
            Some(&clock(TWELVE_HOURS - 60)),
        );
        assert!(copy.join("src/input").is_file(), "{stdout}");
        assert_eq!((sweep.seen, sweep.young), (2, 2), "{stdout}");

        for (ahead_secs, removed) in [(TWELVE_HOURS + 60, 1), (10 * TWELVE_HOURS, 0)] {
            let (sweep, stdout) =
                fleet.sweep(RETAINED_SOURCE_MIN_AGE_MINUTES, Some(&clock(ahead_secs)));
            assert!(!copy.exists(), "{stdout}");
            assert!(claimed.join("src/input").is_file(), "{stdout}");
            assert_eq!(
                (sweep.removed, sweep.claimed, sweep.young),
                (removed, 1, 0),
                "{stdout}"
            );
        }
        fleet.assert_no_grant_left();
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
