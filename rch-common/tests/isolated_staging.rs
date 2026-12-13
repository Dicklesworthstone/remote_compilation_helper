//! Real Linux receiver/filesystem/native-build integration, independent of SSH.
//!
//! Runs the production shell (`isolated_staging.sh`), real rsync sender/receiver,
//! and native C builds in owned temporary trees. A local rsh transport
//! substitutes for SSH; no ordinary RCH orchestration, Cargo build, or real SSH
//! disconnect is claimed by this test.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const SCRIPT: &str = include_str!("../src/isolated_staging.sh");
const ID: &str = "0123456789abcdef0123456789abcdef";
const SECOND: &str = "fedcba9876543210fedcba9876543210";

fn posix_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

fn run_bounded(mut cmd: Command, timeout: Duration, label: &str) -> Output {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|err| panic!("spawn {label}: {err}"));
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let out_h = std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_h = std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child
            .try_wait()
            .unwrap_or_else(|err| panic!("wait {label}: {err}"))
        {
            Some(status) => break status,
            None if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let out = out_h.join().unwrap_or_default();
                let err = err_h.join().unwrap_or_default();
                panic!(
                    "{label} timed out after {timeout:?}\nstdout={}\nstderr={}",
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&err)
                );
            }
        }
    };
    Output {
        status,
        stdout: out_h.join().expect("stdout reader"),
        stderr: err_h.join().expect("stderr reader"),
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    base: PathBuf,
    developer: PathBuf,
    sentinel: PathBuf,
    rsh: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // Place the staging fixture under canonical /tmp rather than ambient
        // TMPDIR: remote RCH workers point TMPDIR inside the project's pooled
        // target directory, whose ancestor repository `.git` trips
        // `rch_stage_base_is_safe`.
        let tmp_base = fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"));
        let temp = tempfile::Builder::new()
            .prefix("rch-isolated-test-")
            .tempdir_in(&tmp_base)
            .expect("create isolated staging fixture");
        let root = temp.path().to_path_buf();
        let base = root.join("stage");
        let developer = root.join("developer");
        fs::create_dir(&developer).unwrap();
        let sentinel = developer.join("active-editor.txt");
        fs::write(&sentinel, "do not change\n").unwrap();

        let rsh = root.join("local-rsh");
        fs::write(
            &rsh,
            "#!/bin/sh\n[ \"$1\" = rch-local-fixture ] || exit 99\nshift\nexec /bin/sh -c \"$*\"\n",
        )
        .unwrap();
        fs::set_permissions(&rsh, Permissions::from_mode(0o700)).unwrap();

        Self {
            _temp: temp,
            root,
            base,
            developer,
            sentinel,
            rsh,
        }
    }

    fn shell(&self, function: &str, args: &[&str], extra: &str) -> Output {
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            &format!("{SCRIPT}{extra}\n{function} \"$@\"\n"),
            "rch-stage-test",
        ])
        .args(args);
        run_bounded(cmd, Duration::from_secs(20), function)
    }

    fn job(&self, identity: &str) -> PathBuf {
        self.base.join("invocations").join(identity)
    }

    fn destination(&self, identity: &str, logical: &str) -> PathBuf {
        self.job(identity)
            .join("source")
            .join(logical.trim_start_matches('/'))
    }

    fn prepare(&self, identity: &str) {
        let base_s = self.base.to_str().unwrap();
        let result = self.shell("rch_stage_prepare", &[base_s, identity], "");
        assert_eq!(
            result.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert_eq!(
            stdout.trim_end_matches('\n'),
            self.job(identity).to_str().unwrap()
        );
    }

    fn verify(&self, destination: Option<&Path>, identity: &str) -> Output {
        let default_dest = self.destination(identity, "/data/app");
        let dest = destination.unwrap_or(&default_dest);
        self.shell(
            "rch_stage_verify",
            &[
                self.base.to_str().unwrap(),
                identity,
                dest.to_str().unwrap(),
            ],
            "",
        )
    }

    fn assert_protected(&self) {
        assert_eq!(
            fs::read_to_string(&self.sentinel).unwrap(),
            "do not change\n"
        );
    }

    fn receiver(&self, identity: &str, destination: &Path) -> String {
        let script = format!("{SCRIPT}\nrch_stage_receive \"$@\"\n");
        let parts = [
            "sh",
            "-c",
            &script,
            "rch-isolated-stage",
            self.base.to_str().unwrap(),
            identity,
            destination.to_str().unwrap(),
        ];
        parts
            .into_iter()
            .map(posix_quote)
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn upload(&self, source: &Path, identity: &str, logical: &str) -> Output {
        let destination = self.destination(identity, logical);
        let mut cmd = Command::new("rsync");
        cmd.args([
            "-az",
            "--delete",
            "--partial",
            "--partial-dir=.rch-partial",
            "--stats",
            "--rsh",
            self.rsh.to_str().unwrap(),
            "--rsync-path",
            &self.receiver(identity, &destination),
            "--",
            &format!("{}/", source.display()),
            &format!("rch-local-fixture:{}", destination.display()),
        ]);
        run_bounded(cmd, Duration::from_secs(30), "rsync upload")
    }

    fn make_c_fixture(&self, name: &str, value: i32) -> PathBuf {
        let root = self.root.join(name);
        let app = root.join("app");
        for path in [
            app.join("src"),
            app.join("vendor/nested"),
            app.join("tools/client"),
            root.join("deps/shared"),
        ] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(
            app.join("src/main.c"),
            "#include <stdio.h>\n#include \"tweak.h\"\nint value(void);\n\
             int main(void) { printf(\"%d\\n\", value() + TWEAK); return 0; }\n",
        )
        .unwrap();
        fs::write(app.join("vendor/nested/tweak.h"), "#define TWEAK 2\n").unwrap();
        fs::write(
            root.join("deps/shared/value.c"),
            format!("int value(void) {{ return {value}; }}\n"),
        )
        .unwrap();
        fs::write(
            app.join("tools/client/Makefile"),
            "all: ../../target/answer\n\
             ../../target/answer: ../../src/main.c ../../../deps/shared/value.c ../../vendor/nested/tweak.h\n\
             \tmkdir -p ../../target\n\
             \tcc -I../../vendor/nested ../../src/main.c ../../../deps/shared/value.c -o $@\n",
        )
        .unwrap();
        root
    }

    fn compile_c_fixture(&self, identity: &str, source: &Path) -> String {
        for (local, logical) in [
            (source.join("app"), "/data/app"),
            (source.join("deps/shared"), "/data/deps/shared"),
            (source.join("app/vendor/nested"), "/data/app/vendor/nested"),
        ] {
            let result = self.upload(&local, identity, logical);
            assert_eq!(
                result.status.code(),
                Some(0),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        let cwd = self.destination(identity, "/data/app").join("tools/client");
        let mut make_cmd = Command::new("make");
        make_cmd.current_dir(&cwd);
        let result = run_bounded(make_cmd, Duration::from_secs(30), "make");
        assert_eq!(
            result.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let binary = self
            .destination(identity, "/data/app")
            .join("target/answer");
        let stamp_meta = fs::metadata(&binary).unwrap();
        let stamp = (stamp_meta.mtime(), stamp_meta.mtime_nsec());
        let mut make_q = Command::new("make");
        make_q.arg("-q").current_dir(&cwd);
        assert_eq!(
            run_bounded(make_q, Duration::from_secs(15), "make -q")
                .status
                .code(),
            Some(0)
        );
        let after_meta = fs::metadata(&binary).unwrap();
        assert_eq!(
            (after_meta.mtime(), after_meta.mtime_nsec()),
            stamp,
            "within-invocation build cache stays hot"
        );
        let answer = run_bounded(Command::new(&binary), Duration::from_secs(15), "run answer");
        assert_eq!(answer.status.code(), Some(0));
        String::from_utf8_lossy(&answer.stdout).trim().to_owned()
    }
}

#[test]
fn prepare_creates_private_owned_invocation() {
    let f = Fixture::new();
    f.prepare(ID);
    assert_eq!(
        fs::metadata(f.job(ID)).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let marker = f.job(ID).join(".rch-stage-owner");
    assert_eq!(
        fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(&marker).unwrap(),
        format!("RCH_ISOLATED_STAGE_V1:{ID}\n")
    );
    assert_eq!(f.verify(None, ID).status.code(), Some(0));
}

#[test]
fn existing_invocation_is_never_adopted_or_reset() {
    let f = Fixture::new();
    f.prepare(ID);
    let receipt = f.job(ID).join("completion");
    fs::write(&receipt, "original build completed\n").unwrap();
    let result = f.shell("rch_stage_prepare", &[f.base.to_str().unwrap(), ID], "");
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("invocation_exists"));
    assert_eq!(
        fs::read_to_string(&receipt).unwrap(),
        "original build completed\n"
    );
    assert_eq!(f.verify(None, ID).status.code(), Some(0));
}

#[test]
fn concurrent_claims_have_exactly_one_winner() {
    let f = Fixture::new();
    // Pre-create safe parents so the race under test is the atomic claim.
    fs::create_dir(&f.base).unwrap();
    fs::set_permissions(&f.base, Permissions::from_mode(0o700)).unwrap();
    let invocations = f.base.join("invocations");
    fs::create_dir(&invocations).unwrap();
    fs::set_permissions(&invocations, Permissions::from_mode(0o700)).unwrap();

    let results: Vec<Option<i32>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                s.spawn(|| {
                    f.shell("rch_stage_prepare", &[f.base.to_str().unwrap(), ID], "")
                        .status
                        .code()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|&&c| c == Some(0)).count(), 1);
    assert!(results.iter().all(|&c| c == Some(0) || c == Some(125)));
    assert_eq!(f.verify(None, ID).status.code(), Some(0));
}

#[test]
fn invalid_identity_and_noncanonical_base_refused() {
    let f = Fixture::new();
    let base_s = f.base.to_str().unwrap();
    let bad_ids = [
        String::new(),
        "1".to_owned(),
        "A".repeat(32),
        "g".repeat(32),
        "a".repeat(31),
        "a".repeat(33),
        format!("../{ID}"),
    ];
    for identity in &bad_ids {
        assert_eq!(
            f.shell("rch_stage_prepare", &[base_s, identity], "")
                .status
                .code(),
            Some(125),
            "identity={identity:?}"
        );
    }
    let bad_bases = [
        "/".to_owned(),
        "relative".to_owned(),
        format!("{base_s}/"),
        format!("{base_s}/../other"),
        format!("{base_s}//other"),
        format!("{base_s}/./other"),
        format!("{base_s}\n"),
    ];
    for base in &bad_bases {
        assert_eq!(
            f.shell("rch_stage_prepare", &[base, ID], "").status.code(),
            Some(125),
            "base={base:?}"
        );
    }
    assert!(!f.base.exists());
}

#[test]
fn every_ascii_control_is_rejected_in_paths() {
    let f = Fixture::new();
    let base_s = f.base.to_str().unwrap();
    for code in (1u8..32u8).chain(std::iter::once(127u8)) {
        let path = format!("{base_s}{}tail", char::from(code));
        assert_ne!(
            f.shell("rch_stage_valid_path", &[&path], "").status.code(),
            Some(0),
            "control code={code}"
        );
    }
}

#[test]
fn developer_checkout_ancestor_is_protected() {
    let f = Fixture::new();
    fs::create_dir(f.developer.join(".git")).unwrap();
    let target = f.developer.join("new-stage");
    let result = f.shell("rch_stage_prepare", &[target.to_str().unwrap(), ID], "");
    assert_eq!(result.status.code(), Some(125));
    assert!(!target.exists());
    f.assert_protected();
}

#[test]
fn worktree_git_file_and_dangling_marker_are_protected() {
    let f = Fixture::new();
    let git = f.developer.join(".git");
    fs::write(&git, "gitdir: /elsewhere/worktrees/active\n").unwrap();
    let cache = f.developer.join("cache");
    assert_eq!(
        f.shell("rch_stage_prepare", &[cache.to_str().unwrap(), ID], "")
            .status
            .code(),
        Some(125)
    );
    fs::remove_file(&git).unwrap();
    symlink(f.root.join("missing-git"), &git).unwrap();
    assert_eq!(
        f.shell("rch_stage_prepare", &[cache.to_str().unwrap(), ID], "")
            .status
            .code(),
        Some(125)
    );
    f.assert_protected();
}

#[test]
fn symlink_base_and_intermediate_alias_are_protected() {
    let f = Fixture::new();
    let alias = f.root.join("alias");
    symlink(&f.developer, &alias).unwrap();
    assert_eq!(
        f.shell("rch_stage_prepare", &[alias.to_str().unwrap(), ID], "")
            .status
            .code(),
        Some(125)
    );
    let alias_cache = alias.join("cache");
    assert_eq!(
        f.shell(
            "rch_stage_prepare",
            &[alias_cache.to_str().unwrap(), ID],
            ""
        )
        .status
        .code(),
        Some(125)
    );
    assert!(!f.developer.join("cache").exists());
    f.assert_protected();
}

#[test]
fn dangling_base_and_invocations_alias_are_refused() {
    let f = Fixture::new();
    symlink(f.root.join("missing"), &f.base).unwrap();
    assert_eq!(
        f.shell("rch_stage_prepare", &[f.base.to_str().unwrap(), ID], "")
            .status
            .code(),
        Some(125)
    );
    fs::remove_file(&f.base).unwrap();
    fs::create_dir(&f.base).unwrap();
    fs::set_permissions(&f.base, Permissions::from_mode(0o700)).unwrap();
    symlink(&f.developer, f.base.join("invocations")).unwrap();
    assert_eq!(
        f.shell("rch_stage_prepare", &[f.base.to_str().unwrap(), ID], "")
            .status
            .code(),
        Some(125)
    );
    assert!(!f.developer.join(ID).exists());
    f.assert_protected();
}

#[test]
fn shared_writable_parents_are_refused() {
    let f = Fixture::new();
    fs::create_dir(&f.base).unwrap();
    fs::set_permissions(&f.base, Permissions::from_mode(0o777)).unwrap();
    let result = f.shell("rch_stage_prepare", &[f.base.to_str().unwrap(), ID], "");
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("shared_parent"));
    assert!(!f.job(ID).exists());
}

#[test]
fn wrong_owner_record_permissions_and_tampering_refused() {
    let f = Fixture::new();
    f.prepare(ID);
    fs::set_permissions(f.job(ID), Permissions::from_mode(0o755)).unwrap();
    assert_eq!(f.verify(None, ID).status.code(), Some(125));
    fs::set_permissions(f.job(ID), Permissions::from_mode(0o700)).unwrap();

    let marker = f.job(ID).join(".rch-stage-owner");
    let original = fs::read(&marker).unwrap();
    let original_str = String::from_utf8(original.clone()).unwrap();
    let mut with_nl = original.clone();
    with_nl.push(b'\n');
    let mut with_nul = original.clone();
    with_nul.push(0);
    for content in [
        Vec::new(),
        with_nl,
        original_str.replace(ID, SECOND).into_bytes(),
        with_nul,
    ] {
        fs::write(&marker, &content).unwrap();
        assert_eq!(
            f.verify(None, ID).status.code(),
            Some(125),
            "content={content:?}"
        );
    }
    fs::write(&marker, &original).unwrap();
    fs::set_permissions(&marker, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(f.verify(None, ID).status.code(), Some(125));
}

#[test]
fn owner_marker_hardlink_is_refused() {
    let f = Fixture::new();
    f.prepare(ID);
    fs::hard_link(
        f.job(ID).join(".rch-stage-owner"),
        f.root.join("linked-owner"),
    )
    .unwrap();
    assert_eq!(f.verify(None, ID).status.code(), Some(125));
}

#[test]
fn destination_escape_and_neighbor_invocation_refused() {
    let f = Fixture::new();
    f.prepare(ID);
    let escaped = PathBuf::from(format!(
        "{}/../other",
        f.destination(ID, "/data/app").display()
    ));
    let bad_destinations = [
        f.developer.clone(),
        f.job(ID).join("source-other/data/app"),
        f.job(SECOND).join("source/data/app"),
        escaped,
        f.job(ID).join(".rch-stage-owner"),
    ];
    for destination in &bad_destinations {
        assert_eq!(
            f.verify(Some(destination), ID).status.code(),
            Some(125),
            "destination={}",
            destination.display()
        );
    }
    f.assert_protected();
}

#[test]
fn destination_alias_inserted_after_prepare_is_refused() {
    let f = Fixture::new();
    f.prepare(ID);
    let dest = f.destination(ID, "/data/app");
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    symlink(&f.developer, &dest).unwrap();
    assert_eq!(f.verify(None, ID).status.code(), Some(125));
    f.assert_protected();
}

#[test]
fn nested_checkout_created_after_prepare_is_protected() {
    let f = Fixture::new();
    f.prepare(ID);
    let nested = f.destination(ID, "/data/app").join("vendor/new-checkout");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join(".git"), "gitdir: /active\n").unwrap();
    fs::write(nested.join("editor.txt"), "unsaved work\n").unwrap();
    let result = f.verify(None, ID);
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("protected_entry"));
    assert_eq!(
        fs::read_to_string(nested.join("editor.txt")).unwrap(),
        "unsaved work\n"
    );
}

#[test]
fn hardlinked_source_file_and_partial_dir_alias_are_protected() {
    let f = Fixture::new();
    f.prepare(ID);
    let dest = f.destination(ID, "/data/app");
    fs::create_dir_all(&dest).unwrap();
    let linked = dest.join("source.c");
    fs::hard_link(&f.sentinel, &linked).unwrap();
    assert_eq!(f.verify(None, ID).status.code(), Some(125));
    fs::remove_file(&linked).unwrap();
    symlink(&f.developer, dest.join(".rch-partial")).unwrap();
    assert_eq!(f.verify(None, ID).status.code(), Some(125));
    f.assert_protected();
}

#[test]
fn receiver_rejects_escaping_options_before_creation() {
    let f = Fixture::new();
    f.prepare(ID);
    let dest = f.destination(ID, "/data/app");
    let dest_s = dest.to_str().unwrap();
    let base_s = f.base.to_str().unwrap();
    for option in [
        "--sender",
        "--inplace",
        "--append-verify",
        "--keep-dirlinks",
        "-K",
        "-lKogDtpr",
        "--link-dest=/outside",
        "--backup-dir=/outside",
        "--temp-dir=/outside",
        "--log-file=/outside",
        "--partial-dir=/outside",
        "--partial-dir=../outside",
    ] {
        let result = f.shell(
            "rch_stage_receive",
            &[base_s, ID, dest_s, "--server", option, ".", dest_s],
            "",
        );
        assert_eq!(result.status.code(), Some(125), "option={option}");
        assert!(!dest.exists(), "option={option}");
    }
    f.assert_protected();
}

#[test]
fn receiver_binds_exact_destination() {
    let f = Fixture::new();
    f.prepare(ID);
    let dest = f.destination(ID, "/data/app");
    let result = f.shell(
        "rch_stage_receive",
        &[
            f.base.to_str().unwrap(),
            ID,
            dest.to_str().unwrap(),
            "--server",
            "-logDtpr",
            ".",
            f.developer.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("destination_mismatch"));
    assert!(!dest.exists());
    f.assert_protected();
}

#[test]
fn real_rsync_updates_only_owned_tree_and_preserves_owner() {
    if find_in_path("rsync").is_none() {
        return;
    }
    let f = Fixture::new();
    f.prepare(ID);
    let source = f.root.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("main.c"), "int main(void) { return 0; }\n").unwrap();
    let dest = f.destination(ID, "/data/app");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("stale.c"), "old revision\n").unwrap();

    let result = f.upload(&source, ID, "/data/app");
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read(dest.join("main.c")).unwrap(),
        fs::read(source.join("main.c")).unwrap()
    );
    assert!(!dest.join("stale.c").exists());
    assert_eq!(f.verify(None, ID).status.code(), Some(0));
    f.assert_protected();
}

#[test]
fn rsync_replaces_directory_link_instead_of_following_it() {
    if find_in_path("rsync").is_none() {
        return;
    }
    let f = Fixture::new();
    f.prepare(ID);
    let source = f.root.join("source");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::write(
        source.join("nested/active-editor.txt"),
        "new staged source\n",
    )
    .unwrap();
    let dest = f.destination(ID, "/data/app");
    fs::create_dir_all(&dest).unwrap();
    symlink(&f.developer, dest.join("nested")).unwrap();

    let result = f.upload(&source, ID, "/data/app");
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !fs::symlink_metadata(dest.join("nested"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(dest.join("nested/active-editor.txt")).unwrap(),
        "new staged source\n"
    );
    f.assert_protected();
}

#[test]
fn quoted_paths_are_values_not_shell_programs() {
    if find_in_path("rsync").is_none() {
        return;
    }
    let mut f = Fixture::new();
    f.base = f.root.join("stage with 'quotes' $(false); literal");
    f.prepare(ID);
    let source = f.root.join("source with spaces");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("literal.txt"), "ok\n").unwrap();

    let result = f.upload(&source, ID, "/data/app");
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read_to_string(f.destination(ID, "/data/app").join("literal.txt")).unwrap(),
        "ok\n"
    );
}

#[test]
fn concurrent_nested_builds_artifacts_and_readonly_recovery() {
    if find_in_path("rsync").is_none()
        || find_in_path("cc").is_none()
        || find_in_path("make").is_none()
    {
        return;
    }
    let f = Fixture::new();
    f.prepare(ID);
    f.prepare(SECOND);
    let first = f.make_c_fixture("snapshot-a", 9);
    let second = f.make_c_fixture("snapshot-b", 20);

    let (a, b) = std::thread::scope(|s| {
        let ha = s.spawn(|| f.compile_c_fixture(ID, &first));
        let hb = s.spawn(|| f.compile_c_fixture(SECOND, &second));
        (ha.join().unwrap(), hb.join().unwrap())
    });
    assert_eq!(a, "11");
    assert_eq!(b, "22");

    let marker = fs::read(f.job(ID).join(".rch-stage-owner")).unwrap();
    let binary = f.destination(ID, "/data/app").join("target/answer");
    let stamp_meta = fs::metadata(&binary).unwrap();
    let stamp = (stamp_meta.mtime(), stamp_meta.mtime_nsec());

    // A new shell/process recovers the existing capability. It neither
    // prepares a replacement invocation nor runs the build again.
    assert_eq!(f.verify(None, ID).status.code(), Some(0));
    let recovered = f.root.join("recovered-artifacts");
    fs::create_dir(&recovered).unwrap();
    let mut rsync_cmd = Command::new("rsync");
    rsync_cmd.args([
        "-a",
        "--safe-links",
        binary.to_str().unwrap(),
        &format!("{}/", recovered.display()),
    ]);
    let result = run_bounded(rsync_cmd, Duration::from_secs(15), "rsync recover");
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let ran = run_bounded(
        Command::new(recovered.join("answer")),
        Duration::from_secs(15),
        "run recovered answer",
    );
    assert_eq!(ran.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "11");

    let after_meta = fs::metadata(&binary).unwrap();
    assert_eq!((after_meta.mtime(), after_meta.mtime_nsec()), stamp);
    assert_eq!(
        fs::read(f.job(ID).join(".rch-stage-owner")).unwrap(),
        marker
    );
    assert!(
        !first.join("app/target").exists(),
        "local developer source was not built in place"
    );
    f.assert_protected();
}
