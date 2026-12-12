//! Native source-claim inventory regressions against the compiled protocol literals.
//! Exercises real kernel locks, SHA-256 digests, symlink aliases, and fault-injected
//! utilities across both `/bin/sh` and `/bin/bash`; no SSH or daemon is used.
#![cfg(target_os = "linux")]

use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;

use sha2::{Digest as _, Sha256};

/// RAII child-process guard so assertion panics never leak background transaction processes.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn wait_with_output(mut self) -> std::io::Result<Output> {
        self.0
            .take()
            .expect("child already reaped")
            .wait_with_output()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn worker_binary() -> PathBuf {
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    WORKER
        .get_or_init(|| {
            if std::env::var_os("RCH_WKR_BIN").is_none() {
                let exe = std::env::current_exe().expect("locate current test executable");
                if let Some(profile_dir) = exe
                    .ancestors()
                    .skip(1)
                    .take(5)
                    .find(|dir| {
                        matches!(
                            dir.file_name().and_then(|n| n.to_str()),
                            Some("deps" | "build")
                        )
                    })
                    .and_then(Path::parent)
                {
                    let expected =
                        profile_dir.join(format!("rch-wkr{}", std::env::consts::EXE_SUFFIX));
                    if !expected.is_file() {
                        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                            .parent()
                            .expect("workspace root");
                        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
                        let mut cmd = Command::new(cargo);
                        cmd.args(["build", "--locked", "-p", "rch-wkr", "--bin", "rch-wkr"])
                            .current_dir(root);
                        if let Some(profile_name) = profile_dir.file_name().and_then(|n| n.to_str())
                        {
                            match profile_name {
                                "debug" => {}
                                "release" => {
                                    cmd.arg("--release");
                                }
                                other => {
                                    cmd.args(["--profile", other]);
                                }
                            }
                        }
                        if let Some(parent) = profile_dir.parent() {
                            if parent.join("CACHEDIR.TAG").is_file() {
                                cmd.arg("--target-dir").arg(parent);
                            } else if let Some(grandparent) = parent.parent()
                                && grandparent.join("CACHEDIR.TAG").is_file()
                                && let Some(triple) = parent.file_name().and_then(|n| n.to_str())
                            {
                                cmd.arg("--target-dir")
                                    .arg(grandparent)
                                    .args(["--target", triple]);
                            } else {
                                cmd.arg("--target-dir").arg(parent);
                            }
                        }
                        let status = cmd.status().expect("build rch-wkr for inventory tests");
                        assert!(status.success(), "cargo build -p rch-wkr failed: {status}");
                    }
                }
            }
            rch_common::testing::worker_binary()
        })
        .clone()
}

const SHELLS: &[&str] = &["/bin/sh", "/bin/bash"];

fn quote(value: &str) -> String {
    shell_escape::escape(value.into()).into_owned()
}

fn body(roots: &[String]) -> Vec<u8> {
    let mut out = String::new();
    for root in roots {
        out.push_str(root);
        out.push('\n');
    }
    out.into_bytes()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut digest, "{byte:02x}").unwrap();
    }
    digest
}

fn digest(roots: &[String]) -> String {
    sha256_hex(&body(roots))
}

fn reference_overlap(wanted: &[String], held: &[String]) -> bool {
    wanted.iter().any(|a| {
        held.iter().any(|b| {
            a == "/"
                || b == "/"
                || a == b
                || a.strip_prefix(b.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
                || b.strip_prefix(a.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    })
}

fn compiled_transaction_body() -> String {
    format!(
        "set -eu\n{}\n{}\n{}",
        rch_common::stale_target_reap::SOURCE_CLAIM_RECORD_HELPERS,
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        include_str!("../src/hook/source_claim_registry.sh"),
    )
}

fn comparison_functions() -> String {
    let raw = format!(
        "{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        include_str!("../src/hook/source_claim_registry.sh")
    );
    let prefix = raw
        .split("# An identity is bound")
        .next()
        .expect("registry script header marker");
    let start = prefix
        .find("refuse() {")
        .expect("registry script refuse() definition");
    prefix[start..].to_string()
}

fn assert_status(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "expected exit {expected}, got {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "expected empty stdout, got:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn count_ext(dir: &Path, ext: &str) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|e| e == ext)
        })
        .count()
}

fn find_prefix_ext(dir: &Path, token: &str, ext: &str) -> Vec<PathBuf> {
    let prefix = format!("{token}.");
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name()?.to_str()?;
            if name.starts_with(&prefix) && path.extension().is_some_and(|e| e == ext) {
                Some(path)
            } else {
                None
            }
        })
        .collect()
}

struct InventoryFixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    registry: PathBuf,
    script: PathBuf,
    shell: String,
    path_env: String,
    worker_bin: PathBuf,
    tool_counter: usize,
}

impl InventoryFixture {
    fn new(shell: &str) -> Self {
        let dir = tempfile::tempdir().expect("inventory fixture tempdir");
        let root = dir.path().to_path_buf();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let registry = root.join("registry with ' quotes");
        for subdir in ["", "released", "cancelled", "quarantine"] {
            let dir_path = registry.join(subdir);
            std::fs::create_dir_all(&dir_path).unwrap();
            std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let script = root.join("transaction.sh");
        std::fs::write(&script, compiled_transaction_body()).unwrap();
        let worker_bin = worker_binary();
        let path_env = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        Self {
            _dir: dir,
            root,
            registry,
            script,
            shell: shell.to_string(),
            path_env,
            worker_bin,
            tool_counter: 0,
        }
    }

    fn p(&self, rel: &str) -> String {
        self.root.join(rel).to_string_lossy().into_owned()
    }

    fn record(&self, token: &str, roots: &[String], ext: &str, raw: Option<&[u8]>) -> PathBuf {
        let content = raw.map_or_else(|| body(roots), |bytes| bytes.to_vec());
        let name = format!("{token}.{}.{ext}", sha256_hex(&content));
        let path = self.registry.join(name);
        std::fs::write(&path, &content).unwrap();
        path
    }

    fn install_tool(&mut self, name: &str, source: &str) {
        let idx = self.tool_counter;
        self.tool_counter += 1;
        let dir = self.root.join(format!("tools-{idx}"));
        std::fs::create_dir(&dir).unwrap();
        if name == "sync" {
            let hook = dir.join("sync.hook");
            std::fs::write(&hook, format!("#!/bin/sh\n{source}\n")).unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();

            let sync_stub = dir.join("sync");
            std::fs::write(
                &sync_stub,
                "#!/bin/sh\necho unexpected-global-sync >&2\nexit 97\n",
            )
            .unwrap();
            std::fs::set_permissions(&sync_stub, std::fs::Permissions::from_mode(0o700)).unwrap();

            let wrapper = dir.join("rch-wkr");
            std::fs::write(
                &wrapper,
                format!(
                    "#!/bin/sh\n\
                     if [ \"${{1-}}\" = file-sync ] && [ \"${{2-}}\" = sync ]; then\n\
                       {} -- \"${{3-}}\" || exit $?\n\
                     fi\n\
                     exec {} \"$@\"\n",
                    quote(hook.to_str().unwrap()),
                    quote(self.worker_bin.to_str().unwrap()),
                ),
            )
            .unwrap();
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
            self.worker_bin = wrapper;
        } else {
            let tool = dir.join(name);
            std::fs::write(&tool, format!("#!/bin/sh\n{source}\n")).unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        self.path_env = format!("{}:{}", dir.display(), self.path_env);
    }

    fn spawn_transact(
        &self,
        token: &str,
        roots: &[String],
        operation: &str,
        extra: &[String],
    ) -> std::process::Child {
        let mut cmd = Command::new("flock");
        cmd.args([
            "--exclusive",
            "--",
            self.registry.join(".lock").to_str().unwrap(),
            &self.shell,
            self.script.to_str().unwrap(),
            self.registry.to_str().unwrap(),
            token,
            &digest(roots),
            operation,
        ])
        .args(extra)
        .env("LC_ALL", "C")
        .env("PATH", &self.path_env)
        .env("RCH_WKR_BIN", &self.worker_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn flock inventory transaction");
        child.stdin.take().unwrap().write_all(&body(roots)).unwrap();
        child
    }

    fn transact(&self, token: &str, roots: &[String], operation: &str, extra: &[String]) -> Output {
        self.spawn_transact(token, roots, operation, extra)
            .wait_with_output()
            .unwrap()
    }

    fn unpublished(&self, token: &str) -> bool {
        find_prefix_ext(&self.registry, token, "claim").is_empty()
            && find_prefix_ext(&self.registry, token, "pending").is_empty()
    }
}

fn for_each_shell(mut test_fn: impl FnMut(&str)) {
    for shell in SHELLS {
        if Path::new(shell).exists() {
            test_fn(shell);
        }
    }
}

#[test]
fn many_disjoint_owners_reuse_comparisons_in_bounded_batches() {
    let real_awk = which::which("awk").expect("awk");
    for_each_shell(|shell| {
        let mut f = InventoryFixture::new(shell);
        let mut records = Vec::new();
        for i in 0..24 {
            records.push(f.record(
                &format!("{i:x}"),
                &[f.p(&format!("held/{i}"))],
                "claim",
                None,
            ));
        }
        let before: Vec<(u64, Vec<u8>)> = records
            .iter()
            .map(|p| {
                (
                    std::fs::metadata(p).unwrap().ino(),
                    std::fs::read(p).unwrap(),
                )
            })
            .collect();
        let calls = f.root.join("comparisons");
        f.install_tool(
            "awk",
            &format!(
                "case \"$1\" in -v) ;; *) printf \"comparison\\n\" >> {};; esac\nexec {} \"$@\"",
                quote(calls.to_str().unwrap()),
                quote(real_awk.to_str().unwrap())
            ),
        );
        assert_status(&f.transact("ffff", &[f.p("wanted")], "acquire", &[]), 0);
        // 24 records use five growing batches (1, 2, 4, 8, 9), lexical + physical = 10 calls.
        let lines: Vec<String> = std::fs::read_to_string(&calls)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines, vec!["comparison".to_string(); 10], "shell={shell}");
        let after: Vec<(u64, Vec<u8>)> = records
            .iter()
            .map(|p| {
                (
                    std::fs::metadata(p).unwrap().ino(),
                    std::fs::read(p).unwrap(),
                )
            })
            .collect();
        assert_eq!(after, before);
    });
}

#[test]
fn empty_inventory_self_recovery_and_duplicate_identity() {
    for_each_shell(|shell| {
        let f = InventoryFixture::new(shell);
        let roots = vec![f.p("wanted")];
        assert_status(&f.transact("aa", &roots, "acquire", &[]), 0);
        let record = find_prefix_ext(&f.registry, "aa", "claim")
            .into_iter()
            .next()
            .expect("aa claim");
        let before = (
            std::fs::metadata(&record).unwrap().ino(),
            std::fs::read(&record).unwrap(),
        );
        assert_status(&f.transact("aa", &roots, "recover", &[]), 0);
        assert_status(&f.transact("aa", &roots, "acquire", &[]), 73);
        let after = (
            std::fs::metadata(&record).unwrap().ino(),
            std::fs::read(&record).unwrap(),
        );
        assert_eq!(after, before);
        assert_status(&f.transact("aa", &[f.p("different")], "recover", &[]), 73);
    });
}

#[test]
fn inventory_larger_than_the_batch_cap_checks_every_owner() {
    let real_awk = which::which("awk").expect("awk");
    for_each_shell(|shell| {
        let mut f = InventoryFixture::new(shell);
        for i in 0..160 {
            f.record(
                &format!("{i:04x}"),
                &[f.p(&format!("held/{i}"))],
                "claim",
                None,
            );
        }
        let calls = f.root.join("comparisons");
        f.install_tool(
            "awk",
            &format!(
                "case \"$1\" in -v) ;; *) printf \"comparison\\n\" >> {};; esac\nexec {} \"$@\"",
                quote(calls.to_str().unwrap()),
                quote(real_awk.to_str().unwrap())
            ),
        );
        assert_status(&f.transact("ffff", &[f.p("wanted")], "acquire", &[]), 0);
        // 7 full batches (1+2+4+8+16+32+64 = 127) + final batch (33) = 8 batches * 2 = 16 calls.
        let lines: Vec<String> = std::fs::read_to_string(&calls)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines, vec!["comparison".to_string(); 16], "shell={shell}");
        assert_status(
            &f.transact("eeee", &[f.p("held/159/child")], "try-acquire", &[]),
            75,
        );
        assert!(f.unpublished("eeee"));
    });
}

#[test]
fn first_and_last_lexical_conflicts_preserve_retry_policy() {
    for_each_shell(|shell| {
        for position in [0usize, 15] {
            for suffix in ["", "/child", "/child/deeper"] {
                for (op, expected) in [("acquire", 73), ("try-acquire", 75), ("recover", 73)] {
                    let f = InventoryFixture::new(shell);
                    for i in 0..16 {
                        f.record(
                            &format!("{i:x}"),
                            &[f.p(&format!("held/{i}"))],
                            "claim",
                            None,
                        );
                    }
                    let roots = vec![format!("{}{suffix}", f.p(&format!("held/{position}")))];
                    let result = f.transact("ffff", &roots, op, &[]);
                    assert_status(&result, expected);
                    assert!(
                        String::from_utf8_lossy(&result.stderr)
                            .contains("overlapping source owner")
                    );
                    assert!(f.unpublished("ffff"));
                    assert_eq!(count_ext(&f.registry, "claim"), 16);
                }
            }
        }
    });
}

#[test]
fn physical_aliases_and_retargeted_aliases_remain_fenced() {
    for_each_shell(|shell| {
        for parent_first in [false, true] {
            let f = InventoryFixture::new(shell);
            let real = f.root.join("real");
            std::fs::create_dir(&real).unwrap();
            let alias = f.root.join("alias");
            std::os::unix::fs::symlink(&real, &alias).unwrap();
            for i in 0..12 {
                f.record(
                    &format!("{i:x}"),
                    &[f.p(&format!("other/{i}"))],
                    "claim",
                    None,
                );
            }
            let held_root = if parent_first {
                real.to_string_lossy().into_owned()
            } else {
                real.join("child").to_string_lossy().into_owned()
            };
            f.record("ee", &[held_root], "claim", None);
            let req_root = if parent_first {
                alias.join("child").to_string_lossy().into_owned()
            } else {
                alias.to_string_lossy().into_owned()
            };
            let result = f.transact("ffff", std::slice::from_ref(&req_root), "try-acquire", &[]);
            assert_status(&result, 75);
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .contains("overlapping physical source owner")
            );
            assert!(f.unpublished("ffff"));

            let replacement = f.root.join("other-real");
            std::fs::create_dir(&replacement).unwrap();
            std::fs::rename(&alias, f.root.join("retained-alias")).unwrap();
            std::os::unix::fs::symlink(&replacement, &alias).unwrap();
            assert_status(&f.transact("ffff", &[req_root], "acquire", &[]), 0);
        }
    });
}

#[test]
fn lexical_claim_survives_alias_retargeting() {
    for_each_shell(|shell| {
        let f = InventoryFixture::new(shell);
        for name in ["real-a", "real-b"] {
            std::fs::create_dir(f.root.join(name)).unwrap();
        }
        let alias = f.root.join("alias");
        std::os::unix::fs::symlink(f.root.join("real-a"), &alias).unwrap();
        f.record("aa", &[alias.to_string_lossy().into_owned()], "claim", None);
        std::fs::rename(&alias, f.root.join("retained-alias")).unwrap();
        std::os::unix::fs::symlink(f.root.join("real-b"), &alias).unwrap();
        assert_status(
            &f.transact(
                "bb",
                &[alias.join("child").to_string_lossy().into_owned()],
                "try-acquire",
                &[],
            ),
            75,
        );
        assert_status(&f.transact("cc", &[f.p("real-b")], "try-acquire", &[]), 75);
    });
}

#[test]
fn complete_pending_blocks_and_incomplete_pending_remains_quarantined() {
    for_each_shell(|shell| {
        let f = InventoryFixture::new(shell);
        let roots = vec![f.p("held")];
        let pending = f.record("aa", &roots, "pending", None);
        assert_status(&f.transact("bb", &roots, "try-acquire", &[]), 75);
        assert_status(&f.transact("aa", &roots, "recover", &[]), 0);
        assert!(pending.with_extension("claim").exists());

        let broken = f.record("cc", &[f.p("broken")], "pending", None);
        std::fs::write(&broken, b"incomplete").unwrap();
        assert_status(&f.transact("dd", &[f.p("unrelated")], "acquire", &[]), 0);
        let quarantined = f
            .registry
            .join("quarantine")
            .join(broken.file_name().unwrap());
        assert_eq!(std::fs::read(&quarantined).unwrap(), b"incomplete");
        assert_status(&f.transact("cc", &[f.p("broken")], "acquire", &[]), 73);
        assert_status(&f.transact("cc", &[f.p("broken")], "recover", &[]), 73);
        assert!(f.unpublished("cc"));
    });
}

#[test]
fn late_corruption_and_symlink_records_do_not_admit() {
    for_each_shell(|shell| {
        for corrupt in ["hash", "symlink"] {
            let f = InventoryFixture::new(shell);
            for i in 0..12 {
                f.record(
                    &format!("{i:x}"),
                    &[f.p(&format!("held/{i}"))],
                    "claim",
                    None,
                );
            }
            let record = f.record("ee", &[f.p("last")], "claim", None);
            if corrupt == "hash" {
                std::fs::write(&record, b"/different\n").unwrap();
            } else {
                let retained = f.root.join("retained-record");
                std::fs::rename(&record, &retained).unwrap();
                std::os::unix::fs::symlink(&retained, &record).unwrap();
            }
            assert_status(
                &f.transact("ffff", &[f.p("wanted")], "try-acquire", &[]),
                73,
            );
            assert!(f.unpublished("ffff"));
        }
    });
}

#[test]
fn record_boundaries_cannot_hide_empty_unterminated_or_control_bytes() {
    let cases: &[&[u8]] = &[b"", b"/held", b"/held\0suffix\n", b"/held\rname\n"];
    for_each_shell(|shell| {
        for raw in cases {
            for position in ["aa", "ee"] {
                let f = InventoryFixture::new(shell);
                f.record("cc", &[f.p("ordinary")], "claim", None);
                f.record(position, &[], "claim", Some(raw));
                assert_status(&f.transact("ffff", &[f.p("wanted")], "acquire", &[]), 73);
                assert!(f.unpublished("ffff"));
            }
        }
    });
}

#[test]
fn partial_record_reader_cannot_publish_a_shortened_inventory() {
    let real_tr = which::which("tr").expect("tr");
    for_each_shell(|shell| {
        let mut f = InventoryFixture::new(shell);
        for i in 0..8 {
            f.record(
                &format!("{i:x}"),
                &[f.p(&format!("held/{i}"))],
                "claim",
                None,
            );
        }
        let calls = f.root.join("reads");
        f.install_tool(
            "tr",
            &format!(
                "printf \"read\\n\" >> {c}\n\
                 [ \"$(wc -l < {c})\" -ne 7 ] || {{ printf \"/apparently-disjoint\\n\"; exit 91; }}\n\
                 exec {tr} \"$@\"",
                c = quote(calls.to_str().unwrap()),
                tr = quote(real_tr.to_str().unwrap()),
            ),
        );
        assert_status(&f.transact("ffff", &[f.p("wanted")], "acquire", &[]), 73);
        assert!(f.unpublished("ffff"));
    });
}

#[test]
fn late_physical_resolution_failure_never_publishes() {
    let real_rp = which::which("realpath").expect("realpath");
    for_each_shell(|shell| {
        let mut f = InventoryFixture::new(shell);
        for i in 0..8 {
            f.record(
                &format!("{i:x}"),
                &[f.p(&format!("held/{i}"))],
                "claim",
                None,
            );
        }
        f.install_tool(
            "realpath",
            &format!(
                "for root do case \"$root\" in */held/7) printf \"/apparently-disjoint\\n\"; exit 91;; esac; done\n\
                 exec {} \"$@\"",
                quote(real_rp.to_str().unwrap()),
            ),
        );
        assert_status(&f.transact("ffff", &[f.p("wanted")], "acquire", &[]), 73);
        assert!(f.unpublished("ffff"));
    });
}

#[test]
fn failed_comparator_cannot_turn_partial_input_into_success() {
    let real_awk = which::which("awk").expect("awk");
    for_each_shell(|shell| {
        for program in ["exit 0", "printf disjoint; exit 91", "kill -KILL $$"] {
            let mut f = InventoryFixture::new(shell);
            f.record("aa", &[f.p("held")], "claim", None);
            f.install_tool(
                "awk",
                &format!(
                    "case \"$1\" in -v) exec {} \"$@\";; esac\n{program}",
                    quote(real_awk.to_str().unwrap())
                ),
            );
            assert_status(&f.transact("bb", &[f.p("wanted")], "acquire", &[]), 73);
            assert!(f.unpublished("bb"));
        }
    });
}

#[test]
fn large_roots_stay_off_exec_argv_and_last_root_is_checked() {
    let pad = "x".repeat(100);
    for_each_shell(|shell| {
        let f = InventoryFixture::new(shell);
        let roots: Vec<String> = (0..1400)
            .map(|i| format!("{}/{pad}", f.p(&format!("wanted/{i}"))))
            .collect();
        assert!(body(&roots).len() > 131_072);
        for i in 0..5 {
            f.record(
                &format!("{i:x}"),
                &[f.p(&format!("held/{i}"))],
                "claim",
                None,
            );
        }
        assert_status(&f.transact("aa", &roots, "acquire", &[]), 0);
        assert_status(&f.transact("aa", &roots, "release", &[]), 0);
        let last_child = format!("{}/child", roots.last().unwrap());
        f.record("ee", &[last_child], "pending", None);
        assert_status(&f.transact("bb", &roots, "try-acquire", &[]), 75);
        assert!(f.unpublished("bb"));
    });
}

#[test]
fn concurrent_overlapping_transactions_have_one_grant() {
    for_each_shell(|shell| {
        let f = InventoryFixture::new(shell);
        for i in 0..12 {
            f.record(
                &format!("{i:x}"),
                &[f.p(&format!("other/{i}"))],
                "claim",
                None,
            );
        }
        let roots = vec![f.p("wanted")];
        let children: Vec<ChildGuard> = ["aa", "bb", "cc", "dd"]
            .into_iter()
            .map(|token| ChildGuard::new(f.spawn_transact(token, &roots, "try-acquire", &[])))
            .collect();
        let mut codes: Vec<i32> = children
            .into_iter()
            .map(|child| {
                child
                    .wait_with_output()
                    .unwrap()
                    .status
                    .code()
                    .unwrap_or(-1)
            })
            .collect();
        codes.sort_unstable();
        assert_eq!(codes, vec![0, 75, 75, 75], "shell={shell}");
        assert_eq!(count_ext(&f.registry, "claim"), 13);
    });
}

#[test]
fn cancellation_release_receipts_and_durability_failures_are_unchanged() {
    for_each_shell(|shell| {
        let mut f = InventoryFixture::new(shell);
        let roots = vec![f.p("wanted")];
        assert_status(&f.transact("aa", &roots, "acquire", &[]), 0);
        let cancel_out = f.transact("aa", &roots, "cancel", &[]);
        assert_eq!(
            cancel_out.status.code(),
            Some(0),
            "shell={shell} cancel stderr:\n{}",
            String::from_utf8_lossy(&cancel_out.stderr)
        );
        assert_eq!(cancel_out.stdout, b"owned");
        assert_status(&f.transact("bb", &roots, "try-acquire", &[]), 75);
        assert_status(&f.transact("aa", &roots, "finish-cancel", &[]), 0);
        let cancelled_out = f.transact("aa", &roots, "cancelled", &[]);
        assert_eq!(
            cancelled_out.status.code(),
            Some(0),
            "shell={shell} cancelled stderr:\n{}",
            String::from_utf8_lossy(&cancelled_out.stderr)
        );
        assert_eq!(cancelled_out.stdout, b"cancelled");
        assert_status(&f.transact("bb", &roots, "acquire", &[]), 0);
        assert_status(&f.transact("bb", &roots, "release", &[]), 0);

        let receipt = find_prefix_ext(&f.registry.join("released"), "bb", "claim")
            .into_iter()
            .next()
            .expect("released bb receipt");
        let before = (
            std::fs::metadata(&receipt).unwrap().ino(),
            std::fs::read(&receipt).unwrap(),
        );
        f.install_tool("sync", "exit 91");
        assert_status(&f.transact("bb", &roots, "released", &[]), 73);
        let after = (
            std::fs::metadata(&receipt).unwrap().ino(),
            std::fs::read(&receipt).unwrap(),
        );
        assert_eq!(after, before);
    });
}

#[test]
fn topology_overlap_does_not_run_the_mutator() {
    for_each_shell(|shell| {
        let f = InventoryFixture::new(shell);
        let roots = vec![f.p("namespace")];
        f.record("aa", &[format!("{}/held", roots[0])], "claim", None);
        let mutation = f.root.join("must-not-exist");
        let extra = vec![
            "false".to_string(),
            format!("touch {}", quote(mutation.to_str().unwrap())),
        ];
        assert_status(&f.transact("bb", &roots, "topology", &extra), 75);
        assert!(!mutation.exists());
        assert!(f.unpublished("bb"));
    });
}

#[test]
fn seeded_inventory_comparisons_match_cartesian_reference() {
    struct XorShift64(u64);
    impl XorShift64 {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn range(&mut self, lo: usize, hi_inclusive: usize) -> usize {
            lo + (self.next() as usize % (hi_inclusive - lo + 1))
        }
    }

    let components = [
        "a",
        "aa",
        "b",
        "space name",
        "quote'\"",
        "[glob]*?",
        "back\\slash",
        "λ",
        "1\x1c2",
    ];
    let functions = comparison_functions();
    let program = format!(
        "set -eu\n{functions}\nregistry=$1\nheld_claim_names=$2\n\
         requested=$(cat)\n\
         if closures_overlap \"$requested\" inventory lexical; then\n\
           printf \"overlap\\n\"\n\
         else\n\
           printf \"disjoint\\n\"\n\
         fi\n"
    );

    for_each_shell(|shell| {
        let mut rng = XorShift64(104_105);
        for iteration in 0..120 {
            let f = InventoryFixture::new(shell);
            let group_count = rng.range(2, 6);
            let mut groups: Vec<Vec<String>> = Vec::with_capacity(group_count);
            for _ in 0..group_count {
                let n = rng.range(1, 7);
                let mut g = Vec::with_capacity(n);
                for _ in 0..n {
                    let depth = rng.range(1, 5);
                    let mut path = String::new();
                    for _ in 0..depth {
                        path.push('/');
                        let idx = rng.range(0, components.len() - 1);
                        path.push_str(components[idx]);
                    }
                    g.push(path);
                }
                groups.push(g);
            }
            let mut wanted = groups.pop().unwrap();
            if iteration % 3 == 0 {
                let child = format!("{}/child", wanted.last().unwrap());
                groups.last_mut().unwrap().push(child);
            }
            if iteration % 11 == 0 {
                wanted.push("/".to_string());
            }
            let names: Vec<String> = groups
                .iter()
                .enumerate()
                .map(|(i, roots)| {
                    f.record(&format!("{i:x}"), roots, "claim", None)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            let mut child = Command::new(shell)
                .args([
                    "-c",
                    &program,
                    "comparison",
                    f.registry.to_str().unwrap(),
                    &names.join("\n"),
                ])
                .env("LC_ALL", "C")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&body(&wanted))
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(0),
                "shell={shell} iter={iteration} stderr:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let all_held: Vec<String> = groups.into_iter().flatten().collect();
            let expected: &[u8] = if reference_overlap(&wanted, &all_held) {
                b"overlap\n"
            } else {
                b"disjoint\n"
            };
            assert_eq!(
                output.stdout, expected,
                "shell={shell} iter={iteration} wanted={wanted:?}"
            );
        }
    });
}

#[test]
fn single_record_comparator_retains_its_original_contract() {
    let functions = comparison_functions();
    let program = format!(
        "set -eu\n{functions}\nrequested=$(cat)\n\
         if closures_overlap \"$requested\" file \"$1\"; then\n\
           printf \"overlap\\n\"\n\
         else\n\
           printf \"disjoint\\n\"\n\
         fi\n"
    );
    let cases: &[(&[u8], Option<&[u8]>)] = &[
        (b"/aa\n/b/cc\n", Some(b"disjoint\n")),
        (b"/aa\n/b/c/child\n", Some(b"overlap\n")),
        (b"/\n", Some(b"overlap\n")),
        (b"/bad", None),
        (b"/a\0b\n", None),
        (b"RCH_HELD_RECORD_BEGIN\n", None),
    ];
    let wanted = vec!["/a".to_string(), "/b/c".to_string()];

    for_each_shell(|shell| {
        for (content, expected) in cases {
            let f = InventoryFixture::new(shell);
            let held = f.root.join("held.roots");
            std::fs::write(&held, content).unwrap();
            let mut child = Command::new(shell)
                .args(["-c", &program, "comparison", held.to_str().unwrap()])
                .env("LC_ALL", "C")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&body(&wanted))
                .unwrap();
            let output = child.wait_with_output().unwrap();
            match expected {
                None => assert_status(&output, 73),
                Some(stdout) => {
                    assert_eq!(
                        output.status.code(),
                        Some(0),
                        "stderr:\n{}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    assert_eq!(output.stdout, *stdout);
                }
            }
        }
    });
}
