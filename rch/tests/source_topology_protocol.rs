//! Registry/topology regressions against the compiled shell constants.
//! These exercise local worker protocol transactions with real kernel locks,
//! hashes, and durability barriers; no SSH fleet is contacted.
//! Namespace path behavior is covered by the common module and worker CLI tests.
#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

/// RAII child-process guard so assertion panics never leak background holders or spin loops.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child already reaped")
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
                        let status = cmd.status().expect("build rch-wkr for protocol tests");
                        assert!(status.success(), "cargo build -p rch-wkr failed: {status}");
                    }
                }
            }
            rch_common::testing::worker_binary()
        })
        .clone()
}

fn quote(value: &str) -> String {
    shell_escape::escape(value.into()).into_owned()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut digest, "{byte:02x}").unwrap();
    }
    digest
}

fn root_bytes(roots: &[PathBuf]) -> Vec<u8> {
    let unique: BTreeSet<String> = roots
        .iter()
        .map(|p| p.to_str().expect("utf-8 test path").to_string())
        .collect();
    let mut out = String::new();
    for root in unique {
        out.push_str(&root);
        out.push('\n');
    }
    out.into_bytes()
}

fn compiled_registry_script() -> String {
    format!(
        "{}\n{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        rch_common::stale_target_reap::SOURCE_CLAIM_RECORD_HELPERS,
        include_str!("../src/hook/source_claim_registry.sh")
    )
}

fn compiled_retry_script() -> String {
    format!(
        "{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        include_str!("../src/hook/source_claim_admission.sh")
    )
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "expected exit 0, got {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_accepted(output: &Output, expected_stdout: &[u8]) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, expected_stdout);
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr, got:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[derive(Debug, PartialEq, Eq)]
struct FileSnapshot {
    bytes: Vec<u8>,
    ino: u64,
    mtime_nsec: i128,
}

fn collect_inventory(root: &Path, dir: &Path, out: &mut BTreeMap<String, FileSnapshot>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            collect_inventory(root, &path, out);
        } else if meta.is_file() || meta.is_symlink() {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let bytes = if meta.is_symlink() {
                std::fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_vec()
            } else {
                std::fs::read(&path).unwrap()
            };
            out.insert(
                rel,
                FileSnapshot {
                    bytes,
                    ino: meta.ino(),
                    mtime_nsec: i128::from(meta.mtime()) * 1_000_000_000
                        + i128::from(meta.mtime_nsec()),
                },
            );
        }
    }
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

struct TopologyProtocolFixture {
    root: tempfile::TempDir,
    registry: PathBuf,
    canonical: PathBuf,
    alias: PathBuf,
    worker: PathBuf,
    tool_dir_counter: std::cell::Cell<usize>,
}

impl TopologyProtocolFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("topology fixture tempdir");
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let registry = root.path().join("registry");
        for subdir in ["", "released", "cancelled", "quarantine"] {
            let dir_path = registry.join(subdir);
            std::fs::create_dir_all(&dir_path).unwrap();
            std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(registry.join("metadata.lock"), b"").unwrap();
        let canonical = root.path().join("projects with spaces");
        let alias = root.path().join("dp");
        let worker = worker_binary();
        Self {
            root,
            registry,
            canonical,
            alias,
            worker,
            tool_dir_counter: std::cell::Cell::new(0),
        }
    }

    fn scope(&self) -> Vec<PathBuf> {
        vec![self.canonical.clone(), self.alias.clone()]
    }

    fn base_env(&self) -> Vec<(String, String)> {
        vec![
            ("LC_ALL".into(), "C".into()),
            (
                "RCH_WKR_BIN".into(),
                self.worker.to_string_lossy().into_owned(),
            ),
            (
                "PATH".into(),
                std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
            ),
        ]
    }

    fn fault_tools(&self, tools: &[(&str, String)]) -> Vec<(String, String)> {
        let idx = self.tool_dir_counter.get();
        self.tool_dir_counter.set(idx + 1);
        let dir = self.root.path().join(format!("tools-{idx}"));
        std::fs::create_dir(&dir).unwrap();
        for (name, body) in tools {
            let path = dir.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut env = self.base_env();
        let old_path = env
            .iter()
            .find(|(k, _)| k == "PATH")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        for (k, v) in &mut env {
            if k == "PATH" {
                *v = format!("{}:{old_path}", dir.display());
            }
            if k == "RCH_WKR_BIN" && tools.iter().any(|(name, _)| *name == "rch-wkr") {
                *v = dir.join("rch-wkr").to_string_lossy().into_owned();
            }
        }
        env
    }

    fn barrier_tools(&self, program: &str) -> Vec<(String, String)> {
        let wkr_body = format!(
            "if [ \"${{1-}}\" = file-sync ] && [ \"${{2-}}\" != probe ]; then\n\
               barrier() {{\n{program}\n  }}\n\
               barrier \"$3\" || exit\n\
             fi\n\
             exec {} \"$@\"",
            quote(self.worker.to_str().unwrap())
        );
        self.fault_tools(&[("rch-wkr", wkr_body), ("sync", "exit 97".to_string())])
    }

    fn build_flock_args(
        &self,
        operation: &str,
        token: &str,
        roots: &[PathBuf],
        extra: &[String],
    ) -> (Vec<String>, Vec<u8>) {
        let data = root_bytes(roots);
        let digest = sha256_hex(&data);
        let mut args = vec![
            "-x".into(),
            self.registry.join("metadata.lock").to_str().unwrap().into(),
            "sh".into(),
            "-c".into(),
            compiled_registry_script(),
            "rch-source-registry".into(),
            self.registry.to_str().unwrap().into(),
            token.into(),
            digest,
            operation.into(),
        ];
        args.extend(extra.iter().cloned());
        (args, data)
    }

    fn run_op(
        &self,
        operation: &str,
        token: &str,
        roots: &[PathBuf],
        extra: &[String],
        env: Option<&[(String, String)]>,
    ) -> Output {
        let (args, data) = self.build_flock_args(operation, token, roots, extra);
        let mut cmd = Command::new("flock");
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let env_pairs = env.map_or_else(|| self.base_env(), |slice| slice.to_vec());
        for (k, v) in env_pairs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn flock registry transaction");
        child.stdin.take().unwrap().write_all(&data).unwrap();
        child.wait_with_output().unwrap()
    }

    fn topology_commands(&self) -> (String, String) {
        let canonical = quote(self.canonical.to_str().unwrap());
        let alias = quote(self.alias.to_str().unwrap());
        let check = format!(
            "[ -d {canonical} ] && [ -L {alias} ] && \
             [ \"$(readlink -f -- {alias})\" = \"$(readlink -f -- {canonical})\" ]"
        );
        let create = format!(
            "set -eu; mkdir -p -- {canonical}; \
             if [ ! -e {alias} ] && [ ! -L {alias} ]; then \
             created=$(ln -s -- {canonical} {alias} 2>&1) || exit 44; fi; \
             printf \"RCH_TOPOLOGY_OK\\n\""
        );
        (check, create)
    }

    /// The operation production sends: the worker's own create-only command.
    fn native_create(&self) -> String {
        format!(
            "set -- create {} {}\n{}",
            quote(self.canonical.to_str().unwrap()),
            quote(self.alias.to_str().unwrap()),
            rch_common::source_namespace_paths::shell_script(include_str!(
                "../src/hook/source_namespace_paths.sh"
            )),
        )
    }

    fn topology(
        &self,
        token: &str,
        create_override: Option<&str>,
        env: Option<&[(String, String)]>,
    ) -> Output {
        let (check, default_create) = self.topology_commands();
        let create = create_override.unwrap_or(&default_create).to_string();
        self.run_op("topology", token, &self.scope(), &[check, create], env)
    }

    fn initialize(&self) {
        assert_accepted(&self.topology("cc", None, None), b"RCH_TOPOLOGY_OK\n");
        assert_eq!(
            std::fs::canonicalize(&self.alias).unwrap(),
            std::fs::canonicalize(&self.canonical).unwrap()
        );
    }

    fn inventory(&self) -> BTreeMap<String, FileSnapshot> {
        let mut out = BTreeMap::new();
        collect_inventory(&self.registry, &self.registry, &mut out);
        out
    }

    /// The first accepted request records which directories it flushed, and
    /// changes nothing else.
    fn assert_only_flushes_recorded_since(&self, before: &BTreeMap<String, FileSnapshot>) {
        let mut after = self.inventory();
        let records: Vec<_> = after
            .keys()
            .filter(|name| name.starts_with("durable-directories-"))
            .cloned()
            .collect();
        assert_eq!(records.len(), 1, "{records:?}");
        after.remove(&records[0]);
        assert_eq!(*before, after);
    }

    fn race_alias(&self, symlink_race: bool) {
        let other = self.root.path().join("unrelated live tree");
        std::fs::create_dir(&other).unwrap();
        let real_ln = which::which("ln").expect("locate ln binary");
        let real_ln_q = quote(real_ln.to_str().unwrap());
        let dest_q = quote(self.alias.to_str().unwrap());
        let create_race = if symlink_race {
            format!(
                "{real_ln_q} -s -- {} {dest_q}",
                quote(other.to_str().unwrap())
            )
        } else {
            format!("mkdir -- {dest_q}")
        };
        let body = format!("{create_race}\nexec {real_ln_q} \"$@\"");
        let env = self.fault_tools(&[("ln", body.clone()), ("gln", body)]);
        let result = self.topology("cc", None, Some(&env));
        assert_eq!(
            result.status.code(),
            Some(73),
            "stderr:\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(result.stdout.is_empty());
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&self.alias).unwrap().count(), 0);
        let keys: BTreeSet<String> = self.inventory().into_keys().collect();
        assert_eq!(keys, BTreeSet::from(["metadata.lock".to_string()]));
    }

    fn start_retry(&self, retry_seconds: u32) -> (ChildGuard, Vec<PathBuf>, PathBuf, PathBuf) {
        let roots = vec![self.canonical.join("repo")];
        assert_accepted(&self.run_op("acquire", "a1", &roots, &[], None), b"");
        let (args, data) = self.build_flock_args("try-acquire", "b1", &roots, &[]);
        let lock = self.root.path().join("source.lock");
        let counter = self.root.path().join("attempts");
        let joined_cmd = std::iter::once("flock".to_string())
            .chain(args)
            .map(|a| quote(&a))
            .collect::<Vec<_>>()
            .join(" ");
        let data_str = String::from_utf8(data).unwrap();
        let script = format!(
            "rch_source_attempt() {{ (\nset -eu\n\
             exec 9<>{lock_q}\nflock -x 9\n\
             printf 'attempt\\n' >> {counter_q}\n\
             exec {joined_cmd} <<'RCH_RETRY_ROOTS'\n\
             {data_str}RCH_RETRY_ROOTS\n); }}\n\
             rch_admission_retry_seconds={retry_seconds}\n{}",
            compiled_retry_script(),
            lock_q = quote(lock.to_str().unwrap()),
            counter_q = quote(counter.to_str().unwrap()),
        );
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in self.base_env() {
            cmd.env(k, v);
        }
        cmd.env("RCH_TIMING_SCALE", "1");
        let mut child = ChildGuard::new(cmd.spawn().expect("spawn retry worker"));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !counter.exists()
            && child.as_mut().try_wait().unwrap().is_none()
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(counter.exists(), "retry attempt did not start");
        (child, roots, lock, counter)
    }
}

#[test]
fn namespace_never_becomes_a_durable_build_claim() {
    let f = TopologyProtocolFixture::new();
    let before = f.inventory();
    f.initialize();
    f.assert_only_flushes_recorded_since(&before);
    assert_eq!(std::fs::read_dir(&f.canonical).unwrap().count(), 0);
}

#[test]
fn unrelated_repositories_coexist_through_the_shared_alias() {
    let f = TopologyProtocolFixture::new();
    f.initialize();
    let a = vec![f.canonical.join("a"), f.canonical.join("a/.rch-target")];
    let b = vec![f.alias.join("b"), f.alias.join("b/.rch-target")];
    assert_accepted(&f.run_op("try-acquire", "a1", &a, &[], None), b"");
    assert_accepted(&f.run_op("try-acquire", "b1", &b, &[], None), b"");
    assert_eq!(count_ext(&f.registry, "claim"), 2);
    for entry in std::fs::read_dir(&f.registry).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "claim") {
            let text = std::fs::read_to_string(&path).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert!(!lines.contains(&f.canonical.to_str().unwrap()));
            assert!(!lines.contains(&f.alias.to_str().unwrap()));
        }
    }
}

#[test]
fn sequential_repository_jobs_require_exact_release() {
    let f = TopologyProtocolFixture::new();
    f.initialize();
    let roots = vec![
        f.canonical.join("repo"),
        f.canonical.join("repo/.rch-target"),
    ];
    for token in ["01", "02", "03"] {
        assert_accepted(&f.run_op("try-acquire", token, &roots, &[], None), b"");
        assert_eq!(
            f.run_op("try-acquire", "ffff", &roots, &[], None)
                .status
                .code(),
            Some(75)
        );
        assert_accepted(&f.run_op("release", token, &roots, &[], None), b"");
    }
    assert_eq!(count_ext(&f.registry.join("released"), "claim"), 3);
}

#[test]
fn parent_child_alias_pool_and_dependency_overlaps_remain_exclusive() {
    let f = TopologyProtocolFixture::new();
    f.initialize();
    let roots = vec![
        f.canonical.join("repo/nested"),
        f.root.path().join("pools/shared"),
        f.canonical.join("dependency"),
    ];
    assert_accepted(&f.run_op("try-acquire", "a1", &roots, &[], None), b"");
    let before = f.inventory();
    let candidates = [
        f.canonical.join("repo"),
        f.canonical.join("repo/nested/child"),
        f.alias.join("repo/nested"),
        roots[1].clone(),
        roots[2].clone(),
    ];
    for candidate in candidates {
        assert_eq!(
            f.run_op(
                "try-acquire",
                "b1",
                std::slice::from_ref(&candidate),
                &[],
                None
            )
            .status
            .code(),
            Some(75),
            "candidate={}",
            candidate.display()
        );
        assert_eq!(
            f.run_op("acquire", "b1", std::slice::from_ref(&candidate), &[], None)
                .status
                .code(),
            Some(73),
            "candidate={}",
            candidate.display()
        );
    }
    assert_eq!(before, f.inventory());
}

/// Adding the one missing name beside an existing tree moves no file, so it
/// does not wait for builds below that tree (bd-v3n8d). Those builds stay
/// exclusive: a claim through the new name resolves to the same directories.
#[test]
fn missing_link_is_added_beside_repository_owners_and_keeps_them_exclusive() {
    for canonical_missing in [false, true] {
        let f = TopologyProtocolFixture::new();
        let physical = f.root.path().join("physical");
        std::fs::create_dir(&physical).unwrap();
        let (present, missing) = if canonical_missing {
            (&f.alias, &f.canonical)
        } else {
            (&f.canonical, &f.alias)
        };
        std::os::unix::fs::symlink(&physical, present).unwrap();
        // One owner works through the existing tree. The other was admitted
        // through the name that has since disappeared.
        for (token, root) in [("a1", physical.join("repo")), ("a2", missing.join("old"))] {
            assert_accepted(&f.run_op("acquire", token, &[root], &[], None), b"");
        }
        let before = f.inventory();
        assert_accepted(
            &f.topology("cc", Some(&f.native_create()), None),
            b"RCH_TOPOLOGY_OK\n",
        );
        assert_eq!(std::fs::canonicalize(missing).unwrap(), physical);
        assert_eq!(std::fs::read_dir(&physical).unwrap().count(), 0);
        f.assert_only_flushes_recorded_since(&before);
        let before = f.inventory();
        for base in [missing, &physical] {
            for owned in ["repo", "old"] {
                let busy = f.run_op("try-acquire", "b1", &[base.join(owned)], &[], None);
                assert_eq!(busy.status.code(), Some(75), "{}/{owned}", base.display());
            }
        }
        assert_eq!(before, f.inventory());
        assert_accepted(
            &f.run_op("try-acquire", "b1", &[missing.join("other")], &[], None),
            b"",
        );
    }
}

/// While a name is missing, one project can be claimed twice: below the missing
/// name and below the one that exists. The link would put both owners on one
/// tree, so it waits until one of them is gone.
#[test]
fn missing_link_waits_while_it_would_join_two_owners() {
    for canonical_missing in [false, true] {
        // The second owner may hold the same folder, one inside it or one around it.
        for (old, live) in [("x", "x"), ("x", "x/crate"), ("group/x", "group")] {
            let f = TopologyProtocolFixture::new();
            let physical = f.root.path().join("physical");
            std::fs::create_dir(&physical).unwrap();
            let (present, missing) = if canonical_missing {
                (&f.alias, &f.canonical)
            } else {
                (&f.canonical, &f.alias)
            };
            std::os::unix::fs::symlink(&physical, present).unwrap();
            let owners = [
                // Both spellings in one claim are one owner, not two.
                ("a1", vec![missing.join("both"), present.join("both")]),
                ("a2", vec![missing.join(old)]),
                ("a3", vec![present.join(live)]),
                // A similar name is another project.
                ("a4", vec![present.join("x2")]),
            ];
            for (token, roots) in &owners {
                assert_accepted(&f.run_op("acquire", token, roots, &[], None), b"");
            }
            let before = f.inventory();
            let refused = f.topology("cc", Some(&f.native_create()), None);
            let stderr = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(75), "{old} {live}: {stderr}");
            assert!(refused.stdout.is_empty());
            let missing_line = format!("RCH_SOURCE_TOPOLOGY_MISSING path={}\n", missing.display());
            assert!(stderr.starts_with(&missing_line), "{stderr}");
            assert!(
                stderr.contains("RCH_SOURCE_OVERLAP_OWNER identity=a2 ")
                    || stderr.contains("RCH_SOURCE_OVERLAP_OWNER identity=a3 "),
                "{stderr}"
            );
            assert!(std::fs::symlink_metadata(missing).is_err());
            assert_eq!(before, f.inventory());

            // The other claim may be abandoned. Alone it holds nothing up.
            let (token, roots) = &owners[2];
            assert_accepted(&f.run_op("release", token, roots, &[], None), b"");
            assert_accepted(
                &f.topology("cc", Some(&f.native_create()), None),
                b"RCH_TOPOLOGY_OK\n",
            );
            assert_eq!(std::fs::canonicalize(missing).unwrap(), physical);
        }
    }
}

/// A claim on the missing name itself or on its parent is a writer that can
/// create that name. With both names missing the whole tree is created, so a
/// claim anywhere below it still comes first.
#[test]
fn missing_namespace_waits_for_an_owner_of_what_it_creates() {
    for (canonical_exists, owner) in [
        (true, "dp"),
        (true, ""),
        (false, "projects with spaces/repo"),
    ] {
        let f = TopologyProtocolFixture::new();
        if canonical_exists {
            std::fs::create_dir(&f.canonical).unwrap();
        }
        let roots = vec![if owner.is_empty() {
            f.root.path().to_path_buf()
        } else {
            f.root.path().join(owner)
        }];
        assert_accepted(&f.run_op("acquire", "a1", &roots, &[], None), b"");
        let before = f.inventory();
        let refused = f.topology("cc", Some(&f.native_create()), None);
        assert_eq!(refused.status.code(), Some(75), "{owner}");
        assert!(refused.stdout.is_empty());
        // What is missing comes first. The owner after it lets an operator
        // find a claim that nobody releases.
        let stderr = String::from_utf8_lossy(&refused.stderr);
        let mut lines = stderr.lines();
        if !canonical_exists {
            // The roots are listed in sorted order: "dp" before "projects".
            let missing = format!("RCH_SOURCE_TOPOLOGY_MISSING path={}", f.alias.display());
            assert_eq!(lines.next(), Some(missing.as_str()), "{stderr}");
        }
        let missing = if canonical_exists {
            &f.alias
        } else {
            &f.canonical
        };
        assert_eq!(
            lines.next(),
            Some(format!("RCH_SOURCE_TOPOLOGY_MISSING path={}", missing.display()).as_str()),
            "{stderr}"
        );
        let named = lines.next().unwrap_or_default();
        assert!(
            named.starts_with("RCH_SOURCE_OVERLAP_OWNER identity=a1 held_since=2"),
            "{stderr}"
        );
        assert!(
            named.ends_with(&format!(" root={}", roots[0].display())),
            "{stderr}"
        );
        assert!(stderr.contains("unfinished overlapping source owner"));
        assert!(std::fs::symlink_metadata(&f.alias).is_err());
        assert_eq!(f.canonical.exists(), canonical_exists);
        assert_eq!(before, f.inventory());
        assert_accepted(&f.run_op("release", "a1", &roots, &[], None), b"");
        f.initialize();
    }
}

#[test]
fn healthy_namespace_does_not_need_parent_authority() {
    let f = TopologyProtocolFixture::new();
    f.initialize();
    assert_accepted(
        &f.run_op("acquire", "a1", &[f.canonical.join("a")], &[], None),
        b"",
    );
    let before = f.inventory();
    assert_accepted(
        &f.topology("cc", Some("exit 97"), None),
        b"RCH_TOPOLOGY_OK\n",
    );
    assert_eq!(before, f.inventory());
}

#[test]
fn legacy_broad_claim_is_not_rewritten_or_expired() {
    let f = TopologyProtocolFixture::new();
    f.initialize();
    let scope = f.scope();
    assert_accepted(&f.run_op("acquire", "a1", &scope, &[], None), b"");
    let before = f.inventory();
    assert_accepted(&f.topology("cc", None, None), b"RCH_TOPOLOGY_OK\n");
    assert_eq!(
        f.run_op("try-acquire", "b1", &[f.alias.join("unrelated")], &[], None)
            .status
            .code(),
        Some(75)
    );
    assert_eq!(before, f.inventory());
    assert_accepted(&f.run_op("release", "a1", &scope, &[], None), b"");
    assert_accepted(
        &f.run_op("try-acquire", "b1", &[f.alias.join("unrelated")], &[], None),
        b"",
    );
}

#[test]
fn successful_noop_mutator_cannot_acknowledge_missing_topology() {
    let f = TopologyProtocolFixture::new();
    let result = f.topology("cc", Some("printf \"RCH_TOPOLOGY_OK\\n\""), None);
    assert_eq!(result.status.code(), Some(73));
    assert!(result.stdout.is_empty());
    assert!(!f.canonical.exists());
    let keys: BTreeSet<String> = f.inventory().into_keys().collect();
    assert_eq!(keys, BTreeSet::from(["metadata.lock".to_string()]));
}

#[test]
fn mutator_stdout_is_not_a_success_acknowledgement() {
    let f = TopologyProtocolFixture::new();
    let result = f.topology("cc", Some("printf \"RCH_TOPOLOGY_OK\\n\"; exit 75"), None);
    assert_eq!(result.status.code(), Some(73));
    assert!(result.stdout.is_empty());
    let keys: BTreeSet<String> = f.inventory().into_keys().collect();
    assert_eq!(keys, BTreeSet::from(["metadata.lock".to_string()]));
}

#[test]
fn durability_failure_refuses_then_additive_setup_can_resume() {
    let f = TopologyProtocolFixture::new();
    let env = f.barrier_tools("exit 1");
    let result = f.topology("cc", None, Some(&env));
    assert_eq!(result.status.code(), Some(73));
    assert!(result.stdout.is_empty());
    assert!(
        std::fs::symlink_metadata(&f.alias)
            .unwrap()
            .file_type()
            .is_symlink(),
        "failed barriers must preserve additive setup"
    );
    let keys: BTreeSet<String> = f.inventory().into_keys().collect();
    assert_eq!(keys, BTreeSet::from(["metadata.lock".to_string()]));
    f.initialize();
}

#[test]
fn already_present_fast_path_reestablishes_durability() {
    let f = TopologyProtocolFixture::new();
    // The namespace is visible after the first refusal, but not yet durable.
    let failing = f.barrier_tools("exit 1");
    for _ in 0..2 {
        let result = f.topology("cc", None, Some(&failing));
        assert_eq!(result.status.code(), Some(73));
        assert!(result.stdout.is_empty());
        assert_eq!(
            std::fs::canonicalize(&f.alias).unwrap(),
            std::fs::canonicalize(&f.canonical).unwrap()
        );
    }
    // A finished confirmation does not make one that fails acceptable.
    f.initialize();
    let result = f.topology("cc", None, Some(&failing));
    assert_eq!(result.status.code(), Some(73));
    assert!(result.stdout.is_empty());
}

/// bd-uhk9u: the plain flushes run only where the worker cannot confirm.
#[test]
fn topology_is_confirmed_once_and_an_older_worker_flushes_as_before() {
    let f = TopologyProtocolFixture::new();
    let real = quote(f.worker.to_str().unwrap());
    let log = f.root.path().join("flushed");
    let worker = |confirm: &str| {
        f.fault_tools(&[(
            "rch-wkr",
            format!(
                "if [ \"${{1-}}\" = file-sync ]; then case \"${{2-}}\" in\n\
                 confirm) {confirm} ;;\n\
                 sync) printf '%s\\n' \"$3\" >> {} ;;\n\
                 esac; fi\n\
                 exec {real} \"$@\"",
                quote(log.to_str().unwrap()),
            ),
        )])
    };
    let physical = |path: &Path| std::fs::canonicalize(path).unwrap().display().to_string();
    let records = || {
        f.inventory()
            .into_iter()
            .filter(|(name, _)| name.starts_with("durable-directories-"))
            .collect::<Vec<_>>()
    };

    // An older worker refuses the operation. A foreign one may accept it.
    for confirm in ["exit 74", "exit 0", "echo rch-wkr file-sync v1; exit 0"] {
        let env = worker(confirm);
        assert_accepted(&f.topology("cc", None, Some(&env)), b"RCH_TOPOLOGY_OK\n");
        let canonical = physical(&f.canonical);
        let expected = [
            canonical.clone(),
            physical(f.canonical.parent().unwrap()),
            canonical,
            physical(f.alias.parent().unwrap()),
        ];
        let flushed = std::fs::read_to_string(&log).unwrap();
        assert_eq!(flushed.lines().collect::<Vec<_>>(), expected, "{confirm}");
        assert!(records().is_empty(), "{confirm}");
        std::fs::write(&log, "").unwrap();
    }

    // A flush that failed is final: the next one could succeed without cause.
    let env = worker("echo rch-wkr file-sync flush failed v1; exit 74");
    let result = f.topology("cc", None, Some(&env));
    assert_eq!(result.status.code(), Some(73));
    assert!(result.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "");

    let env = worker(":");
    let mut kept = Vec::new();
    for _ in 0..2 {
        assert_accepted(&f.topology("cc", None, Some(&env)), b"RCH_TOPOLOGY_OK\n");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "");
        kept.push(records());
    }
    assert_eq!(kept[0].len(), 1);
    assert_eq!(kept[0], kept[1]);
}

#[test]
fn raced_directory_never_receives_a_nested_symlink() {
    let f = TopologyProtocolFixture::new();
    f.race_alias(false);
}

#[test]
fn raced_symlink_never_writes_into_another_tree() {
    let f = TopologyProtocolFixture::new();
    f.race_alias(true);
}

#[test]
fn ready_and_new_claim_wait_for_complete_namespace_confirmation() {
    let f = TopologyProtocolFixture::new();
    let entered = f.root.path().join("entered");
    let gate = f.root.path().join("continue");
    let env = f.barrier_tools(&format!(
        "touch {}\n_i=0; while [ ! -e {} ] && [ \"$_i\" -lt 3000 ]; do sleep 0.01; _i=$((_i + 1)); done",
        quote(entered.to_str().unwrap()),
        quote(gate.to_str().unwrap())
    ));
    let (check, create) = f.topology_commands();
    let (init_args, init_data) = f.build_flock_args("topology", "a1", &f.scope(), &[check, create]);
    let mut init_cmd = Command::new("flock");
    init_cmd
        .args(&init_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        init_cmd.env(k, v);
    }
    let mut initializer = ChildGuard::new(init_cmd.spawn().expect("spawn topology initializer"));
    initializer
        .as_mut()
        .stdin
        .take()
        .unwrap()
        .write_all(&init_data)
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !entered.exists()
        && initializer.as_mut().try_wait().unwrap().is_none()
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        entered.exists(),
        "initialization skipped its durability barrier"
    );
    assert!(
        initializer.as_mut().try_wait().unwrap().is_none(),
        "initializer exited before namespace confirmation"
    );

    let (cont_args, cont_data) =
        f.build_flock_args("try-acquire", "b1", &[f.alias.join("repo")], &[]);
    let mut cont_cmd = Command::new("flock");
    cont_cmd
        .args(&cont_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in f.base_env() {
        cont_cmd.env(k, v);
    }
    let mut contender = ChildGuard::new(cont_cmd.spawn().expect("spawn contender"));
    contender
        .as_mut()
        .stdin
        .take()
        .unwrap()
        .write_all(&cont_data)
        .unwrap();

    std::thread::sleep(Duration::from_millis(80));
    assert!(
        contender.as_mut().try_wait().unwrap().is_none(),
        "admission crossed an unfinished namespace change"
    );
    assert_eq!(count_ext(&f.registry, "claim"), 0);

    std::fs::write(&gate, b"").unwrap();
    let init_out = initializer.wait_with_output().unwrap();
    assert_accepted(&init_out, b"RCH_TOPOLOGY_OK\n");
    let cont_out = contender.wait_with_output().unwrap();
    assert_accepted(&cont_out, b"");
    assert_eq!(count_ext(&f.registry, "claim"), 1);
}

#[test]
fn delayed_release_can_take_source_locks_between_retry_attempts() {
    let f = TopologyProtocolFixture::new();
    f.initialize();
    let (child, roots, lock, counter) = f.start_retry(10);
    let (rel_args, rel_data) = f.build_flock_args("release", "a1", &roots, &[]);
    let mut rel_cmd = Command::new("flock");
    rel_cmd
        .args(["-x", lock.to_str().unwrap(), "flock"])
        .args(&rel_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in f.base_env() {
        rel_cmd.env(k, v);
    }
    let mut rel_child = rel_cmd.spawn().unwrap();
    rel_child
        .stdin
        .take()
        .unwrap()
        .write_all(&rel_data)
        .unwrap();
    let rel_out = rel_child.wait_with_output().unwrap();
    assert_accepted(&rel_out, b"");

    let retry_out = child.wait_with_output().unwrap();
    assert_eq!(
        retry_out.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&retry_out.stderr)
    );
    assert!(retry_out.stdout.is_empty());
    let attempts = std::fs::read_to_string(&counter).unwrap();
    assert!(attempts.lines().count() >= 2, "attempts:\n{attempts}");
    assert_eq!(count_ext(&f.registry, "claim"), 1);
    assert_eq!(count_ext(&f.registry.join("released"), "claim"), 1);
}

#[test]
fn persistent_active_owner_expires_retry_without_stealing_it() {
    let f = TopologyProtocolFixture::new();
    f.initialize();
    let started = Instant::now();
    let (child, _roots, _lock, counter) = f.start_retry(2);
    let before = f.inventory();
    let retry_out = child.wait_with_output().unwrap();
    let elapsed = started.elapsed();
    assert_eq!(
        retry_out.status.code(),
        Some(75),
        "stderr:\n{}",
        String::from_utf8_lossy(&retry_out.stderr)
    );
    assert!(retry_out.stdout.is_empty());
    assert!(elapsed >= Duration::from_secs(2), "elapsed={elapsed:?}");
    assert!(elapsed < Duration::from_secs(10), "elapsed={elapsed:?}");
    let attempts = std::fs::read_to_string(&counter).unwrap();
    assert!(!attempts.lines().collect::<Vec<_>>().is_empty());
    assert_eq!(before, f.inventory());
}

struct NativeTopologyFixture {
    root: tempfile::TempDir,
    registry: PathBuf,
    canonical: PathBuf,
    alias: PathBuf,
    roots: String,
    digest: String,
}

impl NativeTopologyFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let registry = root.path().join("registry");
        for directory in ["", "released", "cancelled", "quarantine"] {
            std::fs::create_dir_all(registry.join(directory)).unwrap();
        }
        std::fs::write(registry.join("metadata.lock"), b"").unwrap();
        let canonical = root.path().join("canonical");
        let alias = root.path().join("alias");
        let roots = format!("{}\n{}\n", alias.display(), canonical.display());
        let digest = sha256_hex(roots.as_bytes());
        Self {
            root,
            registry,
            canonical,
            alias,
            roots,
            digest,
        }
    }

    fn arguments(&self, operation: &str, token: &str) -> Vec<String> {
        vec![
            "-w".into(),
            "5".into(),
            "-x".into(),
            self.registry.join("metadata.lock").to_str().unwrap().into(),
            "sh".into(),
            "-c".into(),
            compiled_registry_script(),
            "rch-native-topology-test".into(),
            self.registry.to_str().unwrap().into(),
            token.into(),
            self.digest.clone(),
            operation.into(),
        ]
    }

    fn operation(&self, operation: &str, token: &str) -> Output {
        let mut child = Command::new("flock")
            .args(self.arguments(operation, token))
            .env("RCH_WKR_BIN", worker_binary())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(self.roots.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn retry_command(&self) -> Command {
        let adapter = rch_common::source_namespace_paths::shell_script(include_str!(
            "../src/hook/source_namespace_paths.sh"
        ));
        let mut arguments = self.arguments("topology", "b1");
        for operation in ["check", "create"] {
            arguments.push(format!(
                "set -- {operation} {} {}\n{adapter}",
                quote(self.canonical.to_str().unwrap()),
                quote(self.alias.to_str().unwrap())
            ));
        }
        let invocation = arguments
            .iter()
            .map(|argument| quote(argument))
            .collect::<Vec<_>>()
            .join(" ");
        // The window runs from the first busy attempt through the owner's
        // release and the successful retry; success ends the loop at once.
        // 3 s ran out on an IO-saturated worker (2.1.46 gate), turning the
        // success into deadline-after-success.
        let program = format!(
            "rch_source_attempt() {{ (\nset +e\n\
             flock {invocation} <<'RCH_TOPOLOGY_TEST_ROOTS'\n{}\
             RCH_TOPOLOGY_TEST_ROOTS\n\
             status=$?\nprintf '%s\\n' \"$status\" >> {}\nexit \"$status\"\n\
             ); }}\nrch_admission_retry_seconds=30\n{}",
            self.roots,
            quote(self.root.path().join("attempts").to_str().unwrap()),
            compiled_retry_script(),
        );
        let mut command = Command::new("sh");
        command
            .args(["-c", &program])
            .env("RCH_WKR_BIN", worker_binary())
            .env("RCH_TIMING_SCALE", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn attempts(&self) -> String {
        std::fs::read_to_string(self.root.path().join("attempts")).unwrap_or_default()
    }

    fn assert_no_live_claims(&self) {
        assert!(std::fs::read_dir(&self.registry).unwrap().all(|entry| {
            let path = entry.unwrap().path();
            !matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("claim" | "pending")
            )
        }));
    }
}

#[test]
fn native_namespace_conflicts_do_not_retry_the_same_worker() {
    let fixture = NativeTopologyFixture::new();
    let physical = fixture.root.path().join("other");
    std::fs::create_dir(&fixture.canonical).unwrap();
    std::fs::create_dir(&physical).unwrap();
    std::os::unix::fs::symlink(&physical, &fixture.alias).unwrap();
    let output = fixture.retry_command().output().unwrap();
    assert_eq!(output.status.code(), Some(73));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("RCH_SOURCE_TOPOLOGY_INCOMPATIBLE: conflicting_alias_base")
    );
    assert_eq!(fixture.attempts(), "73\n");
    assert_eq!(std::fs::read_link(&fixture.alias).unwrap(), physical);
    fixture.assert_no_live_claims();
}

#[test]
fn native_namespace_retry_releases_metadata_lock_for_legacy_owner_release() {
    let fixture = NativeTopologyFixture::new();
    assert_success(&fixture.operation("acquire", "a1"));
    let mut child = fixture.retry_command().spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while fixture.attempts().is_empty() {
        if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "namespace retry never reported a completed busy attempt: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let no_paths_before_release =
        !fixture.canonical.exists() && std::fs::symlink_metadata(&fixture.alias).is_err();
    let released = fixture.operation("release", "a1");
    if !released.status.success() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert_success(&released);
    let output = child.wait_with_output().unwrap();
    assert_success(&output);
    assert!(no_paths_before_release);
    assert_eq!(output.stdout, b"RCH_TOPOLOGY_OK\n");
    let attempts = fixture.attempts();
    assert!(
        attempts.starts_with("75\n") && attempts.ends_with("0\n"),
        "{attempts}"
    );
    assert_eq!(
        std::fs::read_link(&fixture.alias).unwrap(),
        fixture.canonical
    );
    fixture.assert_no_live_claims();
    assert_eq!(count_ext(&fixture.registry.join("released"), "claim"), 1);
}
