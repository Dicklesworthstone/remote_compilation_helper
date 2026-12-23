//! One framed, read-only status census per bounded group of source roots.
//!
//! The embedded shell memoizes only within a request and only by worktree,
//! never by origin URL (linked worktrees can have different dirty states).
//! Root bytes travel on stdin, outside the shell/SSH argument-size limit.

use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rch_common::WorkerConfig;
use rch_common::ssh::capture_control_output;
use tokio::time::Instant;

use super::super::ssh::{run_offload_ssh_command_with_stdin, wrap_remote_source_activity};

const SCRIPT: &str = include_str!("status_probe.sh");
const MAX_ROOTS: usize = 64;
const MAX_PATH_BYTES: usize = 16_384;
const MAX_RESPONSE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Clean,
    Dirty,
    Unavailable,
}

fn request(roots: &[PathBuf]) -> Result<Vec<u8>> {
    ensure!(roots.len() <= MAX_ROOTS, "too many repository status roots");
    let mut payload = String::from("RCH_REPO_STATUS_REQUEST_V1\n");
    for root in roots {
        let bytes = root.as_os_str().as_bytes();
        ensure!(
            bytes.first() == Some(&b'/') && bytes.len() <= MAX_PATH_BYTES && !bytes.contains(&0),
            "repository status requires a bounded, absolute non-NUL path"
        );
        for byte in bytes {
            // POSIX printf %b accepts this exact five-byte octal form. It is
            // data, never source text or eval; non-UTF-8 and final LF survive.
            write!(&mut payload, "\\0{byte:03o}")?;
        }
        payload.push('\n');
    }
    payload.push_str("RCH_REPO_STATUS_REQUEST_END\n");
    Ok(payload.into_bytes())
}

fn response(bytes: &[u8], expected: usize) -> Result<Vec<Status>> {
    ensure!(
        expected <= MAX_ROOTS && bytes.len() <= MAX_RESPONSE_BYTES,
        "repository status response exceeded its bound"
    );
    let text = std::str::from_utf8(bytes).context("invalid repository status response encoding")?;
    let text = text
        .strip_suffix('\n')
        .context("unterminated repository status response")?;
    let mut lines = text.split('\n');
    ensure!(
        lines.next() == Some("RCH_REPO_STATUS_V1"),
        "invalid repository status header"
    );
    let mut states = Vec::with_capacity(expected);
    for index in 0..expected {
        let prefix = format!("{index} ");
        let value = lines
            .next()
            .and_then(|line| line.strip_prefix(&prefix))
            .context("missing or misordered repository status root")?;
        states.push(match value {
            "clean" => Status::Clean,
            "dirty" => Status::Dirty,
            "unavailable" => Status::Unavailable,
            _ => anyhow::bail!("unknown repository status verdict"),
        });
    }
    let footer = format!("RCH_REPO_STATUS_END {expected}");
    ensure!(
        lines.next() == Some(footer.as_str()) && lines.next().is_none(),
        "incomplete or contradictory repository status census"
    );
    Ok(states)
}

fn command() -> String {
    format!("sh -c {}", shell_escape::escape(SCRIPT.into()))
}

fn budget(count: usize) -> Duration {
    // Preserve the old aggregate allowance of ten seconds per root; merging
    // transport must not turn a large, valid closure into a ten-second job.
    Duration::from_secs(10 * u64::try_from(count.min(MAX_ROOTS)).unwrap_or(64))
}

fn unsuitable(roots: &[PathBuf], states: Vec<Status>) -> Vec<(PathBuf, String)> {
    roots
        .iter()
        .zip(states)
        .filter_map(|(root, state)| match state {
            Status::Clean => None,
            Status::Dirty => Some((root.clone(), "dirty".to_string())),
            Status::Unavailable => Some((
                root.clone(),
                "git status unavailable (not a worktree or status failed)".to_string(),
            )),
        })
        .collect()
}

fn local_command() -> tokio::process::Command {
    let mut command = tokio::process::Command::new("sh");
    command.arg("-c").arg(SCRIPT);
    command
}

async fn local_batch(
    mut command: tokio::process::Command,
    roots: &[PathBuf],
    allowance: Duration,
) -> Result<Vec<Status>> {
    let deadline = Instant::now()
        .checked_add(allowance)
        .context("invalid local repository status census deadline")?;
    let payload = request(roots)?;
    // Git and its ordinary helpers share the shell's owned process group.
    // Timeout, overflow and caller cancellation must stop them together. Keep
    // the leader unreaped until both bounded streams reach natural EOF, so an
    // exited shell cannot leave a pipe holder behind or authorize a partial
    // census. The same deadline includes input upload and process completion.
    let output = capture_control_output(
        &mut command,
        Some(&payload),
        MAX_RESPONSE_BYTES,
        MAX_RESPONSE_BYTES,
        deadline,
    )
    .await
    .map_err(|error| {
        let context = if error.kind() == std::io::ErrorKind::TimedOut {
            "local repository status census timed out"
        } else {
            "cannot collect local repository status census"
        };
        anyhow::Error::new(error).context(context)
    })?;
    ensure!(
        output.status.success(),
        "local repository status census failed: {}",
        output.status
    );
    response(&output.stdout, roots.len())
}

pub(super) async fn local(roots: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut rejected = Vec::new();
    for batch in roots.chunks(MAX_ROOTS) {
        let states = local_batch(local_command(), batch, budget(batch.len())).await?;
        rejected.extend(unsuitable(batch, states));
    }
    Ok(rejected)
}

pub(super) async fn remote(
    worker: &WorkerConfig,
    roots: &[PathBuf],
    source_identity: Option<&str>,
) -> Result<Vec<(PathBuf, String)>> {
    let mut rejected = Vec::new();
    for batch in roots.chunks(MAX_ROOTS) {
        let payload = request(batch)?;
        let command = match source_identity {
            Some(identity) => wrap_remote_source_activity(&command(), identity)?,
            None => command(),
        };
        let observed = async {
            let output =
                run_offload_ssh_command_with_stdin(worker, &command, &payload, budget(batch.len()))
                    .await?;
            ensure!(
                output.status.success(),
                "repository status census did not complete: {:?}",
                output.status.code()
            );
            response(&output.stdout, batch.len())
        }
        .await;
        match observed {
            Ok(states) => rejected.extend(unsuitable(batch, states)),
            // The complete activity remains owned on an uncertain transport or
            // malformed completion. Never continue into the mutating adapter.
            Err(error) if source_identity.is_some() => {
                return Err(error.context(
                    "remote repository census unconfirmed; source cancellation required",
                ));
            }
            Err(error) => {
                // The legacy unowned diagnostic path may skip repo_updater and
                // use direct synchronization, but cannot label partial data clean.
                rejected.extend(batch.iter().map(|root| {
                    (
                        root.clone(),
                        format!("repository status unavailable: {error}"),
                    )
                }));
            }
        }
    }
    Ok(rejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn request_preserves_opaque_roots_without_shell_interpretation() {
        let path = PathBuf::from(std::ffi::OsString::from_vec(b"/a'\xff\n".to_vec()));
        let encoded = request(&[path]).unwrap();
        assert_eq!(
            encoded,
            b"RCH_REPO_STATUS_REQUEST_V1\n\\0057\\0141\\0047\\0377\\0012\nRCH_REPO_STATUS_REQUEST_END\n"
        );
        assert!(request(&[PathBuf::from("relative")]).is_err());
        assert!(request(&[PathBuf::from("/a\0b")]).is_err());
        assert!(request(&vec![PathBuf::from("/root"); MAX_ROOTS + 1]).is_err());
        assert!(request(&[PathBuf::from(format!("/{}", "a".repeat(MAX_PATH_BYTES)))]).is_err());
    }

    #[test]
    fn complete_response_preserves_every_input_in_order() {
        assert_eq!(
            response(
                b"RCH_REPO_STATUS_V1\n0 clean\n1 dirty\n2 unavailable\nRCH_REPO_STATUS_END 3\n",
                3
            )
            .unwrap(),
            [Status::Clean, Status::Dirty, Status::Unavailable]
        );
        assert!(
            response(b"RCH_REPO_STATUS_V1\nRCH_REPO_STATUS_END 0\n", 0)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn no_partial_extra_or_forged_response_can_prove_cleanliness() {
        for bytes in [
            b"".as_slice(),
            b"RCH_REPO_STATUS_V1\n0 clean\n",
            b"RCH_REPO_STATUS_V1\n1 clean\nRCH_REPO_STATUS_END 1\n",
            b"RCH_REPO_STATUS_V1\n0 clean\n0 clean\nRCH_REPO_STATUS_END 1\n",
            b"RCH_REPO_STATUS_V1\n0 clean\nRCH_REPO_STATUS_END 2\n",
            b"RCH_REPO_STATUS_V1\n0 clean\nRCH_REPO_STATUS_END 1",
            b"RCH_REPO_STATUS_V1\n0 clean\nRCH_REPO_STATUS_END 1\nextra\n",
            b"RCH_REPO_STATUS_V1\n0 clean\r\nRCH_REPO_STATUS_END 1\n",
            b"RCH_REPO_STATUS_V1\n0 clean\0\nRCH_REPO_STATUS_END 1\n",
            b"RCH_REPO_STATUS_V1\n0 unknown\nRCH_REPO_STATUS_END 1\n",
        ] {
            assert!(response(bytes, 1).is_err(), "{bytes:?}");
        }
        assert!(response(&vec![b'x'; MAX_RESPONSE_BYTES + 1], 1).is_err());
    }

    #[test]
    fn unavailable_rows_block_the_adapter_just_like_dirty_rows() {
        let roots = ["/a", "/b", "/c"].map(PathBuf::from);
        let rejected = unsuitable(
            &roots,
            vec![Status::Clean, Status::Unavailable, Status::Dirty],
        );
        assert_eq!(rejected.len(), 2);
        assert_eq!(rejected[0].0, roots[1]);
        assert_eq!(rejected[1], (roots[2].clone(), "dirty".to_string()));
        assert_eq!(budget(17), Duration::from_secs(170));
    }

    #[test]
    fn production_shell_matches_the_live_git_reference() {
        shell_probe_tests::run_all();
    }

    mod shell_probe_tests {
        use super::{SCRIPT, Status, response};
        use std::collections::BTreeMap;
        use std::ffi::OsString;
        use std::fs::{self, Permissions};
        use std::io::{Read, Write};
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::path::{Path, PathBuf};
        use std::process::{Command, Output, Stdio};
        use std::time::{Duration, Instant};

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

        fn encode_raw_request(roots: &[&[u8]]) -> Vec<u8> {
            let mut payload = String::from("RCH_REPO_STATUS_REQUEST_V1\n");
            for root in roots {
                for &byte in *root {
                    use std::fmt::Write as _;
                    write!(&mut payload, "\\0{byte:03o}").unwrap();
                }
                payload.push('\n');
            }
            payload.push_str("RCH_REPO_STATUS_REQUEST_END\n");
            payload.into_bytes()
        }

        fn encode_paths_request(roots: &[&Path]) -> Vec<u8> {
            let slices: Vec<&[u8]> = roots.iter().map(|p| p.as_os_str().as_bytes()).collect();
            encode_raw_request(&slices)
        }

        fn run_with_stdin(
            mut cmd: Command,
            stdin_data: &[u8],
            timeout: Duration,
            label: &str,
        ) -> Output {
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|err| panic!("spawn {label}: {err}"));
            let mut stdin = child.stdin.take().expect("piped stdin");
            let data = stdin_data.to_vec();
            let writer = std::thread::spawn(move || {
                let _ = stdin.write_all(&data);
            });
            let mut stdout = child.stdout.take().expect("piped stdout");
            let mut stderr = child.stderr.take().expect("piped stderr");
            let out_reader = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf);
                buf
            });
            let err_reader = std::thread::spawn(move || {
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
                        let _ = writer.join();
                        let out = out_reader.join().unwrap_or_default();
                        let err = err_reader.join().unwrap_or_default();
                        panic!(
                            "{label} timed out after {timeout:?}\nstdout={}\nstderr={}",
                            String::from_utf8_lossy(&out),
                            String::from_utf8_lossy(&err)
                        );
                    }
                }
            };
            let _ = writer.join();
            let stdout = out_reader.join().expect("stdout reader");
            let stderr = err_reader.join().expect("stderr reader");
            Output {
                status,
                stdout,
                stderr,
            }
        }

        fn parse_probe_response(output: &Output, count: usize, label: &str) -> Vec<Status> {
            assert!(
                output.status.success(),
                "{label}: status={:?} stdout={} stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            response(&output.stdout, count).unwrap_or_else(|err| {
                panic!(
                    "{label}: invalid probe response: {err}\nstdout={:?}",
                    String::from_utf8_lossy(&output.stdout)
                )
            })
        }

        fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
            !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
        }

        fn collect_tree_snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
            fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let entry = entry.unwrap();
                    let path = entry.path();
                    let meta = fs::symlink_metadata(&path).unwrap();
                    if meta.is_dir() {
                        walk(base, &path, out);
                    } else if meta.is_file() {
                        let rel = path.strip_prefix(base).unwrap().to_path_buf();
                        out.insert(rel, fs::read(&path).unwrap());
                    }
                }
            }
            let mut snapshot = BTreeMap::new();
            walk(root, root, &mut snapshot);
            snapshot
        }

        struct Fixture {
            _temp: tempfile::TempDir,
            root: PathBuf,
            tools: PathBuf,
            trace: PathBuf,
            script_path: PathBuf,
            git_bin: PathBuf,
            shell: PathBuf,
            env: BTreeMap<String, String>,
        }

        impl Fixture {
            fn new(shell: PathBuf) -> Self {
                // Place the fixture under canonical /tmp rather than ambient
                // TMPDIR so non-repo test directories never sit beneath a
                // remote worker's `.rch-target-*` inside a `.git` checkout.
                let tmp_base = fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"));
                let temp = tempfile::Builder::new()
                    .prefix("rch-status-census-")
                    .tempdir_in(&tmp_base)
                    .expect("create status probe fixture");
                let root = temp.path().to_path_buf();
                let home = root.join("home");
                let tools = root.join("tools");
                fs::create_dir(&home).unwrap();
                fs::create_dir(&tools).unwrap();

                let script_path = root.join("status_probe.sh");
                fs::write(&script_path, SCRIPT).unwrap();

                let git_bin = find_in_path("git").expect("git is required for status probe tests");
                let trace = root.join("status-calls");
                let mut env: BTreeMap<String, String> = std::env::vars()
                    .filter(|(k, _)| !k.starts_with("GIT_"))
                    .collect();
                env.insert("HOME".to_owned(), home.to_string_lossy().into_owned());
                env.insert(
                    "XDG_CONFIG_HOME".to_owned(),
                    home.to_string_lossy().into_owned(),
                );
                env.insert("LC_ALL".to_owned(), "C".to_owned());
                let old_path = env.get("PATH").cloned().unwrap_or_default();
                env.insert("PATH".to_owned(), format!("{}:{old_path}", tools.display()));
                env.insert(
                    "STATUS_TRACE".to_owned(),
                    trace.to_string_lossy().into_owned(),
                );

                let fixture = Self {
                    _temp: temp,
                    root,
                    tools,
                    trace,
                    script_path,
                    git_bin,
                    shell,
                    env,
                };
                let git_str = fixture.git_bin.to_str().expect("UTF-8 git path");
                fixture.write_tool(
                    "git",
                    &format!(
                        "#!/bin/sh\nfor arg do\n\
                         case \"$arg\" in status) printf 'status\\n' >> \"$STATUS_TRACE\";; esac\n\
                         done\nexec {} \"$@\"\n",
                        posix_quote(git_str)
                    ),
                );
                fixture
            }

            fn write_tool(&self, name: &str, body: &str) {
                let path = self.tools.join(name);
                fs::write(&path, body).unwrap();
                fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
            }

            fn git(&self, dir: &Path, args: &[&str]) {
                let output = Command::new(&self.git_bin)
                    .arg("-C")
                    .arg(dir)
                    .args(args)
                    .env_clear()
                    .envs(&self.env)
                    .output()
                    .expect("run git in fixture");
                assert!(
                    output.status.success(),
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&output.stderr)
                );
            }

            fn repository(&self, name: &str) -> PathBuf {
                let repo = self.root.join(name);
                fs::create_dir(&repo).unwrap();
                self.git(&repo, &["init", "-q"]);
                self.git(&repo, &["config", "user.name", "RCH fixture"]);
                self.git(&repo, &["config", "user.email", "fixture@invalid"]);
                fs::write(repo.join("tracked"), b"original\n").unwrap();
                fs::write(repo.join(".gitignore"), "ignored*\n").unwrap();
                self.git(&repo, &["add", "--all"]);
                self.git(&repo, &["commit", "-qm", "fixture"]);
                repo
            }

            fn probe_paths(
                &self,
                roots: &[&Path],
                env_override: Option<&BTreeMap<String, String>>,
                label: &str,
            ) -> Output {
                let payload = encode_paths_request(roots);
                self.probe_payload(&payload, env_override, label)
            }

            fn probe_payload(
                &self,
                payload: &[u8],
                env_override: Option<&BTreeMap<String, String>>,
                label: &str,
            ) -> Output {
                let mut cmd = Command::new(&self.shell);
                cmd.arg(&self.script_path)
                    .env_clear()
                    .envs(env_override.unwrap_or(&self.env));
                run_with_stdin(
                    cmd,
                    payload,
                    Duration::from_secs(20),
                    &format!("{} ({label})", self.shell.display()),
                )
            }

            fn reference(
                &self,
                roots: &[&Path],
                env_override: Option<&BTreeMap<String, String>>,
            ) -> Vec<Status> {
                let mut ref_env = env_override.unwrap_or(&self.env).clone();
                ref_env.insert("GIT_OPTIONAL_LOCKS".to_owned(), "0".to_owned());
                let mut results = Vec::with_capacity(roots.len());
                for &root in roots {
                    let output = Command::new("git")
                        .arg("-C")
                        .arg(root)
                        .args(["status", "--porcelain"])
                        .env_clear()
                        .envs(&ref_env)
                        .output()
                        .expect("run reference git status");
                    let state = if !output.status.success() {
                        Status::Unavailable
                    } else if output.stdout.iter().any(|b| !b.is_ascii_whitespace()) {
                        Status::Dirty
                    } else {
                        Status::Clean
                    };
                    results.push(state);
                }
                results
            }

            fn calls(&self) -> usize {
                fs::read_to_string(&self.trace).map_or(0, |text| text.lines().count())
            }
        }

        fn run_suite_for_shell(shell: &Path) {
            // 1. nested_worktree_scans_once_with_same_live_reference_results
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let owned: Vec<PathBuf> = (0..17)
                    .map(|i| {
                        let p = repo.join(format!("member-{i}"));
                        fs::create_dir(&p).unwrap();
                        p
                    })
                    .collect();
                let roots: Vec<&Path> = owned.iter().map(PathBuf::as_path).collect();
                let expected = f.reference(&roots, None);
                let baseline_calls = f.calls();
                let actual = parse_probe_response(
                    &f.probe_paths(&roots, None, "nested_worktree"),
                    roots.len(),
                    "nested_worktree",
                );
                assert_eq!(expected, vec![Status::Clean; 17]);
                assert_eq!(actual, expected);
                assert_eq!(baseline_calls, 17);
                assert_eq!(f.calls() - baseline_calls, 1);
            }

            // 2. dirt_anywhere_in_worktree_is_reported_for_all_members
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let a = repo.join("a");
                let b = repo.join("b");
                fs::create_dir(&a).unwrap();
                fs::create_dir(&b).unwrap();
                let roots = [a.as_path(), b.as_path()];
                for (name, stage) in [("untracked", false), ("tracked", false), ("tracked", true)] {
                    fs::write(repo.join(name), b"changed\n").unwrap();
                    if stage {
                        f.git(&repo, &["add", "tracked"]);
                    }
                    let expected = f.reference(&roots, None);
                    let before = f.calls();
                    let actual = parse_probe_response(
                        &f.probe_paths(&roots, None, "dirt_anywhere"),
                        2,
                        "dirt_anywhere",
                    );
                    assert_eq!(actual, expected);
                    assert_eq!(expected, [Status::Dirty, Status::Dirty]);
                    assert_eq!(f.calls() - before, 1);
                }
            }

            // 3. ignored_paths_do_not_make_worktree_dirty
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                fs::write(repo.join("ignored-output"), "not a source change").unwrap();
                let roots = [repo.as_path()];
                let actual = parse_probe_response(
                    &f.probe_paths(&roots, None, "ignored_paths"),
                    1,
                    "ignored_paths",
                );
                assert_eq!(actual, f.reference(&roots, None));
                assert_eq!(f.reference(&roots, None), [Status::Clean]);
            }

            // 4. separate_repositories_and_linked_worktrees_stay_independent
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let other = f.repository("other");
                let linked = f.root.join("linked");
                f.git(
                    &repo,
                    &[
                        "worktree",
                        "add",
                        "--detach",
                        linked.to_str().unwrap(),
                        "HEAD",
                    ],
                );
                fs::write(linked.join("tracked"), b"linked only\n").unwrap();
                let roots = [
                    repo.as_path(),
                    other.as_path(),
                    linked.as_path(),
                    repo.as_path(),
                    linked.as_path(),
                ];
                let expected = f.reference(&roots, None);
                let before = f.calls();
                let actual = parse_probe_response(
                    &f.probe_paths(&roots, None, "separate_repos"),
                    roots.len(),
                    "separate_repos",
                );
                assert_eq!(actual, expected);
                assert_eq!(
                    expected,
                    [
                        Status::Clean,
                        Status::Clean,
                        Status::Dirty,
                        Status::Clean,
                        Status::Dirty,
                    ]
                );
                assert_eq!(f.calls() - before, 3);
            }

            // 5. missing_bare_and_nonrepositories_are_never_clean
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let empty = f.root.join("empty");
                fs::create_dir(&empty).unwrap();
                let bare = f.root.join("bare");
                fs::create_dir(&bare).unwrap();
                f.git(&bare, &["init", "--bare", "-q"]);
                let missing = f.root.join("missing");
                let roots = [
                    empty.as_path(),
                    missing.as_path(),
                    bare.as_path(),
                    repo.as_path(),
                ];
                let actual = parse_probe_response(
                    &f.probe_paths(&roots, None, "missing_bare"),
                    roots.len(),
                    "missing_bare",
                );
                assert_eq!(actual, f.reference(&roots, None));
                assert_eq!(
                    actual,
                    [
                        Status::Unavailable,
                        Status::Unavailable,
                        Status::Unavailable,
                        Status::Clean,
                    ]
                );
            }

            // 6. opaque_paths_quotes_globs_and_trailing_newlines_roundtrip
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo quote' [*]\\\n\n");
                let mut odd_bytes = repo.as_os_str().as_bytes().to_vec();
                odd_bytes.extend_from_slice(b"/member-\xff-\n");
                let odd = PathBuf::from(OsString::from_vec(odd_bytes));
                fs::create_dir(&odd).unwrap();
                let roots = [repo.as_path(), odd.as_path()];
                let expected = f.reference(&roots, None);
                let before = f.calls();
                let actual = parse_probe_response(
                    &f.probe_paths(&roots, None, "opaque_clean"),
                    2,
                    "opaque_clean",
                );
                assert_eq!(actual, expected);
                assert_eq!(expected, [Status::Clean, Status::Clean]);
                assert_eq!(f.calls() - before, 1);

                let mut dirty_file_bytes = odd.as_os_str().as_bytes().to_vec();
                dirty_file_bytes.extend_from_slice(b"/changed\nRCH_GIT_STATUS_SUCCESS");
                fs::write(
                    PathBuf::from(OsString::from_vec(dirty_file_bytes)),
                    b"source",
                )
                .unwrap();
                let dirty = parse_probe_response(
                    &f.probe_paths(&roots, None, "opaque_dirty"),
                    2,
                    "opaque_dirty",
                );
                assert_eq!(dirty, [Status::Dirty, Status::Dirty]);
            }

            // 7. symbolic_aliases_share_the_same_worktree_scan
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let alias = f.root.join("alias");
                symlink(&repo, &alias).unwrap();
                let roots = [alias.as_path(), repo.as_path()];
                let before = f.calls();
                let actual = parse_probe_response(
                    &f.probe_paths(&roots, None, "symlink_alias"),
                    2,
                    "symlink_alias",
                );
                assert_eq!(actual, [Status::Clean, Status::Clean]);
                assert_eq!(f.calls() - before, 1);
            }

            // 8. memo_never_survives_a_request
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let roots = [repo.as_path(), repo.as_path()];
                assert_eq!(
                    parse_probe_response(&f.probe_paths(&roots, None, "memo_1"), 2, "memo_1"),
                    [Status::Clean, Status::Clean]
                );
                fs::write(repo.join("tracked"), b"next request changed\n").unwrap();
                assert_eq!(
                    parse_probe_response(&f.probe_paths(&roots, None, "memo_2"), 2, "memo_2"),
                    [Status::Dirty, Status::Dirty]
                );
                assert_eq!(f.calls(), 2);
            }

            // 9. git_environment_overrides_disable_cross_root_memoization
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let sub = repo.join("member");
                fs::create_dir(&sub).unwrap();
                let mut env = f.env.clone();
                env.insert(
                    "GIT_INDEX_FILE".to_owned(),
                    repo.join(".git/index").to_string_lossy().into_owned(),
                );
                let roots = [repo.as_path(), sub.as_path()];
                let before = f.calls();
                let actual = parse_probe_response(
                    &f.probe_paths(&roots, Some(&env), "git_env_override"),
                    2,
                    "git_env_override",
                );
                assert_eq!(actual, f.reference(&roots, Some(&env)));
                assert_eq!(f.calls() - before, 4);
            }

            // 10. request_framing_and_encoding_errors_never_acknowledge_completion
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let valid = encode_paths_request(&[repo.as_path()]);
                let valid_str = String::from_utf8(valid.clone()).unwrap();
                let v2 = valid_str.replace("REQUEST_V1", "REQUEST_V2").into_bytes();
                let end_idx = valid_str.find("RCH_REPO_STATUS_REQUEST_END").unwrap();
                let truncated = valid[..end_idx].to_vec();
                let mut with_suffix = valid.clone();
                with_suffix.extend_from_slice(b"suffix");
                let mut with_extra_nl = valid.clone();
                with_extra_nl.push(b'\n');
                let mut raw_nul = valid.clone();
                raw_nul.insert(end_idx - 1, 0);
                let mut nul_suffix = valid.clone();
                nul_suffix.push(0);
                let too_many = encode_paths_request(&vec![repo.as_path(); 65]);
                let relative = encode_raw_request(&[b"relative"]);
                let with_nul = encode_raw_request(&[b"/nul\x00path"]);
                let backslash_c =
                    b"RCH_REPO_STATUS_REQUEST_V1\n\\c\nRCH_REPO_STATUS_REQUEST_END\n".to_vec();

                for (name, payload) in [
                    ("empty", Vec::new()),
                    ("v2", v2),
                    ("truncated", truncated),
                    ("suffix", with_suffix),
                    ("extra_nl", with_extra_nl),
                    ("unterminated_footer", valid[..valid.len() - 1].to_vec()),
                    ("raw_nul", raw_nul),
                    ("nul_suffix", nul_suffix),
                    ("65_roots", too_many),
                    ("relative", relative),
                    ("nul", with_nul),
                    ("backslash_c", backslash_c),
                ] {
                    let result = f.probe_payload(&payload, None, name);
                    assert_eq!(
                        result.status.code(),
                        Some(73),
                        "{name}: stdout={} stderr={}",
                        String::from_utf8_lossy(&result.stdout),
                        String::from_utf8_lossy(&result.stderr)
                    );
                    assert!(
                        !bytes_contains(&result.stdout, b"RCH_REPO_STATUS_END"),
                        "{name}: unexpected completion marker"
                    );
                    assert_eq!(f.calls(), 0, "{name}: Git status ran before validation");
                }
            }

            // A Git helper can read stdin. Neither rev-parse nor status may
            // consume the next root or the request terminator (#120, #132).
            {
                let f = Fixture::new(shell.to_path_buf());
                let clean = f.repository("clean");
                let dirty = f.repository("dirty");
                fs::write(dirty.join("tracked"), b"changed\n").unwrap();
                f.write_tool(
                    "git",
                    &format!(
                        "#!/bin/sh\nif IFS= read -r line; then exit 65; fi\nexec {} \"$@\"\n",
                        posix_quote(f.git_bin.to_str().unwrap())
                    ),
                );
                let roots = [clean.as_path(), dirty.as_path(), clean.as_path()];
                assert_eq!(
                    parse_probe_response(
                        &f.probe_paths(&roots, None, "git_stdin"),
                        roots.len(),
                        "git_stdin"
                    ),
                    [Status::Clean, Status::Dirty, Status::Clean]
                );
            }

            // 11. empty_and_maximum_batches_have_exact_denominators
            {
                let f = Fixture::new(shell.to_path_buf());
                assert!(
                    parse_probe_response(
                        &f.probe_paths(&[], None, "empty_batch"),
                        0,
                        "empty_batch"
                    )
                    .is_empty()
                );
                let repo = f.repository("repo");
                let max_roots = vec![repo.as_path(); 64];
                assert_eq!(
                    parse_probe_response(
                        &f.probe_paths(&max_roots, None, "max_batch"),
                        64,
                        "max_batch"
                    ),
                    vec![Status::Clean; 64]
                );
                assert_eq!(f.calls(), 1);
            }

            // 12. failed_status_is_not_memoized_or_misreported_as_clean
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let git_str = f.git_bin.to_str().unwrap();
                f.write_tool(
                    "git",
                    &format!(
                        "#!/bin/sh\nfor arg do\n\
                         case \"$arg\" in status) printf 'call\\n' >> \"$STATUS_TRACE\"; \
                         printf ' M tracked\\n'; exit 1;; esac\ndone\n\
                         exec {} \"$@\"\n",
                        posix_quote(git_str)
                    ),
                );
                let roots = [repo.as_path(), repo.as_path()];
                assert_eq!(
                    parse_probe_response(
                        &f.probe_paths(&roots, None, "failed_status"),
                        2,
                        "failed_status"
                    ),
                    [Status::Unavailable, Status::Unavailable]
                );
                assert_eq!(f.calls(), 2);
            }

            // 13. incomplete_or_failed_octet_encoder_refuses_before_reuse
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let roots = [repo.as_path(), repo.as_path()];
                for program in [
                    "exit 1",
                    "exit 0",
                    "printf '2f 61'; exit 1",
                    "printf '2f 61'",
                    "printf '*' ",
                ] {
                    f.write_tool("od", &format!("#!/bin/sh\n{program}\n"));
                    let result = f.probe_paths(&roots, None, program);
                    assert_eq!(result.status.code(), Some(73), "od={program}");
                    assert!(
                        !bytes_contains(&result.stdout, b"RCH_REPO_STATUS_END"),
                        "od={program}"
                    );
                }
            }

            // 14. read_only_census_preserves_source_and_git_index_bytes
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                fs::write(repo.join("tracked"), b"uncommitted content\n").unwrap();
                f.git(&repo, &["add", "tracked"]);
                let before = collect_tree_snapshot(&repo);
                let roots = vec![repo.as_path(); 17];
                assert_eq!(
                    parse_probe_response(
                        &f.probe_paths(&roots, None, "read_only_census"),
                        17,
                        "read_only_census"
                    ),
                    vec![Status::Dirty; 17]
                );
                let after = collect_tree_snapshot(&repo);
                assert_eq!(after, before);
            }

            // 15. failed_status_reducer_never_acknowledges_a_partial_census
            {
                let f = Fixture::new(shell.to_path_buf());
                let repo = f.repository("repo");
                let real_awk = find_in_path("awk").expect("awk is required");
                let real_awk_str = real_awk.to_str().unwrap();
                let roots = [repo.as_path()];
                for program in [
                    "exit 1",
                    "exit 0",
                    "printf clean; exit 1",
                    "printf 'clean\\ndirty\\n'",
                ] {
                    f.write_tool(
                        "awk",
                        &format!(
                            "#!/bin/sh\ncase \"$1\" in *RCH_GIT_STATUS_SUCCESS*) {program};; \
                             *) exec {} \"$@\";; esac\n",
                            posix_quote(real_awk_str)
                        ),
                    );
                    let result = f.probe_paths(&roots, None, program);
                    assert_eq!(
                        result.status.code(),
                        Some(73),
                        "awk={program} stdout={} stderr={}",
                        String::from_utf8_lossy(&result.stdout),
                        String::from_utf8_lossy(&result.stderr)
                    );
                    assert!(
                        !bytes_contains(&result.stdout, b"RCH_REPO_STATUS_END"),
                        "awk={program}"
                    );
                }
            }
        }

        pub(super) fn run_all() {
            let mut shells = vec![PathBuf::from("/bin/sh")];
            if let Some(bash) = find_in_path("bash") {
                shells.push(bash);
            }
            for shell in &shells {
                run_suite_for_shell(shell);
            }
        }
    }

    #[tokio::test]
    async fn local_pipeline_observes_real_git_without_losing_unknown_roots() {
        let retained = tempfile::tempdir().unwrap().keep();
        let home = retained.join("home");
        std::fs::create_dir(&home).unwrap();
        let root = retained.join(std::ffi::OsString::from_vec(b"repo-'\xff\n".to_vec()));
        std::fs::create_dir(&root).unwrap();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let init = tokio::process::Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(&root)
            .env_clear()
            .env("PATH", &path)
            .env("HOME", &home)
            .kill_on_drop(true)
            .status()
            .await
            .unwrap();
        assert!(init.success());
        let member = root.join("member");
        std::fs::create_dir(&member).unwrap();
        let roots = [root.clone(), member, retained.join("missing")];
        for dirty in [false, true] {
            if dirty {
                std::fs::write(root.join("untracked"), b"new source\n").unwrap();
            }
            let mut command = local_command();
            command.env_clear().env("PATH", &path).env("HOME", &home);
            let states = local_batch(command, &roots, Duration::from_secs(5))
                .await
                .unwrap();
            let state = if dirty { Status::Dirty } else { Status::Clean };
            assert_eq!(states, [state, state, Status::Unavailable]);
            let rejected = unsuitable(&roots, states);
            assert_eq!(rejected.len(), if dirty { 3 } else { 1 });
            assert_eq!(rejected.last().unwrap().0, roots[2]);
        }
        assert!(local(&[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn local_pipeline_requires_successful_exit_and_bounded_complete_streams() {
        for script in [
            "cat >/dev/null; printf 'RCH_REPO_STATUS_V1\\n0 clean\\n'",
            "cat >/dev/null; printf 'RCH_REPO_STATUS_V1\\n0 clean\\nRCH_REPO_STATUS_END 1\\n'; exit 1",
            "cat >/dev/null; printf '%4097s' ''",
            "cat >/dev/null; printf '%4097s' '' >&2",
        ] {
            let mut command = tokio::process::Command::new("sh");
            command.arg("-c").arg(script);
            let result = local_batch(
                command,
                &[PathBuf::from("/fixture")],
                Duration::from_secs(2),
            )
            .await;
            assert!(result.is_err(), "{script}");
        }
    }

    #[tokio::test]
    async fn local_pipeline_deadline_drops_the_owned_stalled_process() {
        let mut command = tokio::process::Command::new("sh");
        // exec keeps the directly owned process as the stalled child, rather
        // than claiming an unqualified descendant/process-group kill policy.
        command.arg("-c").arg("exec sleep 30");
        let roots = [PathBuf::from("/fixture")];
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            local_batch(command, &roots, Duration::from_millis(50)),
        )
        .await
        .expect("local census escaped its deadline");
        assert!(format!("{:#}", result.unwrap_err()).contains("timed out"));
    }

    /// The status shell starts Git processes and may inherit a pipe-holding
    /// helper. A directly killed shell is not sufficient cleanup for either.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn local_pipeline_stops_descendants_on_timeout_abort_overflow_and_exit() {
        use rustix::process::{Pid, PidfdFlags, Signal, WaitId, WaitIdOptions};
        use std::os::fd::{AsFd, OwnedFd};

        struct Processes {
            leader: OwnedFd,
            descendant: OwnedFd,
        }

        impl Drop for Processes {
            fn drop(&mut self) {
                // Stable handles also clean up the failing regression without
                // signalling an unrelated process if a PID has been reused.
                let _ = rustix::process::pidfd_send_signal(&self.descendant, Signal::KILL);
                let _ = rustix::process::pidfd_send_signal(&self.leader, Signal::KILL);
            }
        }

        for mode in [
            "timeout",
            "abort",
            "stdout-overflow",
            "stderr-overflow",
            "pipe-holder",
            "complete",
        ] {
            let retained = tempfile::tempdir().unwrap().keep();
            let ready = retained.join("ready");
            let release = retained.join("release");
            let mut command = tokio::process::Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    r#"
cat >/dev/null || exit 91
if [ "$1" = complete ]; then
    sleep 60 >/dev/null 2>&1 &
else
    sleep 60 &
fi
descendant=$!
printf '%s %s\n' "$$" "$descendant" > "$2" || exit 92
# Outlast the five-second startup and three-second teardown assertions,
# but stop even if the test runner disappears before releasing the barrier.
attempt=0
while [ ! -e "$3" ]; do
    [ "$attempt" -lt 100 ] || exit 93
    sleep 0.1 || exit 94
    attempt=$((attempt + 1))
done
case "$1" in
    stdout-overflow) printf '%4097s' '';;
    stderr-overflow) printf '%4097s' '' >&2;;
    pipe-holder|complete)
        printf 'RCH_REPO_STATUS_V1\n0 clean\nRCH_REPO_STATUS_END 1\n'
        exit 0;;
esac
wait "$descendant"
"#,
                    "rch-status-fixture",
                    mode,
                ])
                .arg(&ready)
                .arg(&release);
            let roots = [PathBuf::from("/fixture")];
            let expires = matches!(mode, "timeout" | "pipe-holder");
            let allowance = Duration::from_secs(if expires { 2 } else { 30 });
            let mut census = Box::pin(local_batch(command, &roots, allowance));
            let identities = tokio::time::timeout(Duration::from_secs(5), async {
                let announced = async {
                    loop {
                        if let Ok(text) = std::fs::read_to_string(&ready)
                            && text.ends_with('\n')
                        {
                            break text
                                .split_whitespace()
                                .map(|pid| pid.parse::<i32>().unwrap())
                                .collect::<Vec<_>>();
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                };
                tokio::select! {
                    result = &mut census => panic!("{mode}: census ended before its fixture barrier: {result:?}"),
                    identities = announced => identities,
                }
            })
            .await
            .expect("the native status fixture must start both processes");
            assert_eq!(identities.len(), 2);
            let open = |pid| {
                rustix::process::pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty())
                    .unwrap()
            };
            let processes = Processes {
                leader: open(identities[0]),
                descendant: open(identities[1]),
            };
            let leader = tokio::io::unix::AsyncFd::new(processes.leader.as_fd()).unwrap();
            let descendant = tokio::io::unix::AsyncFd::new(processes.descendant.as_fd()).unwrap();
            assert!(
                rustix::process::waitid(
                    WaitId::PidFd(processes.leader.as_fd()),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                )
                .unwrap()
                .is_none(),
                "{mode}: the status shell must be alive before the tested transition"
            );

            if mode == "abort" {
                drop(census);
            } else {
                std::fs::write(&release, b"proceed").unwrap();
                let result = tokio::time::timeout(Duration::from_secs(5), &mut census)
                    .await
                    .expect("status collection must remain bounded");
                if mode == "complete" {
                    assert_eq!(result.unwrap(), [Status::Clean]);
                } else if expires {
                    assert!(
                        format!("{:#}", result.unwrap_err()).contains("timed out"),
                        "{mode}: an exited leader cannot confirm a pipe-holding descendant"
                    );
                } else {
                    assert!(result.is_err(), "{mode}: oversized output must refuse");
                }
                drop(census);
            }

            tokio::time::timeout(Duration::from_secs(3), async {
                let _ = tokio::try_join!(leader.readable(), descendant.readable()).unwrap();
                loop {
                    match rustix::process::waitid(
                        WaitId::PidFd(processes.leader.as_fd()),
                        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                    ) {
                        Err(rustix::io::Errno::CHILD) => break,
                        Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                        Err(error) => panic!("{mode}: observe status-shell reaping: {error}"),
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{mode}: status census leaked its shell or descendant"));
        }
    }

    #[tokio::test]
    async fn local_pipeline_refuses_invalid_roots_before_spawning() {
        let command = tokio::process::Command::new("/no-such-rch-status-fixture");
        let result = local_batch(
            command,
            &[PathBuf::from("relative")],
            Duration::from_secs(1),
        )
        .await;
        assert!(format!("{:#}", result.unwrap_err()).contains("absolute"));
    }
}
