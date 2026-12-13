//! Native one-shot admission tests for the production Linux worker supervisor.
//!
//! Only policy discovery and explicit scheduling/failure injection are adapted.
//! The production `mkdir`, child launch, records, payload, watchdog, and
//! cancellation run on real processes and files. This does not qualify live
//! SSH, mixed-version writers, power-loss durability, or systemd containment.
//! Fixtures are retained.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT as PROTOCOL;
use rustix::process::{Pid, Signal, kill_process_group};

const CORE: &str = include_str!("../src/remote_process.sh");
const LAUNCH: &str = include_str!("../src/remote_scoped_launch.sh");

const PAYLOAD_SH: &str = r#"
set -eu
root=$1
mode=$2
status=$3
printf '%s\n' "$$" >> "$root/executions"
printf 'started' > "$root/started"
if [ "$mode" = hold ]; then
    while [ ! -e "$root/release" ]; do
        sleep 0.01
    done
fi
printf 'verified-fixture-output' > "$root/artifact"
exit "$status"
"#;

fn quote_protocol_source(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for ch in source.chars() {
        match ch {
            '!' => out.push_str("${rch_literal_bang}"),
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn replace_protocol_source(protocol: &str, before: &str, after: &str) -> String {
    let encoded = quote_protocol_source(before);
    assert_eq!(
        protocol.matches(&encoded).count(),
        1,
        "expected exactly one quoted production source fragment"
    );
    protocol.replacen(&encoded, &quote_protocol_source(after), 1)
}

fn protocol(slow_parent: bool, pause_before_child: bool, extra: &str) -> String {
    let mut source = replace_protocol_source(
        PROTOCOL,
        CORE,
        &format!("{CORE}\nrch_policy_select_file() {{ rch_policy_file=; }}\n"),
    );
    let mut adapted = LAUNCH.to_owned();
    if slow_parent {
        // Delegate the original clock unchanged; delay only the observer so
        // record publication races are deterministic on the unmodified source.
        assert_eq!(
            adapted.matches("rch_scope_launch_clock() {").count(),
            1,
            "clock fixture no longer matches production"
        );
        adapted = adapted.replace("rch_scope_launch_clock() {", "rch_fixture_clock() {");
        adapted.push_str(
            r#"
rch_scope_launch_clock() {
    if [ "$0" = rch-build ]; then sleep 0.15; fi
    rch_fixture_clock
}
"#,
        );
    }
    if pause_before_child {
        assert_eq!(
            adapted.matches("rch_scope_launch_save_input() {").count(),
            1,
            "input fixture no longer matches production"
        );
        adapted = adapted.replace(
            "rch_scope_launch_save_input() {",
            "rch_fixture_save_input() {",
        );
        adapted.push_str(
            r#"
rch_scope_launch_save_input() {
    if [ "$0" = rch-build ]; then
        printf '%s\n' "$$" > "$RCH_BEFORE_CHILD"
        while :; do sleep 0.01; done
    fi
    rch_fixture_save_input
}
"#,
        );
    }
    adapted.push_str(extra);
    source = replace_protocol_source(&source, LAUNCH, &adapted);
    source
}

fn process_stat(pid: u32) -> Option<(u8, i32, u64)> {
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let pos = raw.windows(2).rposition(|w| w == b") ")?;
    let tail = std::str::from_utf8(&raw[pos + 2..]).ok()?;
    let fields: Vec<&str> = tail.split_whitespace().collect();
    if fields.len() <= 19 {
        return None;
    }
    let state = *fields[0].as_bytes().first()?;
    let pgrp: i32 = fields[2].parse().ok()?;
    let birth: u64 = fields[19].parse().ok()?;
    Some((state, pgrp, birth))
}

struct LaunchEntry {
    child: Child,
    out: PathBuf,
    err: PathBuf,
    reaped: bool,
}

impl Drop for LaunchEntry {
    fn drop(&mut self) {
        if !self.reaped {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
            }
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

#[derive(Default)]
struct StartOptions<'a> {
    record: Option<PathBuf>,
    job: Option<PathBuf>,
    mode: &'a str,
    status: i32,
    build: &'a str,
    script: Option<String>,
    env: Vec<(&'a str, String)>,
    gate: bool,
}

impl<'a> StartOptions<'a> {
    fn defaults() -> Self {
        Self {
            record: None,
            job: None,
            mode: "done",
            status: 7,
            build: "41",
            script: None,
            env: Vec::new(),
            gate: false,
        }
    }
}

struct Fixture {
    root: PathBuf,
    record: PathBuf,
    worker: PathBuf,
    shell: String,
    launch_index: usize,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("rch-launch-once-")
            .disable_cleanup(true)
            .tempdir()
            .expect("create retained protocol fixture");
        let root = dir.path().to_path_buf();
        let record = root.join("41.pgid");
        let worker = rch_common::testing::worker_binary();
        let shell = std::env::var("RCH_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
        Self {
            root,
            record,
            worker,
            shell,
            launch_index: 0,
        }
    }

    fn start(&mut self, opts: StartOptions<'_>) -> LaunchEntry {
        let record = opts.record.unwrap_or_else(|| self.record.clone());
        let job = opts.job.unwrap_or_else(|| self.root.clone());
        let index = self.launch_index;
        self.launch_index += 1;
        let out = self.root.join(format!("out-{index}"));
        let err = self.root.join(format!("err-{index}"));
        let out_file = File::create(&out).expect("create stdout log");
        let err_file = File::create(&err).expect("create stderr log");
        let mut program = opts.script.unwrap_or_else(|| protocol(false, false, ""));
        if opts.gate {
            program = format!(
                "printf \"%s\\n\" \"$$\" >> \"$RCH_GATE_READY\"\n\
                 while [ ! -e \"$RCH_LAUNCH_GATE\" ]; do sleep .01; done\n{program}"
            );
        }
        let mut cmd = Command::new(&self.worker);
        cmd.args([
            "setsid",
            "--",
            &self.shell,
            "-c",
            &program,
            "rch-build",
            record.to_str().expect("utf8 record"),
            "10",
            "RCH_TEST",
            opts.build,
            "/bin/sh",
            "-c",
            PAYLOAD_SH,
            "rch-payload",
            job.to_str().expect("utf8 job"),
            opts.mode,
            &opts.status.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .env("RCH_WKR_BIN", &self.worker)
        .env("LC_ALL", "C");
        for (k, v) in opts.env {
            cmd.env(k, v);
        }
        let child = cmd.spawn().expect("spawn supervised launch");
        LaunchEntry {
            child,
            out,
            err,
            reaped: false,
        }
    }

    fn start_default(&mut self) -> LaunchEntry {
        self.start(StartOptions::defaults())
    }

    fn wait_exit(&mut self, entry: &mut LaunchEntry) -> (i32, Vec<u8>, Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(15);
        let status = loop {
            if let Some(status) = entry.child.try_wait().expect("poll launch") {
                entry.reaped = true;
                break status;
            }
            if Instant::now() >= deadline {
                let _ = entry.child.kill();
                let _ = entry.child.wait();
                entry.reaped = true;
                panic!(
                    "launch timed out: root={} stdout={} stderr={}",
                    self.root.display(),
                    String::from_utf8_lossy(&fs::read(&entry.out).unwrap_or_default()),
                    String::from_utf8_lossy(&fs::read(&entry.err).unwrap_or_default()),
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let code = status
            .code()
            .unwrap_or_else(|| -status.signal().unwrap_or(0));
        (
            code,
            fs::read(&entry.out).expect("read stdout"),
            fs::read(&entry.err).expect("read stderr"),
        )
    }

    fn finish(&mut self, mut entry: LaunchEntry) -> (i32, Vec<u8>, Vec<u8>) {
        self.wait_exit(&mut entry)
    }

    fn wait_for(&self, mut predicate: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !predicate() {
            assert!(
                Instant::now() < deadline,
                "native launch did not reach the expected boundary (root={})",
                self.root.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn count(&self, root: Option<&Path>) -> usize {
        let path = root.unwrap_or(&self.root).join("executions");
        match fs::read(&path) {
            Ok(bytes) => bytes
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .count(),
            Err(_) => 0,
        }
    }

    fn retained(&self) -> BTreeMap<String, (u64, u32, String)> {
        let mut result = BTreeMap::new();
        let mut stack = Vec::new();
        for entry in fs::read_dir(&self.root).expect("read root") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("41.pgid") {
                stack.push(entry.path());
            }
        }
        while let Some(item) = stack.pop() {
            let meta = fs::symlink_metadata(&item).expect("lstat retained");
            let data = if meta.is_file() && !meta.is_symlink() {
                fs::read(&item).expect("read retained file")
            } else {
                Vec::new()
            };
            let digest = blake3::hash(&data).to_hex().to_string();
            let rel = item
                .strip_prefix(&self.root)
                .expect("relative path")
                .to_string_lossy()
                .into_owned();
            result.insert(rel, (meta.ino(), meta.mode(), digest));
            if meta.is_dir() && !meta.is_symlink() {
                for child in fs::read_dir(&item).expect("read retained dir") {
                    stack.push(child.expect("retained child").path());
                }
            }
        }
        result
    }

    fn refused(&mut self, entry: LaunchEntry) {
        let (code, out, err) = self.finish(entry);
        assert_eq!(
            code,
            255,
            "stderr={} workload_executions={}",
            String::from_utf8_lossy(&err),
            self.count(None)
        );
        assert_eq!(out, b"");
        assert!(
            String::from_utf8_lossy(&err).contains("RCH_SCOPED_LAUNCH_ALREADY_OWNED"),
            "stderr={}",
            String::from_utf8_lossy(&err)
        );
        assert!(
            !String::from_utf8_lossy(&err).contains("IDENTITY_UNAVAILABLE"),
            "a duplicate must not authorize setup fallback: stderr={}",
            String::from_utf8_lossy(&err)
        );
    }

    fn supervisor_dirs(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.root)
            .expect("read root")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".supervisor."))
            })
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // The production watchdog gets a chance to observe its lost parent.
        // Only a still-birth-matching test-owned record is a cleanup target.
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("pgid") {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.is_file() || meta.is_symlink() {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                let fields: Vec<&str> = text.trim().split(':').collect();
                if fields.len() != 5 || fields[0] != "RCH_REMOTE_PROCESS_V1" {
                    continue;
                }
                let (Ok(pid_u32), Ok(birth)) = (fields[3].parse::<u32>(), fields[4].parse::<u64>())
                else {
                    continue;
                };
                let deadline = Instant::now() + Duration::from_secs(3);
                while let Some((state, _, observed_birth)) = process_stat(pid_u32) {
                    if matches!(state, b'Z' | b'X' | b'x') || observed_birth != birth {
                        break;
                    }
                    if Instant::now() >= deadline {
                        if let Some(pid) = Pid::from_raw(pid_u32 as i32) {
                            let _ = kill_process_group(pid, Signal::KILL);
                        }
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
}

#[test]
fn completed_job_is_not_reexecuted_or_overwritten() {
    let mut f = Fixture::new();
    let scripted = protocol(true, false, "");
    let first = f.start(StartOptions {
        script: Some(scripted.clone()),
        ..StartOptions::defaults()
    });
    assert_eq!(f.finish(first).0, 7);
    let before = f.retained();
    let dup = f.start(StartOptions {
        script: Some(scripted),
        ..StartOptions::defaults()
    });
    f.refused(dup);
    assert_eq!(f.count(None), 1);
    assert_eq!(f.retained(), before);
}

#[test]
fn changed_policy_cannot_turn_a_duplicate_into_safe_fallback() {
    let mut f = Fixture::new();
    let first = f.start_default();
    assert_eq!(f.finish(first).0, 7);
    let before = f.retained();
    let dup = f.start(StartOptions {
        script: Some(protocol(
            false,
            false,
            "\nrch_policy_select_file() { return 1; }\n",
        )),
        ..StartOptions::defaults()
    });
    f.refused(dup);
    assert_eq!(f.count(None), 1);
    assert_eq!(f.retained(), before);
}

#[test]
fn fresh_policy_refusal_starts_no_workload_and_keeps_its_claim() {
    let mut f = Fixture::new();
    let refusal = protocol(false, false, "\nrch_policy_select_file() { return 1; }\n");
    let first = f.start(StartOptions {
        script: Some(refusal),
        ..StartOptions::defaults()
    });
    let (code, out, err) = f.finish(first);
    assert_eq!(code, 125, "stderr={}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"");
    assert!(
        String::from_utf8_lossy(&err).contains("IDENTITY_UNAVAILABLE"),
        "stderr={}",
        String::from_utf8_lossy(&err)
    );
    assert!(!f.record.exists());
    let second = f.start_default();
    f.refused(second);
    assert_eq!(f.count(None), 0);
}

#[test]
fn simultaneous_supervisors_start_exactly_one_workload() {
    let mut f = Fixture::new();
    let gate = f.root.join("gate");
    let ready = f.root.join("gate-ready");
    let mut attempts = Vec::with_capacity(12);
    for _ in 0..12 {
        let entry = f.start(StartOptions {
            gate: true,
            env: vec![
                ("RCH_LAUNCH_GATE", gate.to_string_lossy().into_owned()),
                ("RCH_GATE_READY", ready.to_string_lossy().into_owned()),
            ],
            ..StartOptions::defaults()
        });
        attempts.push(entry);
    }
    f.wait_for(|| {
        fs::read_to_string(&ready)
            .map(|s| s.lines().count() == 12)
            .unwrap_or(false)
    });
    fs::write(&gate, b"").expect("open launch gate");
    let mut codes: Vec<i32> = attempts.into_iter().map(|a| f.finish(a).0).collect();
    codes.sort_unstable();
    let mut expected = vec![7];
    expected.extend(std::iter::repeat_n(255, 11));
    assert_eq!(codes, expected);
    assert_eq!(f.count(None), 1);
    assert_eq!(f.supervisor_dirs().len(), 1);
    assert!(
        fs::read_to_string(&f.record)
            .expect("read record")
            .starts_with("RCH_REMOTE_PROCESS_V1:41:")
    );
}

#[test]
fn active_owner_and_its_record_survive_a_duplicate() {
    let mut f = Fixture::new();
    let mut first = f.start(StartOptions {
        mode: "hold",
        ..StartOptions::defaults()
    });
    f.wait_for(|| f.root.join("started").exists());
    let before = fs::read(&f.record).expect("read record");
    let leader: u32 = std::str::from_utf8(&before)
        .expect("utf8 record")
        .trim()
        .split(':')
        .nth(3)
        .expect("leader field")
        .parse()
        .expect("leader pid");
    let dup = f.start_default();
    f.refused(dup);
    assert!(first.child.try_wait().expect("poll active owner").is_none());
    let state = process_stat(leader).expect("leader alive").0;
    assert!(!matches!(state, b'Z' | b'X' | b'x'));
    assert_eq!(fs::read(&f.record).expect("record after dup"), before);
    assert_eq!(f.count(None), 1);
    fs::write(f.root.join("release"), b"").expect("release active owner");
    assert_eq!(f.finish(first).0, 7);
}

#[test]
fn retired_record_does_not_erase_the_retained_launch_claim() {
    let mut f = Fixture::new();
    let first = f.start_default();
    assert_eq!(f.finish(first).0, 7);
    let retained = f.root.join("retired-record");
    fs::rename(&f.record, &retained).expect("retire record");
    let before = f.retained();
    let dup = f.start_default();
    f.refused(dup);
    assert_eq!(f.count(None), 1);
    assert!(!f.record.exists());
    assert_eq!(f.retained(), before);
    assert!(
        fs::read_to_string(&retained)
            .expect("read retired")
            .starts_with("RCH_REMOTE_PROCESS_V1:41:")
    );
}

#[test]
fn lost_supervisor_before_record_publication_cannot_be_replayed() {
    let mut f = Fixture::new();
    let paused = f.root.join("before-child");
    let mut first = f.start(StartOptions {
        script: Some(protocol(false, true, "")),
        env: vec![("RCH_BEFORE_CHILD", paused.to_string_lossy().into_owned())],
        ..StartOptions::defaults()
    });
    f.wait_for(|| paused.exists());
    assert!(!f.record.exists());
    first.child.kill().expect("kill paused supervisor");
    assert_eq!(f.finish(first).0, -9);
    let before = f.retained();
    let replay = f.start_default();
    f.refused(replay);
    assert_eq!(f.count(None), 0);
    assert_eq!(f.retained(), before);
}

#[test]
fn lost_supervisor_after_start_is_not_permission_for_another_attempt() {
    let mut f = Fixture::new();
    let mut first = f.start(StartOptions {
        mode: "hold",
        ..StartOptions::defaults()
    });
    f.wait_for(|| f.root.join("started").exists());
    let text = fs::read_to_string(&f.record).expect("read record");
    let fields: Vec<&str> = text.trim().split(':').collect();
    let leader: u32 = fields[3].parse().expect("leader pid");
    let birth: u64 = fields[4].parse().expect("leader birth");
    first.child.kill().expect("kill supervisor");
    assert_eq!(f.finish(first).0, -9);
    let dup = f.start_default();
    f.refused(dup);
    assert_eq!(f.count(None), 1);
    f.wait_for(|| match process_stat(leader) {
        None => true,
        Some((state, _, observed_birth)) => {
            matches!(state, b'Z' | b'X' | b'x') || observed_birth != birth
        }
    });
}

#[test]
fn legacy_record_is_preserved_without_creating_a_new_control_directory() {
    let mut f = Fixture::new();
    fs::write(&f.record, "retained legacy ownership\n").expect("write legacy record");
    let before = f.retained();
    let dup = f.start_default();
    f.refused(dup);
    assert_eq!(f.retained(), before);
    assert_eq!(f.count(None), 0);
    assert!(f.supervisor_dirs().is_empty());
}

#[test]
fn symlink_directory_and_fifo_records_refuse_without_following() {
    let mut f = Fixture::new();
    let target = f.root.join("target");
    fs::write(&target, "untouched").expect("write target");
    for (index, kind) in ["symlink", "dangling", "directory", "fifo"]
        .into_iter()
        .enumerate()
    {
        let path = f.root.join(format!("{index}.pgid"));
        match kind {
            "symlink" => symlink(&target, &path).expect("symlink record"),
            "dangling" => symlink(f.root.join("absent"), &path).expect("dangling record"),
            "directory" => fs::create_dir(&path).expect("dir record"),
            "fifo" => {
                let st = Command::new("mkfifo").arg(&path).status().expect("mkfifo");
                assert!(st.success(), "mkfifo failed");
            }
            _ => unreachable!(),
        }
        let before = fs::symlink_metadata(&path).expect("lstat record").ino();
        let entry = f.start(StartOptions {
            record: Some(path.clone()),
            ..StartOptions::defaults()
        });
        f.refused(entry);
        assert_eq!(
            fs::symlink_metadata(&path).expect("lstat after").ino(),
            before
        );
        let control = PathBuf::from(format!("{}.supervisor.v1", path.display()));
        assert!(!control.exists() && fs::symlink_metadata(&control).is_err());
    }
    assert_eq!(
        fs::read_to_string(&target).expect("read target"),
        "untouched"
    );
    assert!(!f.root.join("absent").exists());
    assert_eq!(f.count(None), 0);
}

#[test]
fn existing_control_directory_file_or_alias_is_never_adopted() {
    let mut f = Fixture::new();
    let target = f.root.join("foreign-control");
    fs::create_dir(&target).expect("create foreign-control");
    let sentinel = target.join("sentinel");
    fs::write(&sentinel, "untouched").expect("write sentinel");
    for (index, kind) in ["directory", "file", "symlink", "dangling"]
        .into_iter()
        .enumerate()
    {
        let path = f.root.join(format!("control-{index}.pgid"));
        let control = PathBuf::from(format!("{}.supervisor.v1", path.display()));
        match kind {
            "directory" => fs::create_dir(&control).expect("dir control"),
            "file" => fs::write(&control, "foreign file").expect("file control"),
            "symlink" => symlink(&target, &control).expect("symlink control"),
            "dangling" => symlink(f.root.join("absent"), &control).expect("dangling control"),
            _ => unreachable!(),
        }
        let before = fs::symlink_metadata(&control).expect("lstat control").ino();
        let entry = f.start(StartOptions {
            record: Some(path.clone()),
            ..StartOptions::defaults()
        });
        f.refused(entry);
        assert_eq!(
            fs::symlink_metadata(&control).expect("lstat after").ino(),
            before
        );
        assert!(!path.exists() && fs::symlink_metadata(&path).is_err());
    }
    assert_eq!(
        fs::read_to_string(&sentinel).expect("read sentinel"),
        "untouched"
    );
    assert_eq!(f.count(None), 0);
}

#[test]
fn distinct_record_identities_can_run_independently() {
    let mut f = Fixture::new();
    let jobs = [f.root.join("one"), f.root.join("two")];
    for job in &jobs {
        fs::create_dir(job).expect("create job dir");
    }
    let mut entries = Vec::new();
    for (i, job) in jobs.iter().enumerate() {
        let build = format!("{}", 41 + i);
        let entry = f.start(StartOptions {
            record: Some(f.root.join(format!("distinct-{i}.pgid"))),
            job: Some(job.clone()),
            mode: "hold",
            build: &build,
            ..StartOptions::defaults()
        });
        entries.push(entry);
    }
    f.wait_for(|| jobs.iter().all(|j| j.join("started").exists()));
    for entry in &mut entries {
        assert!(entry.child.try_wait().expect("poll distinct").is_none());
    }
    for job in &jobs {
        fs::write(job.join("release"), b"").expect("release job");
    }
    let codes: Vec<i32> = entries.into_iter().map(|e| f.finish(e).0).collect();
    assert_eq!(codes, vec![7, 7]);
    let counts: Vec<usize> = jobs.iter().map(|j| f.count(Some(j))).collect();
    assert_eq!(counts, vec![1, 1]);
}

#[test]
fn legacy_record_arriving_during_claim_creation_refuses_before_child() {
    let mut f = Fixture::new();
    let extra = r#"
mkdir() {
    command mkdir "$@" || return $?
    printf '%s\n' late-owner > "$RCH_LATE_RECORD"
}
"#;
    let entry = f.start(StartOptions {
        script: Some(protocol(false, false, extra)),
        env: vec![("RCH_LATE_RECORD", f.record.to_string_lossy().into_owned())],
        ..StartOptions::defaults()
    });
    f.refused(entry);
    assert_eq!(
        fs::read_to_string(&f.record).expect("read late record"),
        "late-owner\n"
    );
    assert_eq!(f.count(None), 0);
}

#[test]
fn ambiguous_claim_creation_is_retained_and_never_retried() {
    let mut f = Fixture::new();
    let extra = r#"
mkdir() { command mkdir "$@" || return $?; return 1; }
"#;
    let first = f.start(StartOptions {
        script: Some(protocol(false, false, extra)),
        ..StartOptions::defaults()
    });
    f.refused(first);
    let before = f.retained();
    let second = f.start_default();
    f.refused(second);
    assert_eq!(f.retained(), before);
    assert_eq!(f.count(None), 0);
}
