//! Previous-boot recovery against the exact compiled worker protocol.
//!
//! A retained record's boot UUID is changed only in a private fixture to model
//! a previous boot. Current boot/namespace reads and PGID collisions are real;
//! negative observation failures and unavailable cgroups are explicit doubles.
//! No production function is copied. Only test-owned children are terminated
//! during cleanup.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, geteuid, getpgid};

const BOOT_PATH: &str = "/proc/sys/kernel/random/boot_id";
const OLD_BOOT: &str = "13572468-1234-4abc-8def-135724681357";
const OTHER_BOOT: &str = "24681357-abcd-4123-8567-246813572468";

const OBSERVERS: &str = r#"
kill() { printf 'signal\n' >> "$RCH_REBOOT_TRACE"; command kill "$@"; }
rch_scope_operation() { printf 'scope:%s\n' "$1" >> "$RCH_REBOOT_TRACE"; return 2; }
"#;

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

fn birth(pid: u32) -> u64 {
    let bytes = fs::read(format!("/proc/{pid}/stat")).expect("read /proc/<pid>/stat");
    let pos = bytes
        .windows(2)
        .rposition(|w| w == b") ")
        .expect("find stat comm terminator");
    let rest = std::str::from_utf8(&bytes[pos + 2..]).expect("UTF-8 stat tail");
    rest.split_whitespace()
        .nth(19)
        .expect("starttime field")
        .parse()
        .expect("numeric starttime")
}

#[derive(Debug, PartialEq, Eq)]
struct FileSnapshot {
    ino: u64,
    mode: u32,
    uid: u32,
    nlink: u64,
    bytes: Vec<u8>,
}

fn unchanged(path: &Path) -> FileSnapshot {
    let meta = fs::symlink_metadata(path).expect("lstat record");
    let bytes = fs::read(path).expect("read record bytes");
    FileSnapshot {
        ino: meta.ino(),
        mode: meta.mode(),
        uid: meta.uid(),
        nlink: meta.nlink(),
        bytes,
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    boot: String,
    bin: PathBuf,
    trace: PathBuf,
    shell: String,
    processes: Vec<Child>,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("rch-reboot-recovery-")
            .tempdir()
            .expect("create reboot recovery fixture");
        let root = temp.path().to_path_buf();
        let boot = fs::read_to_string(BOOT_PATH)
            .expect("read kernel boot_id")
            .trim()
            .to_owned();
        assert!(boot != OLD_BOOT && boot != OTHER_BOOT);

        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let real_ps = find_in_path("ps").expect("procps ps is required");
        let real_ps_str = real_ps.to_str().expect("UTF-8 ps path");
        let ps_wrapper = bin.join("ps");
        fs::write(
            &ps_wrapper,
            format!(
                "#!/bin/sh\nprintf 'census\\n' >> \"$RCH_REBOOT_TRACE\"\nexec {} \"$@\"\n",
                posix_quote(real_ps_str)
            ),
        )
        .unwrap();
        fs::set_permissions(&ps_wrapper, Permissions::from_mode(0o700)).unwrap();

        let trace = root.join("operations");
        let shell = std::env::var("RCH_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());

        Self {
            _temp: temp,
            root,
            boot,
            bin,
            trace,
            shell,
            processes: Vec::new(),
        }
    }

    fn group(&mut self) -> usize {
        let worker = rch_common::testing::worker_binary();
        let child = Command::new(&worker)
            .args(["setsid", "--", "/bin/sleep", "60"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn session-leader sleep group");
        let pid = Pid::from_child(&child);
        let deadline = Instant::now() + Duration::from_secs(3);
        while getpgid(Some(pid)).ok() != Some(pid) {
            assert!(
                Instant::now() < deadline,
                "setsid child did not become process group leader"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        self.processes.push(child);
        self.processes.len() - 1
    }

    fn child_pid(&self, index: usize) -> u32 {
        self.processes[index].id()
    }

    fn child_alive(&mut self, index: usize) -> bool {
        self.processes[index]
            .try_wait()
            .expect("poll owned child")
            .is_none()
    }

    fn record(
        &self,
        child_idx: usize,
        version: u8,
        boot: Option<&str>,
        start: Option<u64>,
        build: &str,
        name: &str,
    ) -> PathBuf {
        let pid = self.child_pid(child_idx);
        let boot = boot.unwrap_or(&self.boot);
        let start = start.unwrap_or_else(|| birth(pid));
        let mut content = format!("RCH_REMOTE_PROCESS_V{version}:{build}:{boot}:{pid}:{start}");
        if version == 2 {
            let unit = format!("rch-{boot}-{pid}-{start}.scope");
            let euid = geteuid().as_raw();
            let inv = "a".repeat(32);
            content.push_str(&format!(":{euid}:user:{inv}:1:1.1:2.2:/fixture/{unit}"));
        }
        content.push('\n');
        let path = self.root.join(name);
        fs::write(&path, content.as_bytes()).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn run_recovery(
        &self,
        path: &Path,
        extra: &str,
        build: &str,
        mode: &str,
        body: Option<&str>,
    ) -> Output {
        let body = body.unwrap_or("rch_remote_cancel \"$1\" \"$2\" \"$3\"\n");
        let full_script = format!(
            "{}\n{OBSERVERS}{extra}\n{body}",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
        );
        let old_path = std::env::var("PATH").unwrap_or_default();
        let mut cmd = Command::new(&self.shell);
        cmd.args(["-c", &full_script, "rch-reboot-test"])
            .arg(path)
            .arg(build)
            .arg(mode)
            .env("LC_ALL", "C")
            .env("RCH_REBOOT_TRACE", &self.trace)
            .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
            .env("PATH", format!("{}:{old_path}", self.bin.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn recovery shell");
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
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            match child.try_wait().expect("poll recovery shell") {
                Some(status) => break status,
                None if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("recovery shell timed out after 20s");
                }
            }
        };
        Output {
            status,
            stdout: out_h.join().expect("stdout reader"),
            stderr: err_h.join().expect("stderr reader"),
        }
    }

    fn operations(&self) -> Vec<String> {
        fs::read_to_string(&self.trace).map_or_else(
            |_| Vec::new(),
            |text| text.lines().map(str::to_owned).collect(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for child in &mut self.processes {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

#[test]
fn previous_boot_v1_ignores_live_reused_pgid_without_signalling() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 1, Some(OLD_BOOT), None, "41", "record");
    let before = unchanged(&path);
    let result = f.run_recovery(&path, "", "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stdout.is_empty());
    assert!(f.operations().is_empty());
    assert!(
        f.child_alive(child),
        "a current-boot PGID is NOT the old execution"
    );
    assert_eq!(unchanged(&path), before);
}

#[test]
fn previous_boot_v2_needs_no_old_cgroup_or_running_manager() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 2, Some(OLD_BOOT), None, "41", "record");
    let before = unchanged(&path);
    let result = f.run_recovery(&path, "", "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(f.operations().is_empty());
    assert!(f.child_alive(child));
    assert_eq!(unchanged(&path), before);
}

#[test]
fn same_boot_retains_actual_birth_fenced_group_cancellation() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 1, None, None, "41", "record");
    let before = unchanged(&path);
    let result = f.run_recovery(&path, "", "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(f.operations().iter().any(|op| op == "signal"));
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = f.processes[child].try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "same-boot child did not die");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.signal(), Some(9));
    assert_eq!(unchanged(&path), before);
}

#[test]
fn same_boot_wrong_birth_does_not_signal_a_reused_group() {
    let mut f = Fixture::new();
    let child = f.group();
    let wrong_birth = birth(f.child_pid(child)) + 1;
    let path = f.record(child, 1, None, Some(wrong_birth), "41", "record");
    let result = f.run_recovery(&path, "", "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(43),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!f.operations().iter().any(|op| op == "signal"));
    assert!(f.child_alive(child));
}

#[test]
fn same_boot_unavailable_scope_is_not_retired() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 2, None, None, "41", "record");
    let result = f.run_recovery(&path, "", "41", "kill", None);
    assert_ne!(result.status.code(), Some(0));
    assert!(f.operations().iter().any(|item| item.starts_with("scope:")));
    assert!(f.child_alive(child));
}

#[test]
fn legacy_pid_does_not_borrow_residual_boot_authority() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.root.join("legacy");
    fs::write(&path, format!("{}\n", f.child_pid(child))).unwrap();
    let extra = format!("rch_boot={OLD_BOOT}\nrch_identified=1\n");
    let result = f.run_recovery(&path, &extra, "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(43),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!f.operations().iter().any(|op| op == "signal"));
    assert!(f.child_alive(child));
}

#[test]
fn unknown_or_malformed_current_boot_fails_closed() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 1, Some(OLD_BOOT), None, "41", "record");
    let q_boot = posix_quote(BOOT_PATH);
    for value in [
        "",
        "missing",
        "------------------------------------",
        "00000000-0000-0000-0000-000000000000",
        "bad\nboot",
    ] {
        let extra = format!(
            "cat() {{ if [ \"$1\" = {q_boot} ]; then printf '%s\\n' {}; else command cat \"$@\"; fi; }}\n",
            posix_quote(value)
        );
        let result = f.run_recovery(&path, &extra, "41", "kill", None);
        assert_eq!(
            result.status.code(),
            Some(44),
            "value={value:?} stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(f.child_alive(child));
    }
    let fail_cat = format!(
        "cat() {{ if [ \"$1\" = {q_boot} ]; then return 1; else command cat \"$@\"; fi; }}\n"
    );
    let result = f.run_recovery(&path, &fail_cat, "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(44),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(f.operations().is_empty());
}

#[test]
fn malformed_or_nil_recorded_boot_cannot_prove_a_reboot() {
    let mut f = Fixture::new();
    let child = f.group();
    for (index, value) in [
        "------------------------------------",
        "00000000-0000-0000-0000-000000000000",
        "invalid",
    ]
    .into_iter()
    .enumerate()
    {
        let path = f.record(child, 1, Some(value), None, "41", &format!("bad-{index}"));
        let result = f.run_recovery(&path, "", "41", "kill", None);
        assert_ne!(result.status.code(), Some(0));
        assert!(f.child_alive(child));
    }
    assert!(f.operations().is_empty());
}

#[test]
fn mismatched_procfs_namespace_cannot_prove_old_execution_dead() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 2, Some(OLD_BOOT), None, "41", "record");
    let result = f.run_recovery(
        &path,
        "rch_check_procfs_namespace() { return 1; }\n",
        "41",
        "kill",
        None,
    );
    assert_eq!(
        result.status.code(),
        Some(44),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(f.operations().is_empty());
    assert!(f.child_alive(child));
}

#[test]
fn changed_boot_observation_does_not_retire() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 1, Some(OLD_BOOT), None, "41", "record");
    let marker = posix_quote(f.root.join("boot-read").to_str().unwrap());
    let q_boot = posix_quote(BOOT_PATH);
    let extra = format!(
        "cat() {{ if [ \"$1\" = {q_boot} ]; then \
         if [ -f {marker} ]; then printf '%s\\n' {OTHER_BOOT}; \
         else printf read > {marker}; command cat \"$@\"; fi; \
         else command cat \"$@\"; fi; }}\n"
    );
    let result = f.run_recovery(&path, &extra, "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(44),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(f.operations().is_empty());
    assert!(f.child_alive(child));
}

#[test]
fn failed_boot_recheck_cannot_authorize_its_valid_looking_output() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 1, Some(OLD_BOOT), None, "41", "record");
    let marker = posix_quote(f.root.join("boot-read").to_str().unwrap());
    let q_boot = posix_quote(BOOT_PATH);
    let extra = format!(
        "cat() {{ if [ \"$1\" = {q_boot} ]; then \
         if [ -f {marker} ]; then command cat \"$@\"; return 1; \
         else printf read > {marker}; command cat \"$@\"; fi; \
         else command cat \"$@\"; fi; }}\n"
    );
    let result = f.run_recovery(&path, &extra, "41", "kill", None);
    assert_eq!(
        result.status.code(),
        Some(44),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(f.operations().is_empty());
    assert!(f.child_alive(child));
}

#[test]
fn old_boot_still_requires_exact_complete_record_and_build() {
    let mut f = Fixture::new();
    let child = f.group();
    let original_path = f.record(child, 1, Some(OLD_BOOT), None, "41", "record");
    let original = fs::read(&original_path).unwrap();
    let original_str = String::from_utf8(original.clone()).unwrap();

    let mut with_extra_nl = original.clone();
    with_extra_nl.push(b'\n');
    let mut with_noise = original.clone();
    with_noise.extend_from_slice(b"noise\n");
    let mut with_nul = original[..original.len() - 1].to_vec();
    with_nul.extend_from_slice(b"\0\n");

    let cases = [
        original[..original.len() - 1].to_vec(),
        with_extra_nl,
        with_noise,
        original_str.replace(":41:", ":42:").into_bytes(),
        b"broken\n".to_vec(),
        with_nul,
    ];
    for (index, content) in cases.iter().enumerate() {
        let path = f.root.join(format!("invalid-{index}"));
        fs::write(&path, content).unwrap();
        let result = f.run_recovery(&path, "", "41", "kill", None);
        assert_ne!(result.status.code(), Some(0), "content={content:?}");
        assert_eq!(fs::read(&path).unwrap(), *content);
        assert!(f.child_alive(child));
    }
    let link = f.root.join("alias");
    symlink(&original_path, &link).unwrap();
    assert_ne!(
        f.run_recovery(&link, "", "41", "kill", None).status.code(),
        Some(0)
    );
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(f.operations().is_empty());
}

#[test]
fn previous_boot_v2_keeps_private_single_link_receipt_requirement() {
    let mut f = Fixture::new();
    let child = f.group();
    let broad = f.record(child, 2, Some(OLD_BOOT), None, "41", "broad");
    fs::set_permissions(&broad, Permissions::from_mode(0o666)).unwrap();

    let linked = f.record(child, 2, Some(OLD_BOOT), None, "41", "linked");
    fs::hard_link(&linked, f.root.join("other-link")).unwrap();

    let foreign = f.record(child, 2, Some(OLD_BOOT), None, "41", "foreign");
    let euid = geteuid().as_raw();
    let text = fs::read_to_string(&foreign).unwrap();
    let replaced = text.replace(&format!(":{euid}:user:"), &format!(":{}:user:", euid + 1));
    fs::write(&foreign, replaced).unwrap();

    for path in [&broad, &linked, &foreign] {
        let before = unchanged(path);
        let result = f.run_recovery(path, "", "41", "kill", None);
        assert_eq!(
            result.status.code(),
            Some(42),
            "path={} stderr={}",
            path.display(),
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(unchanged(path), before);
        assert!(f.child_alive(child));
    }
    assert!(f.operations().is_empty());
}

#[test]
fn live_supervisor_loaded_path_never_uses_reboot_shortcut() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 1, Some(OLD_BOOT), None, "41", "record");
    let body = "rch_read_record \"$1\" \"$2\" || exit $?\nrch_remote_cancel_loaded \"$3\"\n";
    let result = f.run_recovery(&path, "", "41", "kill", Some(body));
    assert_eq!(
        result.status.code(),
        Some(43),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(f.operations().iter().any(|op| op == "census"));
    assert!(!f.operations().iter().any(|op| op == "signal"));
    assert!(f.child_alive(child));
}

#[test]
fn failed_parse_cannot_leak_previous_recovery_authority() {
    let mut f = Fixture::new();
    let child = f.group();
    let old = f.record(child, 1, Some(OLD_BOOT), None, "41", "record");
    let legacy = f.root.join("legacy");
    fs::write(&legacy, format!("{}\n", f.child_pid(child))).unwrap();
    let body = format!(
        "rch_remote_cancel \"$1\" \"$2\" \"$3\" || exit $?\n\
         rch_remote_cancel /nonexistent-rch-reboot-fixture 41 kill\n\
         rch_remote_cancel {} 41 kill\n",
        posix_quote(legacy.to_str().unwrap())
    );
    let result = f.run_recovery(&old, "", "41", "kill", Some(&body));
    assert_eq!(
        result.status.code(),
        Some(43),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!f.operations().iter().any(|op| op == "signal"));
    assert!(f.child_alive(child));
}

#[test]
fn existing_cancel_receipt_reports_only_stopped_execution() {
    let mut f = Fixture::new();
    let child = f.group();
    let path = f.record(child, 2, Some(OLD_BOOT), None, "41", "record");
    let body = "rch_remote_cancel \"$1\" \"$2\" term || exit $?\n\
                printf 'RCH_REMOTE_CANCELLED_V1:%s\\n' \"$2\"\n";
    let result = f.run_recovery(&path, "", "41", "kill", Some(body));
    assert_eq!(result.status.code(), Some(0));
    assert_eq!(result.stdout, b"RCH_REMOTE_CANCELLED_V1:41\n");
    assert!(result.stderr.is_empty());
    assert!(f.operations().is_empty());
    assert!(f.child_alive(child));
}
