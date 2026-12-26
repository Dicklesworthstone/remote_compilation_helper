//! True end-to-end verification for `bd-qyobv`:
//! - Real `rabsd` (`RABS_LIVE_DEPENDENCY=1`) + real `rustc` 2-dependency cached ladder
//!   (`dep_stable-1.0.0` + `dep_mutated-1.0.0`) with an independent compiler-start counter;
//! - One changed dependency (`dep_mutated`) -> proven terminal served hit + compiler skip
//!   on `dep_stable`, real compilation on `dep_mutated`, and byte-for-byte `.rmeta` parity;
//! - Forced materialization failure -> preliminary hit counted in `preliminary_hits_offered`
//!   and `preliminary_hits_failed_materialization`, NEVER in `served` (terminal-only hits!);
//! - Unknown disposition (abandoned preliminary hit) + Refusal (primary crate) + exact
//!   `[H/N, (H+U)/N]` bounds, `N = 0` undefined, uncertainty crossing 90% refused from
//!   establishing the descriptive `>90%` goal (`ReportedNotGated`);
//! - Concurrent requests recording real monotonic scheduler wait intervals (`wait_us > 0`)
//!   strictly separate from `spawn_overhead` and `daemon_probe_latency`;
//! - Real `rabs_replay::cli::run_pair_with_options` proving no-socket control, stale-counter
//!   control, live correlated pair (12/12 groups on Linux), explicit denominators and
//!   `missing_groups`, preserved A/A + stock + incumbent samples without treating
//!   self-comparison as a win, and cohort-paired complete-session resampling.
#![cfg(unix)]
#![forbid(unsafe_code)]

use rabs_cas::action_inspection::{OperationPhase, inspect_operation};
use rabs_protocol::dashboards::{
    ServedFractionBounds, ServedFractionStanding, TerminalActionDisposition, TerminalActionOutcome,
    terminal_served_telemetry_from_outcomes,
};
use rabs_protocol::descriptor::ActionClass;
use rabs_replay::benchmark_report::{
    CohortSessionSample, ComparisonArmKind, PairRatioSummary, WorkloadHostCohort,
    resample_cohort_paired_sessions,
};
use rabs_replay::cli::{pair_to_json, run_pair_with_options};
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const HELLO: &str = r#"{"kind":"hello","transport":{"minimum_compatible":1,"current":1},"application":{"minimum_compatible":1,"current":1}}"#;

fn socket_test_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in("/tmp").expect("create /tmp socket tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

struct DaemonGuard(Option<Child>);

impl DaemonGuard {
    fn stop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let _ = child.wait();
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_live_daemon(dir: &Path) -> DaemonGuard {
    let socket = dir.join("rabsd.sock");
    let state = dir.join("state");
    let err = dir.join("daemon.err");
    let out = dir.join("daemon.out");
    let child = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .env("RABS_SOCKET_PATH", &socket)
        .env("RABS_BOOT_MARKER", dir.join("rabsd.boot"))
        .env("RABS_STATE_DIR", &state)
        .env("RABS_LIVE_DEPENDENCY", "1")
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .stdout(Stdio::from(
            std::fs::File::create(&out).expect("create daemon.out"),
        ))
        .stderr(Stdio::from(
            std::fs::File::options()
                .create(true)
                .append(true)
                .open(&err)
                .expect("open daemon.err"),
        ))
        .spawn()
        .expect("spawn rabsd");
    let guard = DaemonGuard(Some(child));
    let deadline = Instant::now() + Duration::from_secs(20);
    // Right after its start the daemon audits the store and holds it until the
    // receipt is on disk. Operation history never waits for the store, so a
    // request in that moment has none, and on a slow disk that is the first one.
    let audited = || {
        std::fs::read_to_string(&out)
            .is_ok_and(|events| events.contains(r#""kind":"janitor-gc-sweep""#))
    };
    while !audited()
        || !socket.exists()
        || !Command::new(env!("CARGO_BIN_EXE_rabsd"))
            .arg("--coord-status")
            .env("RABS_SOCKET_PATH", &socket)
            .env("RABS_CONFIG", "/nonexistent-rabs-config")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    {
        assert!(
            Instant::now() < deadline,
            "rabsd never became ready\ndaemon log:\n{}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    guard
}

fn open_session(socket: &Path) -> (BufReader<UnixStream>, UnixStream) {
    let stream = UnixStream::connect(socket).expect("connect rabsd socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    writeln!(writer, "{HELLO}").unwrap();
    writer.flush().unwrap();
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "expected hello-ok");
    let hello: Value = serde_json::from_str(&line).expect("hello json");
    assert_eq!(hello["kind"], "hello-ok");
    (reader, writer)
}

fn query_telemetry(socket: &Path, since_seq: u64) -> Value {
    let (mut reader, mut writer) = open_session(socket);
    writeln!(
        writer,
        "{}",
        json!({"kind": "replay-telemetry", "since_seq": since_seq})
    )
    .unwrap();
    writer.flush().unwrap();
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "expected replay-telemetry reply");
    let value: Value = serde_json::from_str(&line).expect("replay-telemetry json");
    assert_eq!(value["kind"], "replay-telemetry");
    value
}

#[test]
fn operation_history_survives_restart_with_distinct_admitted_ids() {
    fn rejected_request(socket: &Path) -> Value {
        let (mut reader, mut writer) = open_session(socket);
        // Neither a repeated caller label nor sensitive command values may
        // create inspection identity or lineage. Missing required fields make
        // this a fast, real production refusal without spawning a compiler.
        writeln!(
            writer,
            "{}",
            json!({
                "kind": "rustc-request",
                "consult_id": "reused-caller-label",
                "build_id": "caller-claimed-build",
                "argv": ["/private/compiler", "SECRET_ARGUMENT"],
                "env": [["TOKEN", "SECRET_ENVIRONMENT"]],
            })
        )
        .unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["decision"], "pass-through");
        assert_eq!(reply["operation_history_recorded"], true, "{reply}");
        reply
    }

    let dir = socket_test_dir();
    let root = dir.path().canonicalize().unwrap();
    let socket = root.join("rabsd.sock");
    let database = root.join("state/cas/meta.sqlite");
    let mut daemon = spawn_live_daemon(&root);
    let first = rejected_request(&socket);
    let second = rejected_request(&socket);
    let first_id = first["operation_id"].as_str().expect("admitted ID");
    let second_id = second["operation_id"].as_str().expect("second admitted ID");
    assert_ne!(
        first_id, second_id,
        "caller labels cannot coalesce requests"
    );
    assert!(first_id.starts_with("edge-request:"));

    let telemetry = query_telemetry(&socket, 0);
    let events = telemetry["action_events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["operation_id"], first_id);
    assert_eq!(events[1]["operation_id"], second_id);
    daemon.stop();

    let database_before = std::fs::read(&database).unwrap();
    let first_history = inspect_operation(&database, first_id, 32).unwrap();
    assert!(first_history.observed);
    assert_eq!(first_history.total_events, 3);
    assert!(!first_history.truncated);
    assert_eq!(
        first_history
            .events
            .iter()
            .map(|event| event.record.phase)
            .collect::<Vec<_>>(),
        vec![
            OperationPhase::Admitted,
            OperationPhase::Decided,
            OperationPhase::Terminal
        ]
    );
    assert!(
        first_history
            .events
            .windows(2)
            .all(|pair| pair[0].seq < pair[1].seq)
    );
    let terminal = &first_history.events.last().unwrap().record;
    assert_eq!(terminal.operation_id, first_id);
    assert_eq!(terminal.outcome.as_deref(), Some("pass-through"));
    assert_eq!(terminal.materialization_succeeded, None);
    assert!(first_history.events.iter().all(|event| {
        event.record.action_key.is_none()
            && event.record.manifest_key.is_none()
            && event.record.request_id.is_none()
            && event.record.build_id.is_none()
            && event.record.worker_id.is_none()
    }));
    assert_eq!(first_history.current_actions.total, 0);
    assert_eq!(first_history.current_objects.total, 0);
    assert!(!format!("{first_history:?}").contains("SECRET_"));
    assert!(!format!("{first_history:?}").contains("/private/"));
    assert!(
        !inspect_operation(&database, "reused-caller-label", 32)
            .unwrap()
            .observed
    );
    assert_eq!(std::fs::read(&database).unwrap(), database_before);

    daemon = spawn_live_daemon(&root);
    let third = rejected_request(&socket);
    let third_id = third["operation_id"].as_str().unwrap();
    assert_ne!(third_id, first_id, "a restarted daemon must not reuse IDs");
    assert_ne!(third_id, second_id);
    let reopened = inspect_operation(&database, first_id, 32).unwrap();
    assert_eq!(reopened.total_events, first_history.total_events);
    assert_eq!(
        reopened
            .events
            .iter()
            .map(|event| (&event.seq, &event.record))
            .collect::<Vec<_>>(),
        first_history
            .events
            .iter()
            .map(|event| (&event.seq, &event.record))
            .collect::<Vec<_>>()
    );
    daemon.stop();
}

fn find_rustc() -> PathBuf {
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc --print sysroot");
    assert!(out.status.success(), "rustc --print sysroot must succeed");
    let sysroot = String::from_utf8(out.stdout).expect("utf-8 sysroot");
    PathBuf::from(sysroot.trim()).join("bin/rustc")
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

const REGISTRY_INDEX: &str = "index.example-0123456789abcdef";

fn create_registry_crate(cargo_home: &Path, name: &str, source: &str) -> PathBuf {
    let pkg_dir = cargo_home
        .join("registry/src")
        .join(REGISTRY_INDEX)
        .join(format!("{name}-1.0.0"));
    std::fs::create_dir_all(pkg_dir.join("src")).unwrap();
    std::fs::write(pkg_dir.join("src/lib.rs"), source).unwrap();
    std::fs::write(pkg_dir.join(".cargo-ok"), "{\"v\":1}").unwrap();
    std::fs::write(
        pkg_dir.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"1.0.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    pkg_dir
}

fn dep_rustc_args(pkg_dir: &Path, crate_name: &str, out_dir: &Path) -> Vec<String> {
    vec![
        "--crate-name".to_owned(),
        crate_name.to_owned(),
        "--edition=2021".to_owned(),
        pkg_dir.join("src/lib.rs").display().to_string(),
        "--error-format=json".to_owned(),
        "--json=diagnostic-rendered-ansi,artifacts,future-incompat".to_owned(),
        "--crate-type".to_owned(),
        "lib".to_owned(),
        "--emit=dep-info,metadata".to_owned(),
        "-C".to_owned(),
        "embed-bitcode=no".to_owned(),
        "-C".to_owned(),
        "debuginfo=2".to_owned(),
        "-C".to_owned(),
        format!("metadata={crate_name}0000c0ffee"),
        "-C".to_owned(),
        format!("extra-filename=-{crate_name}0000c0ffee"),
        "--out-dir".to_owned(),
        out_dir.display().to_string(),
        "-L".to_owned(),
        format!("dependency={}", out_dir.display()),
        "--cap-lints".to_owned(),
        "allow".to_owned(),
    ]
}

fn dep_request_frame(
    rustc: &Path,
    home: &Path,
    cargo_home: &Path,
    pkg_dir: &Path,
    crate_name: &str,
    out_dir: &Path,
    primary_package: bool,
) -> Value {
    let mut env_pairs = vec![
        vec!["HOME".to_owned(), home.display().to_string()],
        vec!["CARGO_HOME".to_owned(), cargo_home.display().to_string()],
        vec!["PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned()],
        vec![
            "CARGO_MANIFEST_DIR".to_owned(),
            pkg_dir.display().to_string(),
        ],
        vec!["CARGO_PKG_NAME".to_owned(), crate_name.to_owned()],
        vec!["CARGO_PKG_VERSION".to_owned(), "1.0.0".to_owned()],
        vec!["CARGO_CRATE_NAME".to_owned(), crate_name.to_owned()],
        vec![
            "CARGO_MAKEFLAGS".to_owned(),
            "-j --jobserver-fds=3,4".to_owned(),
        ],
        vec!["TERM".to_owned(), "xterm".to_owned()],
    ];
    if primary_package {
        env_pairs.push(vec!["CARGO_PRIMARY_PACKAGE".to_owned(), "1".to_owned()]);
    }
    let mut argv = vec![rustc.display().to_string()];
    argv.extend(dep_rustc_args(pkg_dir, crate_name, out_dir));
    json!({
        "kind": "rustc-request",
        "wait_for_inflight": true,
        "argv": argv,
        "cwd": pkg_dir.display().to_string(),
        "env": env_pairs,
    })
}

/// Drive one live dependency unit against `rabsd` using real `rustc` on misses,
/// incrementing `compiler_starts` ONLY when real `rustc` actually starts.
/// Returns `(terminal_decision, compiler_skip_authorized)`.
#[allow(clippy::too_many_arguments)]
fn drive_live_unit(
    socket: &Path,
    rustc: &Path,
    home: &Path,
    cargo_home: &Path,
    pkg_dir: &Path,
    crate_name: &str,
    out_dir: &Path,
    compiler_starts: &mut usize,
) -> (String, bool) {
    let request = dep_request_frame(rustc, home, cargo_home, pkg_dir, crate_name, out_dir, false);
    // Cold debug-mode sysroot SHA-256 hashing takes ~25-60s on first daemon boot
    // (compare `rabs-wrap/tests/live_dependency_e2e.rs` which budgets 600s).
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let (mut reader, mut writer) = open_session(socket);
        writeln!(writer, "{request}").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "expected rustc-decision for {crate_name}");
        let reply: Value = serde_json::from_str(&line).expect("decision json");
        match reply["decision"].as_str() {
            Some("preparing" | "wait") => {
                assert!(
                    Instant::now() < deadline,
                    "rabsd facts never warmed for {crate_name}: {reply}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            Some("pass-through")
                if reply["reason"].as_str() == Some("edge-capacity")
                    || reply["retry"].as_str() == Some("decision-capacity-v1") =>
            {
                assert!(
                    Instant::now() < deadline,
                    "rabsd edge-capacity retry timed out for {crate_name}: {reply}"
                );
                std::thread::sleep(Duration::from_millis(15));
            }
            Some("hit") => {
                writeln!(writer, "{}", json!({"kind": "rustc-accept"})).unwrap();
                writer.flush().unwrap();
                line.clear();
                let m = reader.read_line(&mut line).unwrap();
                assert!(m > 0, "expected terminal install reply for {crate_name}");
                let terminal: Value = serde_json::from_str(&line).expect("install reply json");
                let decision = terminal["decision"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_owned();
                let skip_ok = terminal["compiler_skip_authorized"].as_bool() == Some(true);
                return (decision, skip_ok);
            }
            Some("execute") => {
                let attempt = reply["attempt"]
                    .as_str()
                    .expect("execute attempt hex")
                    .to_owned();
                let argv: Vec<String> = request["argv"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .skip(1)
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                *compiler_starts += 1;
                let mut cmd = Command::new(rustc);
                cmd.args(&argv).current_dir(pkg_dir).env_clear();
                if let Some(env_list) = reply.get("env").and_then(Value::as_array) {
                    for pair in env_list {
                        if let Some(items) = pair.as_array()
                            && items.len() == 2
                            && let (Some(k), Some(v)) = (items[0].as_str(), items[1].as_str())
                        {
                            cmd.env(k, v);
                        }
                    }
                }
                let output = cmd.output().expect("run real rustc");
                assert!(
                    output.status.success(),
                    "real rustc failed for {crate_name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let complete = json!({
                    "kind": "rustc-complete",
                    "capture_protocol": 1,
                    "attempt": attempt,
                    "exit_code": output.status.code().unwrap_or(0),
                    "signal": null,
                    "stdout_hex": hex_encode(&output.stdout),
                    "stderr_hex": hex_encode(&output.stderr),
                });
                writeln!(writer, "{complete}").unwrap();
                writer.flush().unwrap();

                line.clear();
                let c_n = reader.read_line(&mut line).unwrap();
                assert!(c_n > 0, "expected capture receipt or completion");
                let capture_msg: Value = serde_json::from_str(&line).expect("capture json");
                if capture_msg["kind"] == "rustc-captured" {
                    let ack = json!({
                        "kind": "rustc-capture-ack",
                        "attempt": capture_msg["attempt"],
                        "capture": capture_msg["capture"],
                    });
                    writeln!(writer, "{ack}").unwrap();
                    writer.flush().unwrap();
                    line.clear();
                    let f_n = reader.read_line(&mut line).unwrap();
                    assert!(f_n > 0, "expected rustc-completion reply");
                    let fin: Value = serde_json::from_str(&line).expect("completion json");
                    return (
                        fin["outcome"].as_str().unwrap_or("executed").to_owned(),
                        false,
                    );
                }
                return (
                    capture_msg["outcome"]
                        .as_str()
                        .unwrap_or("executed")
                        .to_owned(),
                    false,
                );
            }
            other => panic!("unexpected rustc-decision for {crate_name}: {other:?} ({reply})"),
        }
    }
}

/// Compile a tiny pure-Rust helper binary used by `rabs_replay::cli::run_pair_with_options`
/// so candidate arms execute real `rabsd` cached-hit traffic while stock arms compile
/// directly with `rustc` (pure Rust, zero external tools).
fn compile_pair_driver(rustc: &Path, work_dir: &Path) -> PathBuf {
    let src = work_dir.join("pair_driver.rs");
    let bin = work_dir.join("pair_driver");
    let code = r#"
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let rustc = env::var("TEST_REAL_RUSTC").expect("TEST_REAL_RUSTC");
    let home = env::var("TEST_HOME").expect("TEST_HOME");
    let cargo_home = env::var("TEST_CARGO_HOME").expect("TEST_CARGO_HOME");
    let pkg_dir = env::var("TEST_PKG_STABLE").expect("TEST_PKG_STABLE");
    let counter_file = env::var("TEST_STARTS_FILE").expect("TEST_STARTS_FILE");
    let target_dir = PathBuf::from(env::var("CARGO_TARGET_DIR").expect("CARGO_TARGET_DIR"));
    let out_dir = target_dir.join("debug/deps");
    fs::create_dir_all(&out_dir).unwrap();
    let out_dir = fs::canonicalize(&out_dir).unwrap_or(out_dir);
    let out_str = out_dir.display().to_string();

    // Emit a deterministic compiler warning line so first_diagnostic_latency is measured on both arms.
    eprintln!("warning: driver diagnostic parity check");

    let mut served = false;
    if let Ok(sock) = env::var("RABS_SOCKET_PATH") {
        if !sock.is_empty() {
            for _ in 0..100 {
                let stream = UnixStream::connect(&sock).expect("connect live rabsd");
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                writeln!(
                    writer,
                    "{{\"kind\":\"hello\",\"transport\":{{\"minimum_compatible\":1,\"current\":1}},\"application\":{{\"minimum_compatible\":1,\"current\":1}}}}"
                )
                .unwrap();
                writer.flush().unwrap();
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();

                let req = format!(
                    "{{\"kind\":\"rustc-request\",\"wait_for_inflight\":true,\"argv\":[\"{rustc}\",\"--crate-name\",\"dep_stable\",\"--edition=2021\",\"{pkg_dir}/src/lib.rs\",\"--error-format=json\",\"--json=diagnostic-rendered-ansi,artifacts,future-incompat\",\"--crate-type\",\"lib\",\"--emit=dep-info,metadata\",\"-C\",\"embed-bitcode=no\",\"-C\",\"debuginfo=2\",\"-C\",\"metadata=dep_stable0000c0ffee\",\"-C\",\"extra-filename=-dep_stable0000c0ffee\",\"--out-dir\",\"{out_str}\",\"-L\",\"dependency={out_str}\",\"--cap-lints\",\"allow\"],\"cwd\":\"{pkg_dir}\",\"env\":[[\"HOME\",\"{home}\"],[\"CARGO_HOME\",\"{cargo_home}\"],[\"PATH\",\"/usr/local/bin:/usr/bin:/bin\"],[\"CARGO_MANIFEST_DIR\",\"{pkg_dir}\"],[\"CARGO_PKG_NAME\",\"dep_stable\"],[\"CARGO_PKG_VERSION\",\"1.0.0\"],[\"CARGO_CRATE_NAME\",\"dep_stable\"],[\"CARGO_MAKEFLAGS\",\"-j --jobserver-fds=3,4\"],[\"TERM\",\"xterm\"]]}}"
                );
                writeln!(writer, "{req}").unwrap();
                writer.flush().unwrap();
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line.contains("\"decision\":\"preparing\"") || line.contains("\"decision\":\"wait\"") {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                if line.contains("\"decision\":\"hit\"") {
                    writeln!(writer, "{{\"kind\":\"rustc-accept\"}}").unwrap();
                    writer.flush().unwrap();
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line.contains("\"decision\":\"served\"")
                        && line.contains("\"compiler_skip_authorized\":true")
                    {
                        served = true;
                    }
                }
                break;
            }
        }
    }

    if !served {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&counter_file)
            .unwrap();
        writeln!(f, "1").unwrap();
        let output = Command::new(&rustc)
            .args([
                "--crate-name",
                "dep_stable",
                "--edition=2021",
                &format!("{pkg_dir}/src/lib.rs"),
                "--error-format=json",
                "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
                "--crate-type",
                "lib",
                "--emit=dep-info,metadata",
                "-C",
                "embed-bitcode=no",
                "-C",
                "debuginfo=2",
                "-C",
                "metadata=dep_stable0000c0ffee",
                "-C",
                "extra-filename=-dep_stable0000c0ffee",
                "--out-dir",
                &out_str,
                "-L",
                &format!("dependency={out_str}"),
                "--cap-lints",
                "allow",
            ])
            .current_dir(&pkg_dir)
            .env_clear()
            .envs([
                ("HOME", home.as_str()),
                ("CARGO_HOME", cargo_home.as_str()),
                ("PATH", "/usr/local/bin:/usr/bin:/bin"),
                ("CARGO_MANIFEST_DIR", pkg_dir.as_str()),
                ("CARGO_PKG_NAME", "dep_stable"),
                ("CARGO_PKG_VERSION", "1.0.0"),
                ("CARGO_CRATE_NAME", "dep_stable"),
                ("CARGO_MAKEFLAGS", "-j --jobserver-fds=3,4"),
                ("TERM", "xterm"),
            ])
            .output()
            .expect("run real rustc");
        assert!(
            output.status.success(),
            "stock rustc compile failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    println!("driver-ok");
}
"#;
    std::fs::write(&src, code).unwrap();
    let status = Command::new(rustc)
        .args(["--edition=2024", "-o"])
        .arg(&bin)
        .arg(&src)
        .env_remove("RUSTC_WRAPPER")
        .status()
        .expect("compile pair_driver");
    assert!(status.success(), "pair_driver compilation failed");
    bin
}

#[test]
fn bd_qyobv_cached_ladder_materialization_failure_queue_intervals_and_controls() {
    let dir = socket_test_dir();
    let root = dir.path().canonicalize().unwrap();
    let socket = root.join("rabsd.sock");
    let database = root.join("state/cas/meta.sqlite");
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cargo_home = root.join("cargo");
    let rustc = find_rustc();

    let pkg_stable = create_registry_crate(
        &cargo_home,
        "dep_stable",
        "pub fn stable_val(x: u64) -> u64 { x.wrapping_add(7) }\n",
    );
    let pkg_mutated = create_registry_crate(
        &cargo_home,
        "dep_mutated",
        "pub fn mutated_val(x: u64) -> u64 { x.wrapping_mul(3) }\n",
    );

    let mut daemon = spawn_live_daemon(&root);

    // 0. Baseline N=0 check: fresh daemon telemetry has seq=0, bounds=null (undefined!).
    let tel0 = query_telemetry(&socket, 0);
    assert_eq!(tel0["seq"], 0);
    assert_eq!(
        tel0["speculation_provenance_v1"],
        json!({"saved_completed": 0, "wasted_cancelled": 0})
    );
    assert_eq!(tel0["window_summary"]["eligible_total"], 0);
    assert!(tel0["window_summary"]["bounds"].is_null());
    // Reading telemetry MUST NOT advance `seq` (stale-counter invariant!).
    let tel0_again = query_telemetry(&socket, 0);
    assert_eq!(tel0_again["seq"], 0);
    assert_eq!(
        tel0_again["speculation_provenance_v1"],
        tel0["speculation_provenance_v1"]
    );
    assert_eq!(
        tel0_again["daemon_instance_id"], tel0["daemon_instance_id"],
        "same daemon instance ID across probes"
    );

    // 1. Warm the 2-crate cached ladder across 3 deterministic builds (Committed -> Verified -> Verified).
    let mut compiler_starts = 0_usize;
    let mut baseline_stable_rmeta = Vec::new();
    for round in 0..3 {
        let out_dir = root.join(format!("warm-{round}/target/debug/deps"));
        std::fs::create_dir_all(&out_dir).unwrap();
        let (dec_s, skip_s) = drive_live_unit(
            &socket,
            &rustc,
            &home,
            &cargo_home,
            &pkg_stable,
            "dep_stable",
            &out_dir,
            &mut compiler_starts,
        );
        let (dec_m, skip_m) = drive_live_unit(
            &socket,
            &rustc,
            &home,
            &cargo_home,
            &pkg_mutated,
            "dep_mutated",
            &out_dir,
            &mut compiler_starts,
        );
        assert!(!skip_s && !skip_m);
        if round == 0 {
            assert_eq!(dec_s, "committed");
            assert_eq!(dec_m, "committed");
            baseline_stable_rmeta =
                std::fs::read(out_dir.join("libdep_stable-dep_stable0000c0ffee.rmeta")).unwrap();
            assert!(!baseline_stable_rmeta.is_empty());
        } else {
            assert_eq!(dec_s, "verified");
            assert_eq!(dec_m, "verified");
        }
    }
    assert_eq!(
        compiler_starts, 6,
        "3 rounds x 2 crates = 6 compiler starts"
    );

    // 2. Mutate ONE dependency (`dep_mutated`), run warm ladder on a fresh target dir:
    //    `dep_stable` MUST be a terminal served hit with 0 compiler starts and byte-exact `.rmeta` parity;
    //    `dep_mutated` MUST recompile (1 compiler start)!
    std::fs::write(
        pkg_mutated.join("src/lib.rs"),
        "pub fn mutated_val(x: u64) -> u64 { x.wrapping_mul(11) }\n",
    )
    .unwrap();
    let seq_before_changed = query_telemetry(&socket, u64::MAX)["seq"].as_u64().unwrap();
    let starts_before_changed = compiler_starts;
    let changed_out = root.join("changed-pass/target/debug/deps");
    std::fs::create_dir_all(&changed_out).unwrap();

    let (dec_s, skip_s) = drive_live_unit(
        &socket,
        &rustc,
        &home,
        &cargo_home,
        &pkg_stable,
        "dep_stable",
        &changed_out,
        &mut compiler_starts,
    );
    let (dec_m, skip_m) = drive_live_unit(
        &socket,
        &rustc,
        &home,
        &cargo_home,
        &pkg_mutated,
        "dep_mutated",
        &changed_out,
        &mut compiler_starts,
    );
    assert_eq!(
        dec_s, "served",
        "unchanged dep_stable must serve from cache"
    );
    assert!(
        skip_s,
        "compiler_skip_authorized must be true on served hit"
    );
    assert_eq!(
        dec_m, "committed",
        "changed dep_mutated must recompile and commit"
    );
    assert!(!skip_m);
    assert_eq!(
        compiler_starts - starts_before_changed,
        1,
        "independent counter must observe exactly 1 compiler start (dep_mutated only)"
    );
    let served_stable_rmeta =
        std::fs::read(changed_out.join("libdep_stable-dep_stable0000c0ffee.rmeta")).unwrap();
    assert_eq!(
        served_stable_rmeta, baseline_stable_rmeta,
        "served .rmeta must match real stock rustc output byte-for-byte"
    );

    let tel_changed = query_telemetry(&socket, seq_before_changed);
    assert_eq!(tel_changed["window_summary"]["eligible_total"], 2);
    assert_eq!(tel_changed["window_summary"]["served"], 1);
    assert_eq!(tel_changed["window_summary"]["executed"], 1);
    assert_eq!(tel_changed["window_summary"]["refused"], 0);
    assert_eq!(tel_changed["window_summary"]["unknown"], 0);
    assert_eq!(tel_changed["window_summary"]["compiler_skips_proven"], 1);
    assert_eq!(tel_changed["window_summary"]["publications_committed"], 1);
    let mut retained_histories = Vec::new();
    for event in tel_changed["action_events"].as_array().unwrap() {
        let id = event["operation_id"]
            .as_str()
            .expect("real request identity");
        assert_eq!(event["operation_history_recorded"], true);
        let history = inspect_operation(&database, id, 32).unwrap();
        assert_eq!(history.total_events, 3);
        let terminal = &history.events.last().unwrap().record;
        assert_eq!(terminal.phase, OperationPhase::Terminal);
        assert_eq!(terminal.action_key.as_deref(), event["action_key"].as_str());
        assert_eq!(
            terminal.manifest_key.as_deref(),
            event["manifest_key"].as_str()
        );
        assert!(terminal.action_key.is_some());
        assert!(terminal.manifest_key.is_some());
        assert_eq!(
            terminal.scheduler_wait_us,
            event["scheduler_wait_us"].as_u64()
        );
        if event["disposition"] == "served" {
            assert_eq!(terminal.outcome.as_deref(), Some("served"));
            assert_eq!(terminal.compiler_skip_authorized, Some(true));
            assert_eq!(terminal.materialization_succeeded, Some(true));
        } else {
            assert_eq!(terminal.outcome.as_deref(), Some("committed"));
            assert_eq!(terminal.compiler_skip_authorized, None);
            assert_eq!(terminal.materialization_succeeded, None);
        }
        assert_eq!(terminal.build_id, None);
        assert_eq!(terminal.worker_id, None);
        retained_histories.push((id.to_owned(), history));
    }
    assert_eq!(
        tel_changed["window_summary"]["bounds"]["lower_permille"],
        500
    );
    assert_eq!(
        tel_changed["window_summary"]["bounds"]["upper_permille"],
        500
    );

    // 3. Forced materialization failure: `rabsd` offers a preliminary `hit` for a
    //    valid destination dir; before accepting, replace `fail_out` with a regular
    //    file so materialization fails with ENOTDIR even when tests run as `root`
    //    (`serve-failed`). MUST NOT count as a terminal served hit!
    let seq_before_fail = tel_changed["seq"].as_u64().unwrap();
    let fail_out = root.join("readonly-fail/target/debug/deps");
    std::fs::create_dir_all(&fail_out).unwrap();
    let (dec_fail, skip_fail) = {
        let req = dep_request_frame(
            &rustc,
            &home,
            &cargo_home,
            &pkg_stable,
            "dep_stable",
            &fail_out,
            false,
        );
        let (mut reader, mut writer) = open_session(&socket);
        writeln!(writer, "{req}").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(
            n > 0,
            "expected preliminary hit before forced install failure"
        );
        let reply: Value = serde_json::from_str(&line).expect("hit reply json");
        assert_eq!(
            reply["decision"], "hit",
            "expected preliminary hit: {reply}"
        );
        // Replace destination dir with a regular file so install fails even as root!
        std::fs::remove_dir(&fail_out).unwrap();
        std::fs::write(&fail_out, b"not-a-directory").unwrap();
        writeln!(writer, "{}", json!({"kind": "rustc-accept"})).unwrap();
        writer.flush().unwrap();
        line.clear();
        let m = reader.read_line(&mut line).unwrap();
        assert!(m > 0, "expected terminal serve-failed reply");
        let terminal: Value = serde_json::from_str(&line).expect("serve-failed reply json");
        (
            terminal["decision"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned(),
            terminal["compiler_skip_authorized"].as_bool() == Some(true),
        )
    };
    assert_eq!(
        dec_fail, "serve-failed",
        "obstructed destination must fail materialization"
    );
    assert!(
        !skip_fail,
        "failed materialization must never authorize compiler skip"
    );

    let tel_fail = query_telemetry(&socket, seq_before_fail);
    assert_eq!(tel_fail["window_summary"]["preliminary_hits_offered"], 1);
    assert_eq!(
        tel_fail["window_summary"]["preliminary_hits_failed_materialization"],
        1
    );
    assert_eq!(
        tel_fail["window_summary"]["served"], 0,
        "terminal-only invariant: failed materialization MUST NOT count as served"
    );
    assert_eq!(tel_fail["window_summary"]["compiler_skips_proven"], 0);
    assert_eq!(tel_fail["window_summary"]["refused"], 1);
    let failed_event = &tel_fail["action_events"][0];
    let failed_id = failed_event["operation_id"].as_str().unwrap();
    assert_eq!(failed_event["operation_history_recorded"], true);
    let failed_history = inspect_operation(&database, failed_id, 32).unwrap();
    assert_eq!(failed_history.total_events, 3);
    let failed_terminal = &failed_history.events.last().unwrap().record;
    assert_eq!(failed_terminal.outcome.as_deref(), Some("serve-failed"));
    assert_eq!(failed_terminal.materialization_succeeded, Some(false));
    assert_eq!(failed_terminal.compiler_skip_authorized, Some(false));
    let served_terminal = &retained_histories
        .iter()
        .find(|(_, history)| {
            history.events.last().unwrap().record.outcome.as_deref() == Some("served")
        })
        .unwrap()
        .1
        .events
        .last()
        .unwrap()
        .record;
    assert_eq!(failed_terminal.action_key, served_terminal.action_key);
    assert_eq!(failed_terminal.manifest_key, served_terminal.manifest_key);
    assert_ne!(failed_id, served_terminal.operation_id);
    retained_histories.push((failed_id.to_owned(), failed_history));

    // 4. Unknown disposition (client drops after preliminary `hit` without accepting)
    //    AND Refusal (primary workspace package `CARGO_PRIMARY_PACKAGE=1`).
    let seq_before_ru = tel_fail["seq"].as_u64().unwrap();
    {
        let drop_out = root.join("drop-unknown/target/debug/deps");
        std::fs::create_dir_all(&drop_out).unwrap();
        let req = dep_request_frame(
            &rustc,
            &home,
            &cargo_home,
            &pkg_stable,
            "dep_stable",
            &drop_out,
            false,
        );
        let (mut reader, mut writer) = open_session(&socket);
        writeln!(writer, "{req}").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["decision"], "hit");
        // Drop socket WITHOUT sending `rustc-accept` -> daemon records Unknown!
    }
    {
        let primary_out = root.join("primary-refusal/target/debug/deps");
        std::fs::create_dir_all(&primary_out).unwrap();
        let req = dep_request_frame(
            &rustc,
            &home,
            &cargo_home,
            &pkg_stable,
            "dep_stable",
            &primary_out,
            true,
        );
        let (mut reader, mut writer) = open_session(&socket);
        writeln!(writer, "{req}").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["decision"], "pass-through");
    }
    // Wait briefly for dropped-session cleanup on server task.
    let mut tel_ru = query_telemetry(&socket, seq_before_ru);
    let ru_deadline = Instant::now() + Duration::from_secs(5);
    while tel_ru["window_summary"]["eligible_total"]
        .as_u64()
        .unwrap_or(0)
        < 2
        && Instant::now() < ru_deadline
    {
        std::thread::sleep(Duration::from_millis(10));
        tel_ru = query_telemetry(&socket, seq_before_ru);
    }
    assert_eq!(tel_ru["window_summary"]["served"], 0);
    assert_eq!(tel_ru["window_summary"]["unknown"], 1);
    assert_eq!(tel_ru["window_summary"]["refused"], 1);
    assert_eq!(tel_ru["window_summary"]["eligible_total"], 2);

    // 5. Concurrent requests across 12 barrier-synchronized clients saturate
    //    LIVE_DECISION_WORKERS (8) and MATERIALIZATION_WORKERS (2), recording real
    //    monotonic scheduler wait intervals (`wait_us > 0`).
    let seq_before_conc = tel_ru["seq"].as_u64().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(12));
    let mut handles = Vec::new();
    for idx in 0..12 {
        let sock = socket.clone();
        let rustc_c = rustc.clone();
        let home_c = home.clone();
        let cargo_c = cargo_home.clone();
        let pkg_c = pkg_stable.clone();
        let out_c = root.join(format!("conc-{idx}/target/debug/deps"));
        std::fs::create_dir_all(&out_c).unwrap();
        let barrier_c = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier_c.wait();
            let mut local_starts = 0_usize;
            let (dec, skip) = drive_live_unit(
                &sock,
                &rustc_c,
                &home_c,
                &cargo_c,
                &pkg_c,
                "dep_stable",
                &out_c,
                &mut local_starts,
            );
            (dec, skip, local_starts)
        }));
    }
    let mut conc_served = 0_usize;
    for h in handles {
        let (dec, skip, starts) = h.join().expect("concurrent client thread");
        if dec == "served" {
            assert!(skip);
            assert_eq!(starts, 0);
            conc_served += 1;
        }
    }
    assert!(conc_served >= 1, "concurrent hits must serve cleanly");
    let tel_conc = query_telemetry(&socket, seq_before_conc);
    let wait_events = tel_conc["scheduler_wait_events"].as_array().unwrap();
    assert!(
        !wait_events.is_empty(),
        "concurrent requests must record real scheduler wait intervals"
    );
    assert!(
        wait_events
            .iter()
            .any(|e| e["wait_us"].as_u64().unwrap_or(0) > 0),
        "expected non-zero monotonic scheduler wait_us across concurrent requests: {wait_events:?}"
    );
    assert_eq!(tel_conc["events_truncated"], false);
    assert_eq!(tel_conc["window_summary"]["served"], conc_served);
    // A preparing response can contribute a wait without a terminal event.
    // Each observed terminal wait, however, must consume its own earlier
    // decision admission. Equal durations at microsecond precision are valid.
    let mut available = std::collections::BTreeMap::<u64, usize>::new();
    let mut decisions = wait_events
        .iter()
        .filter(|event| event["lane"] == "live-decision")
        .peekable();
    for action in tel_conc["action_events"].as_array().unwrap() {
        let seq = action["seq"].as_u64().unwrap();
        while let Some(event) = decisions.next_if(|e| e["seq"].as_u64().unwrap() < seq) {
            *available
                .entry(event["wait_us"].as_u64().unwrap())
                .or_default() += 1;
        }
        if action["scheduler_wait_us"].is_null() {
            assert_eq!(action["disposition"], "refused");
            continue;
        }
        let wait = action["scheduler_wait_us"].as_u64().unwrap();
        let count = available
            .get_mut(&wait)
            .expect("missing decision admission");
        assert!(*count > 0, "decision wait was attributed twice: {action}");
        *count -= 1;
    }

    // 6. Real `rabs-replay` paired runs against live `rabsd`:
    //    (a) No-socket A/A control -> queue_delay & nested_action_disposition NotInstrumented, self_comparison_not_win=true!
    let aa_report = run_pair_with_options(
        &root,
        None,
        None,
        2,
        true,
        Some(ComparisonArmKind::AaSelfNoiseFloor),
        Some(WorkloadHostCohort {
            workload: "cached-ladder".to_owned(),
            host: "local".to_owned(),
        }),
        &["sh".to_owned(), "-c".to_owned(), "printf aa-ok".to_owned()],
        &[],
    )
    .unwrap();
    assert!(aa_report.aa_mode);
    assert!(aa_report.self_comparison_not_win);
    let aa_json = pair_to_json(&aa_report);
    assert!(aa_json["b008_report"]["queue_delay"]["not_instrumented"].is_string());
    assert!(aa_json["b008_report"]["nested_action_disposition"]["not_instrumented"].is_string());
    assert!(aa_json["b008_report"]["spawn_overhead"]["samples"].as_u64() == Some(2));
    assert!(
        aa_json["b008_report"]["missing_groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["group"] == "queue_delay")
    );

    //    (b) Stale-counter control against the LIVE `rabsd` socket:
    //        command does NOT consult `rabsd`, so `rabsd`'s read-only status/telemetry probes
    //        MUST NOT advance `seq`, and `rabs-replay` MUST refuse queue_delay & nested hits!
    let stale_report = run_pair_with_options(
        &root,
        Some(Path::new("/unused/rabs-wrap")),
        Some(&socket),
        1,
        false,
        Some(ComparisonArmKind::StockBaseline),
        Some(WorkloadHostCohort {
            workload: "cached-ladder".to_owned(),
            host: "local".to_owned(),
        }),
        &[
            "sh".to_owned(),
            "-c".to_owned(),
            "printf stale-ok".to_owned(),
        ],
        &[],
    )
    .unwrap();
    let stale_json = pair_to_json(&stale_report);
    assert_eq!(
        stale_json["b008_report"]["speculation"]["speculative_actions_observed"],
        0
    );
    assert!(
        stale_json["b008_report"]["queue_delay"]["not_instrumented"]
            .as_str()
            .unwrap()
            .contains("stale-counter"),
        "live rabsd stale-counter control failed: {}",
        stale_json["b008_report"]["queue_delay"]
    );
    assert!(
        stale_json["b008_report"]["nested_action_disposition"]["not_instrumented"]
            .as_str()
            .unwrap()
            .contains("stale-counter"),
        "live rabsd stale-counter control failed on disposition: {}",
        stale_json["b008_report"]["nested_action_disposition"]
    );
    assert_eq!(stale_json["b008_report"]["spawn_overhead"]["samples"], 1);
    assert_eq!(
        stale_json["b008_report"]["daemon_probe_latency"]["samples"],
        1
    );

    //    (c) Live correlated paired run with our pure-Rust `pair_driver` executing real `rustc`
    //        on baseline vs live `rabsd` cached serve on candidate + byte-for-byte `.rmeta` parity!
    let driver = compile_pair_driver(&rustc, &root);
    let starts_file = root.join("driver_starts.log");
    // Give the launcher a compiler-wrapper basename. It still runs on
    // every arm, even when the daemon serves the nested dependency.
    let wrapper_sh = root.join("rabs-wrap");
    std::fs::write(
        &wrapper_sh,
        format!(
            "#!/bin/sh\nexport TEST_REAL_RUSTC='{}'\nexport TEST_HOME='{}'\nexport TEST_CARGO_HOME='{}'\nexport TEST_PKG_STABLE='{}'\nexport TEST_STARTS_FILE='{}'\nexec '{}'\n",
            rustc.display(),
            home.display(),
            cargo_home.display(),
            pkg_stable.display(),
            starts_file.display(),
            driver.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper_sh, std::fs::Permissions::from_mode(0o700)).unwrap();

    let live_pair = run_pair_with_options(
        &root,
        Some(Path::new("/live/rabs-wrap-marker")),
        Some(&socket),
        2,
        false,
        Some(ComparisonArmKind::LiveIncumbentRch),
        Some(WorkloadHostCohort {
            workload: "cached-ladder".to_owned(),
            host: "local".to_owned(),
        }),
        &[wrapper_sh.display().to_string()],
        &[PathBuf::from(
            "debug/deps/libdep_stable-dep_stable0000c0ffee.rmeta",
        )],
    )
    .unwrap();

    assert_eq!(
        live_pair.divergences, 0,
        "stock and cached serve must match byte-for-byte"
    );
    assert!(!live_pair.self_comparison_not_win);
    assert_eq!(live_pair.arm_kind, ComparisonArmKind::LiveIncumbentRch);

    // Independent compiler-start counter file MUST have exactly 2 lines (2 stock arms, 0 candidate arms!).
    let start_lines = std::fs::read_to_string(&starts_file)
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        start_lines, 2,
        "2 paired iterations must run real rustc ONLY on the 2 stock arms (0 on cached candidate arms)"
    );

    let live_json = pair_to_json(&live_pair);
    let b008 = &live_json["b008_report"];
    assert_eq!(b008["denominators"]["paired_rows"], 2);
    assert_eq!(b008["tool_seconds"]["candidate_executed_invocations"], 2);
    assert_eq!(b008["denominators"]["nested_eligible_actions"], 2);
    assert_eq!(b008["denominators"]["nested_rustc_actions"], 2);
    assert_eq!(b008["denominators"]["artifact_checks"], 2);
    assert!(
        b008["denominators"]["scheduler_wait_samples"]
            .as_u64()
            .unwrap()
            >= 2
    );
    assert!(b008["queue_delay"].get("not_instrumented").is_none());
    assert!(b008["scheduler_wait_us"].get("not_instrumented").is_none());
    assert!(b008["spawn_overhead"].get("not_instrumented").is_none());
    assert!(
        b008["daemon_probe_latency"]
            .get("not_instrumented")
            .is_none()
    );
    assert_eq!(b008["nested_action_disposition"]["served"], 2);
    assert_eq!(b008["speculation"]["speculative_actions_observed"], 0);
    assert_eq!(b008["nested_action_disposition"]["executed"], 0);
    assert_eq!(b008["nested_action_disposition"]["refused"], 0);
    assert_eq!(b008["nested_action_disposition"]["unknown"], 0);
    assert_eq!(
        b008["nested_action_disposition"]["compiler_skips_proven"],
        2
    );
    assert_eq!(
        b008["nested_action_disposition"]["standing"],
        "reported-not-gated"
    );
    assert_eq!(
        b008["nested_action_disposition"]["bounds"]["lower_permille"],
        1_000
    );
    assert_eq!(
        b008["nested_action_disposition"]["bounds"]["upper_permille"],
        1_000
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        live_pair.instrumented_groups, 12,
        "live rabsd + diagnostics + .rmeta + artifacts must measure all 12/12 B008 groups honestly"
    );

    // 7. Preserve actual A/A, stock, and incumbent samples separately for W2 cohort resampling,
    //    and verify [H/N, (H+U)/N] bounds crossing 90% cannot establish the descriptive goal.
    let cohort = WorkloadHostCohort {
        workload: "cached-ladder".to_owned(),
        host: "local".to_owned(),
    };
    let sessions = vec![
        CohortSessionSample {
            session_id: "aa-live".to_owned(),
            cohort: cohort.clone(),
            arm_kind: ComparisonArmKind::AaSelfNoiseFloor,
            pairs: aa_report
                .iterations
                .iter()
                .map(|r| {
                    (
                        r.baseline_duration_ms.max(1),
                        r.candidate_duration_ms.max(1),
                    )
                })
                .collect(),
        },
        CohortSessionSample {
            session_id: "stock-live".to_owned(),
            cohort: cohort.clone(),
            arm_kind: ComparisonArmKind::StockBaseline,
            pairs: stale_report
                .iterations
                .iter()
                .map(|r| {
                    (
                        r.baseline_duration_ms.max(1),
                        r.candidate_duration_ms.max(1),
                    )
                })
                .collect(),
        },
        CohortSessionSample {
            session_id: "incumbent-live".to_owned(),
            cohort,
            arm_kind: ComparisonArmKind::LiveIncumbentRch,
            pairs: live_pair
                .iterations
                .iter()
                .map(|r| {
                    (
                        r.baseline_duration_ms.max(1),
                        r.candidate_duration_ms.max(1),
                    )
                })
                .collect(),
        },
    ];
    let resampled = resample_cohort_paired_sessions(&sessions, 32, 0xCA5E_5EED);
    assert_eq!(
        resampled.len(),
        3,
        "A/A, stock, and incumbent preserved separately"
    );
    assert!(resampled[0].self_comparison_not_win);
    assert!(!resampled[1].self_comparison_not_win);
    assert!(!resampled[2].self_comparison_not_win);

    // Explicit N=0 undefined & uncertainty crossing 90% check.
    assert!(ServedFractionBounds::compute(0, 0, 0).is_none());
    let crossing_bounds = ServedFractionBounds::compute(85, 10, 100).unwrap();
    assert!(!crossing_bounds.certainly_meets_long_run_goal);
    assert!(crossing_bounds.uncertainty_crosses_goal);
    let summary_check = terminal_served_telemetry_from_outcomes(&[
        TerminalActionOutcome {
            action_class: ActionClass::RustcDependencyCompile,
            disposition: TerminalActionDisposition::Served,
            preliminary_hit: true,
            materialization_failed: false,
            compiler_skip_authorized: true,
            publication_committed: false,
            scheduler_wait_us: Some(15),
        },
        TerminalActionOutcome {
            action_class: ActionClass::RustcDependencyCompile,
            disposition: TerminalActionDisposition::Unknown,
            preliminary_hit: true,
            materialization_failed: false,
            compiler_skip_authorized: false,
            publication_committed: false,
            scheduler_wait_us: None,
        },
    ]);
    assert_eq!(
        summary_check.standing,
        ServedFractionStanding::ReportedNotGated
    );
    let _ = PairRatioSummary::compute(
        ComparisonArmKind::LiveIncumbentRch,
        &[(200, 50), (300, 100)],
    );

    daemon.stop();
    let mut restarted = spawn_live_daemon(&root);
    for (id, history) in retained_histories {
        let reopened = inspect_operation(&database, &id, 32).unwrap();
        assert_eq!(reopened.total_events, history.total_events);
        assert_eq!(
            reopened
                .events
                .iter()
                .map(|event| (&event.seq, &event.record))
                .collect::<Vec<_>>(),
            history
                .events
                .iter()
                .map(|event| (&event.seq, &event.record))
                .collect::<Vec<_>>()
        );
    }
    restarted.stop();
}
