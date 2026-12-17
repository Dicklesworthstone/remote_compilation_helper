//! `rabsd` — the RABS edge+coordinator daemon binary (bead S1; the
//! bridge plan's first process). Boots the real asupersync runtime
//! island via `rabs_asupersync::daemon_runtime` and prints the
//! obligation-accounted shutdown receipt as its final line.
//!
//! CLI (manual parsing — the sub-10ms `--version`/`--check-config`
//! budget rules out heavyweight argument machinery):
//!
//! - `--version` / `--help`
//! - `--check-config` — parse + validate config, print resolved values
//! - `--run-for-ms N` — auto-shutdown after N ms (acceptance harness)
//! - `--worker-prepare` — capture an explicit source projection into a saved bundle
//! - `--canonical-compile-local` — canonical local Cargo commands with dependency caching
//! - `--canonical-compile-service` — one persistent coordinator for concurrent canonical builds
//! - `--canonical-compile-remote-service` — pinned-mTLS canonical coordinator for remote clients
//! - `--canonical-compile-remote` — upload captured inputs and receive a canonical build result
//! - `--worker-exec-loopback` — receive one explicit worker execution and its files
//! - `--worker-exec-tls` — receive one pinned worker execution over mutual TLS/ATP
//! - `--worker-build-tls` — execute a prepared bundle and install verified outputs
//! - default: run until SIGTERM/SIGINT (asupersync signal listener)
//!
//! Config: `[rabs]` table in the RCH config file (`$RABS_CONFIG` file
//! override first, else `~/.config/rch/config.toml`), env overrides
//! `RABS_SOCKET_PATH`/`RABS_LOG_LEVEL`/`RABS_PREPARED_CONCURRENCY`. UNKNOWN `[rabs]` keys are a
//! typed refusal, not a silent ignore (config drift must be loud).

use rabs_asupersync::daemon_runtime::{
    DaemonRunOptions, LiveObligationTracker, SubsystemWork, run_daemon,
};
use rabs_cas::daemon_paths;
use rabsd::coord::prepared_operation::PreparedConcurrency;
use std::time::{Duration, Instant};

mod prepared_jobs;
mod worker_exec;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq, Eq)]
struct RabsConfig {
    socket_path: String,
    log_level: String,
    /// Bounded, daemon-owned execution and recovery slots for prepared jobs.
    prepared_concurrency: PreparedConcurrency,
    /// Opt-in live registry/Git dependency lane (bd-k52xe): exact keys,
    /// admitted local executions, evidence-gated serving. Off keeps every
    /// wrapper request in shadow mode (plan §154 rollout: observation →
    /// shadow → opt-in sampled serving).
    live_dependency: bool,
    /// Running build identity consulted against durable release verdicts (`bd-dockb`).
    build_identity: String,
    /// Release authorization mode (`advisory` by default; `required` refuses
    /// unproven builds).
    release_authorization: rabs_protocol::release_authorization::ReleaseAuthorizationMode,
}

impl RabsConfig {
    fn for_socket(socket_path: String) -> Self {
        Self {
            socket_path,
            log_level: "info".to_string(),
            prepared_concurrency: PreparedConcurrency::default(),
            live_dependency: false,
            build_identity: rabs_protocol::release_authorization::default_build_identity(),
            release_authorization:
                rabs_protocol::release_authorization::ReleaseAuthorizationMode::default(),
        }
    }
}

fn default_under_home(rel: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into())).join(rel)
}

/// Direct daemon and doctor startup must create the same private state root as
/// cargo-rabs. Existing permissions remain evidence for the cache admission
/// checks; creating a directory must never silently repair someone else's root.
fn prepare_state_directory(path: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn parse_release_authorization_mode(
    raw: &str,
    source: &str,
) -> Result<rabs_protocol::release_authorization::ReleaseAuthorizationMode, String> {
    match raw {
        "advisory" => Ok(rabs_protocol::release_authorization::ReleaseAuthorizationMode::Advisory),
        "required" => Ok(rabs_protocol::release_authorization::ReleaseAuthorizationMode::Required),
        other => Err(format!(
            "{source}={other:?}: expected \"advisory\" or \"required\""
        )),
    }
}

fn parse_prepared_concurrency(raw: &str, source: &str) -> Result<PreparedConcurrency, String> {
    let value = raw.parse::<usize>().map_err(|_| {
        format!(
            "{source} must be an integer between 1 and {}",
            PreparedConcurrency::MAX
        )
    })?;
    PreparedConcurrency::new(value).map_err(|error| format!("{source}: {error}"))
}

/// Parse the `[rabs]` table. Unknown keys refuse loudly.
fn parse_config(text: &str) -> Result<RabsConfig, String> {
    let value: toml::Table = text.parse().map_err(|e| format!("config parse: {e}"))?;
    let table = value
        .get("rabs")
        .map(|rabs| rabs.as_table().ok_or("[rabs] must be a table"))
        .transpose()?;
    let configured = table
        .and_then(|table| table.get("socket_path"))
        .map(|entry| entry.as_str().ok_or("rabs.socket_path must be a string"))
        .transpose()?;
    let mut config = RabsConfig::for_socket(daemon_paths::socket_path(configured)?);
    if let Some(table) = table {
        for (key, entry) in table {
            match key.as_str() {
                "socket_path" => {} // Resolved above, including the environment override.
                "log_level" => {
                    config.log_level = entry
                        .as_str()
                        .ok_or_else(|| "rabs.log_level must be a string".to_string())?
                        .to_string();
                }
                "prepared_concurrency" => {
                    let value = entry.as_integer().ok_or_else(|| {
                        "rabs.prepared_concurrency must be an integer".to_string()
                    })?;
                    config.prepared_concurrency = parse_prepared_concurrency(
                        &value.to_string(),
                        "rabs.prepared_concurrency",
                    )?;
                }
                "live_dependency" => {
                    config.live_dependency = entry
                        .as_bool()
                        .ok_or_else(|| "rabs.live_dependency must be a boolean".to_string())?;
                }
                "build_identity" => {
                    let id = entry
                        .as_str()
                        .ok_or_else(|| "rabs.build_identity must be a string".to_string())?
                        .trim();
                    if id.is_empty() {
                        return Err("rabs.build_identity must not be empty".to_string());
                    }
                    config.build_identity = id.to_string();
                }
                "release_authorization" => {
                    let raw = entry
                        .as_str()
                        .ok_or_else(|| "rabs.release_authorization must be a string".to_string())?;
                    config.release_authorization =
                        parse_release_authorization_mode(raw, "rabs.release_authorization")?;
                }
                unknown => {
                    return Err(format!(
                        "unknown [rabs] config key {unknown:?} — refusing (config drift \
                         must be loud); known keys: socket_path, log_level, prepared_concurrency, live_dependency, \
                         build_identity, release_authorization"
                    ));
                }
            }
        }
    }
    Ok(config)
}

fn load_config() -> Result<RabsConfig, String> {
    let mut config = parse_config(&daemon_paths::read_config()?.unwrap_or_default())?;
    if let Ok(level) = std::env::var("RABS_LOG_LEVEL") {
        config.log_level = level;
    }
    match std::env::var("RABS_PREPARED_CONCURRENCY") {
        Ok(value) => {
            config.prepared_concurrency =
                parse_prepared_concurrency(&value, "RABS_PREPARED_CONCURRENCY")?;
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("RABS_PREPARED_CONCURRENCY must be valid UTF-8".to_string());
        }
    }
    match std::env::var("RABS_LIVE_DEPENDENCY").as_deref() {
        Ok("1" | "true" | "on") => config.live_dependency = true,
        Ok("0" | "false" | "off") => config.live_dependency = false,
        Ok(other) => {
            return Err(format!(
                "RABS_LIVE_DEPENDENCY={other:?}: expected one of 1/true/on/0/false/off"
            ));
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("RABS_LIVE_DEPENDENCY must be valid UTF-8".into());
        }
    }
    if let Some(build_id) = std::env::var_os("RABS_BUILD_ID") {
        let trimmed = build_id
            .to_str()
            .ok_or("RABS_BUILD_ID must be valid UTF-8")?
            .trim();
        if trimmed.is_empty() {
            return Err("RABS_BUILD_ID must not be empty".to_string());
        }
        config.build_identity = trimmed.to_string();
    }
    if let Some(mode) = std::env::var_os("RABS_RELEASE_AUTHORIZATION") {
        config.release_authorization = parse_release_authorization_mode(
            mode.to_str()
                .ok_or("RABS_RELEASE_AUTHORIZATION must be valid UTF-8")?,
            "RABS_RELEASE_AUTHORIZATION",
        )?;
    }
    Ok(config)
}

/// Only stateful entry points require the implicit root. Standalone tools
/// and profile-driven operations have their own inputs.
fn state_directory_or_exit() -> std::path::PathBuf {
    daemon_paths::state_directory().unwrap_or_else(|error| {
        report_canonical_error(format_args!("rabsd: config error: {error}"));
        std::process::exit(1)
    })
}

fn log_line(kind: &str, fields: &[(&str, &str)]) {
    let mut line = format!("{{\"v\":1,\"kind\":\"{kind}\"");
    for (key, value) in fields {
        line.push_str(&format!(",\"{}\":\"{}\"", key, value.replace('"', "'")));
    }
    line.push('}');
    report_canonical_error(format_args!("{line}"));
}

fn report_canonical_error(message: std::fmt::Arguments<'_>) {
    #[cfg(target_os = "linux")]
    rabsd::coord::canonical_local::report_cli_error(message);
    #[cfg(not(target_os = "linux"))]
    eprintln!("{message}");
}

/// Deliver the final receipt without retaining an otherwise drained daemon
/// behind a stopped output consumer. A delivery failure remains an error:
/// clean ownership alone does not prove that the caller received its receipt.
fn write_shutdown_receipt(line: &str) -> std::io::Result<()> {
    use std::io::Write as _;

    let frame = format!("{line}\n");
    #[cfg(target_os = "linux")]
    {
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let mut output = rabsd::ControlledOutput::new(
            &std::io::stdout(),
            &stopped,
            Instant::now() + Duration::from_millis(100),
        )?;
        output.write_all(frame.as_bytes())
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::io::stdout().lock().write_all(frame.as_bytes())
    }
}

/// Gather installation facts and run the doctor. Exit code: 0 ok/warn
/// (fail-open — a warn must never fail a CI gate that only cares whether
/// RABS is catastrophically misconfigured), 1 on any Fail check.
fn run_doctor() -> i32 {
    use rabsd::doctor::{DoctorFacts, Severity, diagnose, overall, to_ndjson};
    let config = match load_config() {
        Ok(config) => config,
        Err(error) => {
            report_canonical_error(format_args!("rabsd: config error: {error}"));
            return 1;
        }
    };
    let state_dir = state_directory_or_exit();
    let socket = std::path::Path::new(&config.socket_path);

    let socket_present = socket.exists();
    let socket_mode = if socket_present {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(socket)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
    } else {
        None
    };
    // Liveness probe: connect + hello + status.
    let daemon_responsive = socket_present && probe_daemon(&config.socket_path);

    let breaker_path = std::env::var_os("RABS_BREAKER_FILE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| default_under_home(".cache/rch/rabs-breaker"));
    let breaker_bytes = std::fs::read(&breaker_path).ok();
    let breaker_present = breaker_bytes.is_some();
    let breaker_open = breaker_bytes
        .and_then(|b| rabs_protocol::wrapper_breaker::decode_state(&b))
        .is_some_and(|s| matches!(s, rabs_protocol::wrapper_breaker::BreakerState::Open { .. }));

    let state_dir_writable = probe_state_directory(&state_dir).is_ok();

    let support = rabs_sandbox::canonical_namespace::HostIsolationSupport::probe();
    let missing_facets: Vec<String> = support
        .missing_for_canonical()
        .into_iter()
        .map(str::to_string)
        .collect();

    let facts = DoctorFacts {
        socket_present,
        socket_mode,
        daemon_responsive,
        breaker_present,
        breaker_open,
        state_dir_writable,
        canonical_capable: missing_facets.is_empty(),
        missing_facets,
    };
    let checks = diagnose(&facts);
    deliver_reply(to_ndjson(&checks));
    i32::from(overall(&checks) == Severity::Fail)
}

/// Test the configured filesystem without ever opening a caller-owned name.
fn probe_state_directory(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::Write;
    prepare_state_directory(dir)?;
    tempfile::tempfile_in(dir)?.write_all(b"ok")
}

#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum OperatorReply {
    HelloOk {
        transport: u32,
        application: u32,
    },
    CoordStatus {
        v: u32,
        // Both availability states prove that the daemon responded.
        #[serde(rename = "available")]
        _available: bool,
    },
    Refusal {
        reason: String,
    },
    SpeculationStatus {
        #[serde(rename = "default_on_permitted")]
        _permitted: bool,
        #[serde(rename = "runs_count")]
        _runs: u64,
    },
    SpeculationGateResult {
        posture: String,
        #[serde(rename = "default_on_permitted")]
        _permitted: bool,
    },
    GitPrewarmResult {
        event_id: String,
        head_commit_oid: String,
        #[serde(rename = "receipt_seq")]
        _seq: u64,
    },
    CiPrewarmPromoteResult {
        commit_oid: String,
        profile_name: String,
        action_key: String,
        #[serde(rename = "receipt_seq")]
        _seq: u64,
    },
    IncidentRecorded {
        incident_id: String,
        namespace: String,
        class: String,
        #[serde(rename = "seq")]
        _seq: u64,
    },
    IncidentBundle {
        incident_id: String,
        namespace: String,
        v: u32,
        schema_version: u32,
        is_advisory_only: bool,
        claims_completed_containment: bool,
        claims_completed_recovery: bool,
    },
    IncidentList {
        v: u32,
        total_incidents: usize,
        truncated: bool,
        incidents: Vec<IncidentSummary>,
    },
}

#[derive(serde::Deserialize)]
struct IncidentSummary {
    incident_id: String,
    namespace: String,
}

impl OperatorReply {
    // Match the request using the same redacted identifiers as IncidentStore.
    // Retain the original frame for delivery, including additive peer fields.
    fn answers(&self, request: &serde_json::Value) -> bool {
        use rabs_protocol::incident_bundle::{
            BundleSchemaCompatibility, INCIDENT_BUNDLE_SCHEMA_VERSION, sanitize_incident_identifier,
            validate_bundle_schema_version,
        };
        let matches_field = |field: &str, actual: &str| {
            !actual.is_empty() && request[field].as_str() == Some(actual)
        };
        let identifier = |field: &str| {
            request[field]
                .as_str()
                .map(|value| sanitize_incident_identifier(value, std::env::var("HOME").ok().as_deref()))
                .filter(|value| !value.is_empty())
        };
        match (request["kind"].as_str(), self) {
            (Some("status"), Self::CoordStatus { v: 1, .. })
            | (Some("speculation-status"), Self::SpeculationStatus { .. }) => true,
            (Some("speculation-gate"), Self::SpeculationGateResult { posture, .. }) => {
                !posture.is_empty()
            }
            (Some("git-prewarm"), Self::GitPrewarmResult { event_id, head_commit_oid, .. }) => {
                matches_field("event_id", event_id) && matches_field("head_commit_oid", head_commit_oid)
            }
            (Some("ci-prewarm-promote"), Self::CiPrewarmPromoteResult {
                commit_oid, profile_name, action_key, ..
            }) => {
                matches_field("commit_oid", commit_oid)
                    && matches_field("profile_name", profile_name)
                    && action_key.len() == 64
                    && action_key.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && request["claim"]["action_key_hex"].as_str()
                        .is_some_and(|key| action_key.eq_ignore_ascii_case(key))
            }
            (Some("incident-record"), Self::IncidentRecorded {
                incident_id, namespace, class, ..
            }) => {
                identifier("incident_id").as_deref() == Some(incident_id.as_str())
                    && identifier("namespace").as_deref().unwrap_or("default") == namespace
                    && matches_field("class", class)
            }
            (Some("incident-bundle"), Self::IncidentBundle {
                incident_id, namespace, v, schema_version, is_advisory_only,
                claims_completed_containment, claims_completed_recovery,
            }) => {
                v == schema_version
                    && identifier("incident_id").as_deref() == Some(incident_id.as_str())
                    && identifier("namespace").is_none_or(|ns| ns == *namespace)
                    && match validate_bundle_schema_version(*v) {
                        Ok(BundleSchemaCompatibility::CurrentV2) => true,
                        Ok(BundleSchemaCompatibility::LegacyV1Advisory) => {
                            *is_advisory_only && !claims_completed_containment && !claims_completed_recovery
                        }
                        Err(_) => false,
                    }
            }
            (Some("incident-list"), Self::IncidentList {
                v, total_incidents, truncated, incidents,
            }) => {
                let namespace = identifier("namespace");
                *v == INCIDENT_BUNDLE_SCHEMA_VERSION
                    && *total_incidents >= incidents.len()
                    && *truncated == (*total_incidents > incidents.len())
                    && incidents.iter().all(|row| {
                        !row.incident_id.is_empty() && !row.namespace.is_empty()
                            && namespace.as_ref().is_none_or(|ns| ns == &row.namespace)
                    })
            }
            _ => false,
        }
    }
}

/// Bound both the complete exchange and each newline-delimited frame. A
/// responsive peer may fragment its replies, but partial or incompatible
/// replies cannot establish that the configured daemon responded.
fn probe_daemon(socket_path: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    daemon_json_exchange(socket_path, &serde_json::json!({"kind":"status"}), deadline, 128 * 1024)
        .is_ok_and(|reply| !reply.refused)
}

struct OperatorFrame {
    line: String,
    refused: bool,
}

fn daemon_json_exchange(
    socket_path: &str,
    request: &serde_json::Value,
    deadline: Instant,
    reply_limit: usize,
) -> std::io::Result<OperatorFrame> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "daemon exchange timed out"))
    };
    let mut payload = serde_json::to_vec(request)?;
    if payload.len() >= rabsd::edge::server::MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "request exceeds daemon frame size limit"));
    }
    payload.push(b'\n');
    let stream = UnixStream::from(rustix::net::socket(
        AddressFamily::UNIX,
        SocketType::STREAM,
        None,
    )?);
    stream.set_nonblocking(true)?;
    match rustix::net::connect(&stream, &SocketAddrUnix::new(socket_path)?) {
        Ok(()) => {}
        Err(rustix::io::Errno::INPROGRESS) => loop {
            let left = remaining()?;
            let timeout = Timespec {
                tv_sec: left.as_secs() as i64,
                tv_nsec: left.subsec_nanos().into(),
            };
            let mut fds = [PollFd::new(&stream, PollFlags::OUT)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {
                    rustix::net::sockopt::socket_error(&stream)??;
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        },
        Err(error) => return Err(error.into()),
    }
    stream.set_nonblocking(false)?;
    let mut peer = BufReader::new(stream);
    let mut exchange = |mut bytes: &[u8], maximum: usize| -> io::Result<(String, OperatorReply)> {
        while !bytes.is_empty() {
            peer.get_ref().set_write_timeout(Some(remaining()?))?;
            match peer.get_mut().write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = &bytes[n..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        let mut frame = Vec::new();
        loop {
            peer.get_ref().set_read_timeout(Some(remaining()?))?;
            let bytes = peer.fill_buf()?;
            if bytes.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete daemon reply",
                ));
            }
            let newline = bytes.iter().position(|byte| *byte == b'\n');
            let count = newline.unwrap_or(bytes.len());
            if frame.len() + count >= maximum {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "daemon reply too large",
                ));
            }
            frame.extend_from_slice(&bytes[..count]);
            peer.consume(count + usize::from(newline.is_some()));
            if newline.is_some() {
                let line = String::from_utf8(frame)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid daemon reply encoding"))?;
                let reply = serde_json::from_str(&line)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid daemon reply"))?;
                remaining()?;
                return Ok((line, reply));
            }
        }
    };
    let hello = b"{\"kind\":\"hello\",\"transport\":{\"minimum_compatible\":1,\"current\":1},\"application\":{\"minimum_compatible\":1,\"current\":1}}\n";
    let (line, reply) = match exchange(hello, 64 * 1024)? {
        (_, OperatorReply::HelloOk { transport: 1, application: 1 }) => {
            exchange(&payload, reply_limit)?
        }
        refusal @ (_, OperatorReply::Refusal { .. }) => refusal,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "incompatible daemon hello")),
    };
    let refused = matches!(&reply, OperatorReply::Refusal { reason } if !reason.trim().is_empty());
    if !refused && !reply.answers(request) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "daemon reply does not match request"));
    }
    Ok(OperatorFrame { line, refused })
}

fn read_bounded_cli_json(path: &std::path::Path) -> Result<serde_json::Value, String> {
    use std::io::Read as _;
    const LIMIT: u64 = 64 * 1024;
    let file =
        std::fs::File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|error| format!("stat {}: {error}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} must be a regular file", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if bytes.len() as u64 > LIMIT {
        return Err(format!("{} exceeds 64 KiB frame limit", path.display()));
    }
    serde_json::from_slice(&bytes).map_err(|error| format!("parse {}: {error}", path.display()))
}

fn daemon_json_exchange(socket_path: &str, request: &serde_json::Value) -> Result<String, String> {
    use std::io::{BufReader, Write};
    const MAX_REPLY_BYTES: usize = 256 * 1024;

    let payload =
        serde_json::to_string(request).map_err(|error| format!("encode request: {error}"))?;
    if payload.len() >= rabsd::edge::server::MAX_FRAME_BYTES {
        return Err("request exceeds daemon frame size limit".to_owned());
    }
    let stream = std::os::unix::net::UnixStream::connect(socket_path)
        .map_err(|error| format!("no daemon at {socket_path}: {error}"))?;
    let timeout = Some(Duration::from_secs(10));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|error| format!("clone daemon socket: {error}"))?,
    );
    let mut writer = stream;

    let hello = "{\"kind\":\"hello\",\"transport\":{\"minimum_compatible\":1,\"current\":1},\"application\":{\"minimum_compatible\":1,\"current\":1}}\n";
    writer
        .write_all(hello.as_bytes())
        .map_err(|error| format!("write hello: {error}"))?;
    let hello_line = read_bounded_line(&mut reader, 64 * 1024)?;
    let hello_reply: serde_json::Value = serde_json::from_str(&hello_line)
        .map_err(|error| format!("invalid hello reply: {error}"))?;
    if hello_reply.get("kind").and_then(serde_json::Value::as_str) != Some("hello-ok")
        || hello_reply
            .get("transport")
            .and_then(serde_json::Value::as_u64)
            != Some(1)
        || hello_reply
            .get("application")
            .and_then(serde_json::Value::as_u64)
            != Some(1)
    {
        return Err(format!("daemon rejected hello: {hello_line}"));
    }

    writer
        .write_all(payload.as_bytes())
        .and_then(|()| writer.write_all(b"\n"))
        .map_err(|error| format!("write request: {error}"))?;
    read_bounded_line(&mut reader, MAX_REPLY_BYTES)
}

fn read_bounded_line(
    reader: &mut std::io::BufReader<std::os::unix::net::UnixStream>,
    limit: usize,
) -> Result<String, String> {
    use std::io::BufRead as _;
    let mut frame = Vec::new();
    loop {
        let bytes = reader
            .fill_buf()
            .map_err(|error| format!("read daemon reply: {error}"))?;
        if bytes.is_empty() {
            return Err("incomplete daemon reply (unexpected EOF)".to_owned());
        }
        let newline = bytes.iter().position(|byte| *byte == b'\n');
        let count = newline.unwrap_or(bytes.len());
        if frame.len() + count >= limit {
            return Err("daemon reply exceeds frame size bound".to_owned());
        }
        frame.extend_from_slice(&bytes[..count]);
        reader.consume(count + usize::from(newline.is_some()));
        if newline.is_some() {
            return String::from_utf8(frame)
                .map_err(|error| format!("daemon reply is not valid UTF-8: {error}"));
        }
    }
}

const WORKER_PREPARE_USAGE: &str = "usage: rabsd --worker-prepare <absolute-source-root> <spec.json> <new-absolute-bundle-directory>";

/// A specification is local operator input, never a network frame or an
/// executable request. Bound it before capture and let the shared preparation
/// path validate its fields and construct the sole source-manifest identity.
fn prepare_from_arguments(args: &[String]) -> std::io::Result<serde_json::Value> {
    prepare_from_arguments_with(args, |_| Ok(()))
}

/// The combined TLS build may reserve an ID before the immutable request is
/// constructed. Standalone preparation keeps exact caller-supplied identities.
fn prepare_from_arguments_with(
    args: &[String],
    before_capture: impl FnOnce(&mut serde_json::Value) -> std::io::Result<()>,
) -> std::io::Result<serde_json::Value> {
    prepare_from_arguments_using(
        args,
        before_capture,
        rabsd::coord::source_delivery::prepare_source_bundle,
    )
}

fn prepare_template_from_arguments(
    args: &[String],
    before_capture: impl FnOnce(&mut serde_json::Value) -> std::io::Result<()>,
) -> std::io::Result<serde_json::Value> {
    prepare_from_arguments_using(
        args,
        before_capture,
        rabsd::coord::source_delivery::prepare_source_template,
    )
}

fn prepare_from_arguments_using(
    args: &[String],
    before_capture: impl FnOnce(&mut serde_json::Value) -> std::io::Result<()>,
    prepare: impl FnOnce(
        &std::path::Path,
        &serde_json::Value,
        &std::path::Path,
    ) -> std::io::Result<serde_json::Value>,
) -> std::io::Result<serde_json::Value> {
    use rabsd::coord::worker_delivery::MAX_FRAME_BYTES;
    use std::io::{self, Read};
    use std::path::Path;

    let [source, specification, destination] = args else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            WORKER_PREPARE_USAGE,
        ));
    };
    if !Path::new(source).is_absolute()
        || !Path::new(destination).is_absolute()
        || specification.is_empty()
        || specification.starts_with("--")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            WORKER_PREPARE_USAGE,
        ));
    }
    let metadata = std::fs::symlink_metadata(specification)?;
    if !metadata.is_file() || metadata.len() > MAX_FRAME_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "preparation specification must be a bounded ordinary file, not a link or special file",
        ));
    }
    let file = std::fs::File::open(specification)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "specification changed type",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FRAME_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "specification exceeds request bound",
        ));
    }
    let mut specification = serde_json::from_slice(&bytes)?;
    before_capture(&mut specification)?;
    prepare(Path::new(source), &specification, Path::new(destination))
}

/// Preparation has no execution side effects, even on error. Return a single
/// machine-readable summary on stdout and keep failures on stderr. A failed
/// output write must not report CLI success after the bundle was saved.
fn run_prepare(args: &[String]) -> i32 {
    use std::io::Write;

    let result = prepare_from_arguments(args).and_then(|report| {
        let mut output = std::io::stdout().lock();
        writeln!(output, "{report}")?;
        output.flush()
    });
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "kind":"worker-prepare-failed", "directory":args.get(2),
                    "detail":error.to_string(), "executed":false,
                    "remediation":"Inspect any existing bundle; preparation never overwrites it. Use a new destination after correcting the specification."
                })
            );
            if error.kind() == std::io::ErrorKind::InvalidInput {
                2
            } else {
                1
            }
        }
    }
}

fn telemetry_work(
    coord: std::sync::Arc<rabsd::coord::live::CoordLive>,
    tracker: std::sync::Arc<LiveObligationTracker>,
) -> SubsystemWork {
    Box::new(move |_cx, mut shutdown| {
        Box::pin(async move {
            let live_obligations = tracker.outstanding_count().to_string();
            log_line(
                "rabsd-telemetry-ready",
                &[
                    ("subsystems", "4"),
                    ("outstanding_obligations", &live_obligations),
                ],
            );
            shutdown.wait().await;
            let stats = coord.l1_stats();
            let remaining_obligations = tracker.outstanding_count().to_string();
            let l1_hits = stats.hits.to_string();
            let l1_misses = stats.misses.to_string();
            let l1_evictions = stats.evictions.to_string();
            let authority = if coord.authority().is_some() {
                "active"
            } else {
                "none"
            };
            log_line(
                "rabsd-telemetry-drain",
                &[
                    ("authority", authority),
                    ("l1_hits", &l1_hits),
                    ("l1_misses", &l1_misses),
                    ("l1_evictions", &l1_evictions),
                    ("outstanding_obligations", &remaining_obligations),
                ],
            );
            Ok(())
        })
    })
}

fn main() {
    if let Some(info) = rabs_protocol::release_authorization::build_info_for_args(
        "rabsd",
        std::env::args_os().skip(1),
    ) {
        println!("{info}");
        return;
    }
    if let Some(compat) =
        rabs_protocol::compat_doctor::compat_info_for_args("rabsd", std::env::args_os().skip(1))
    {
        println!("{compat}");
        return;
    }
    let boot_started_at = Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("rabsd {VERSION}");
            return;
        }
        Some("--help") => {
            println!(
                "rabsd {VERSION} — RABS edge+coordinator daemon\n\
                 \n\
                 USAGE: rabsd [--version|--help|--check-config|--run-for-ms N]\n\
                 CANONICAL LOCAL: rabsd --canonical-compile-local <profile.json>\n\
                 Captures source/toolchain, then runs selected cargo check/build/clippy/doc/test/run/bench --offline --locked at canonical paths.\n\
                 profile version canonical-compile-local-v1 requires source_root, toolchain_root, state_root,\n\
                 operation_root and wrapper absolute paths; state/operation roots must already be private (0700).\n\
                 Optional manifest (Cargo.toml), vendor or cargo_home_source, jobs (1), timeout_seconds (1800).\n\
                 command is check (default), build, clippy, doc, test, run or bench; selection chooses packages, features, targets and profiles.\n\
                 A check without selection means --lib; build, test --no-run and bench --no-run retain their completed target directory.\n\
                 Clippy requires captured cargo-clippy/clippy-driver, supports no_deps and lint_args, and never serves lint action-cache hits.\n\
                 Doc requires captured rustdoc, supports no_deps/document_private_items, and retains generated documentation in target_dir.\n\
                 Test selection accepts doc, no_run, no_fail_fast, test_filter and literal test_args after --.\n\
                 Tests/doctests execute on every request; doctests use captured rustdoc and failures retain Cargo's status.\n\
                 Run selects one binary/example with literal run_args; Bench supports no_run, no_fail_fast, test_filter and test_args.\n\
                 Run/Bench bodies execute every time; select stdin=closed for EOF or stdin_file for a captured source-relative file.\n\
                 Omitted stdin inherits nonterminal input in standalone mode: use a pipe, file or /dev/null.\n\
                 Linux namespaces and nightly Cargo unit-graph planning are required.\n\
                 Test, Clippy, Run, Bench and selected build-script/proc-macro graphs require isolated workers for dependency cache authority.\n\
                 Without a worker those units compile normally; source/HOME are read-only and networking is isolated.\n\
                 External metadata and isolated worker archives use the evidence-gated cache; workspace crates compile normally.\n\
                 This mode honors the configured build identity and release authorization policy.\n\
                 CANONICAL SERVICE: rabsd --canonical-compile-service <service.json>\n\
                 service version canonical-compile-service-v1 requires state_root, socket, max_roots and jobs_per_root.\n\
                 Set service_socket in a canonical local profile to attach to that running service.\n\
                 Independent builds share one coordinator and worker pool, with private targets and scoped cancellation.\n\
                 Busy or unavailable services fail without local fallback. Run/Bench require explicit closed or captured-file stdin.\n\
                 REMOTE CANONICAL SERVICE: rabsd --canonical-compile-remote-service <service.json>\n\
                 service version canonical-compile-remote-service-v1 requires listen, state_root, input_root, operation_root,\n\
                 wrapper, tls (ca/certificate/private_key), allowed_edge_pins, max_roots and jobs_per_root.\n\
                 REMOTE CANONICAL CLIENT: rabsd --canonical-compile-remote <profile.json>\n\
                 client version canonical-compile-remote-v1 requires coordinator, server_name, coordinator_pin, tls,\n\
                 source_root, toolchain_root, staging_root, output_destination and settings (command/selection/jobs/env).\n\
                 Captures inputs on the client, runs Cargo at the shared coordinator, and returns verified ordinary-file outputs.\n\
                 Dedicated pinned mutual TLS and matching build identities are required; release policy cannot be downgraded.\n\
                 State/input/operation roots and the client output parent must be private; output_destination must be new.\n\
                 Returned outputs are limited to 512 MiB and 4096 files. Unsupported trees refuse without partial installation.\n\
                 Check is the default; Run/Bench accept settings.stdin=closed or settings.stdin_file, never inherited client input.\n\
                 Accepted operations reconnect within fixed deadlines while the same client and service survive; execution is never retried.\n\
                 See docs/rabs-canonical-cargo.md for complete profiles, dependency-worker setup and output semantics.\n\
                 PREPARE: rabsd --worker-prepare <absolute-source-root> <spec.json> <new-absolute-bundle-directory>\n\
                 spec.json uses canonical-exec fields plus source_files, source_roots or cargo_source,\n\
                 instead of source_manifest or workspace_backing. Preparation does not build.\n\
                 cargo_source: {{manifest: \"app/Cargo.toml\"}} discovers a locked offline local Cargo graph.\n\
                 Optional toolchain_source: \"/absolute/local/toolchain\" binds the worker to those toolchain bytes.\n\
                 Preparation saves request.json and source/; only selected regular files are copied.\n\
                 Execute with --source-root <bundle>/source and <bundle>/request.json, not the old checkout.\n\
                 OPERATOR: rabsd --worker-exec-loopback <127.0.0.1:port> <worker> <request.json> <new-absolute-directory>\n\
                 SECURE: rabsd --worker-exec-tls <IP:port> <worker> <worker-spki-sha256> <request.json> <new-absolute-directory>\n\
                 BUILD: rabsd --worker-build-tls [--replay-diagnostics] [--resume] <IP:port> <worker> <worker-spki-sha256> <bundle> <delivery> <outputs>\n\
                 BUILD LOCAL: rabsd --worker-build-loopback [--replay-diagnostics] [--resume] <127.0.0.1:port> <worker> <bundle> <delivery> <outputs>\n\
                 ATP OBJECT SERVE: rabsd --atp-object-serve --bind <IP:port> --cas-dir <abs-dir> --allow-pin <64-hex> [--seed-file <abs-path>...] [--max-sessions <N>]\n\
                 ATP OBJECT FETCH: rabsd --atp-object-fetch --connect <host:port> --server-pin <64-hex> --cas-dir <abs-dir> --digest <64-hex> --total-bytes <N> [--j027-probes <N>]\n\
                 CROSS-EDGE COORD: rabsd --cross-edge-coord-serve --edge-bind <IP:port> --worker-bind <IP:port> --cas-dir <abs-dir> --cluster-id <name> --allow-edge-pin <64-hex>... --allow-worker-pin <64-hex>... [--run-for-ms <N>]\n\
                 Build paths are absolute. Successful builds install every verified artifact into a new output tree.\n\
                 --replay-diagnostics prints verified stdout/stderr on success or failure, with the JSON report on stderr.\n\
                 Repeating a complete build verifies local delivery and outputs without a worker; --resume never executes.\n\
                 Combined TLS --prepare-from accepts request_id: \"allocate\" in local specifications only.\n\
                 It durably reserves a worker ID under RABS_STATE_DIR and holds admission through dispatch.\n\
                 Direct build bundles and result recovery keep their original assigned numeric request IDs.\n\
                 DAEMON JOB: rabsd --job-submit <id32hex> <listen-IP:port> <worker> <pin> <bundle> <delivery> <outputs>\n\
                 CAPTURE AND QUEUE: rabsd --job-build [--live-stderr] --prepare-from <source-root> <spec.json> <id32hex> <listen-IP:port> <worker> <pin> <bundle> <delivery> <outputs>\n\
                 POOL: rabsd --job-build [--live-stderr] --prepare-from <source-root> <spec.json> <id32hex> --worker-pool <pool.json> <bundle> <delivery> <outputs>\n\
                 pool.json is an ordered array of {{address, worker, worker_spki_sha256}} for 1..32 pinned workers.\n\
                 The daemon selects the least queued/running load once; recovery stays with that worker.\n\
                 --job-build requires request_id: \"allocate\", captures immutable inputs, queues once, then replays verified diagnostics.\n\
                 Worker IDs are assigned only when the daemon claims each job. Client exit does not cancel it; use --job-cancel.\n\
                 Retry admission of that SAME saved template/ID: --job-submit-allocated <id32hex> <listen-IP:port> <worker> <pin> <bundle> <delivery> <outputs>\n\
                 Retry the SAME pool intent: --job-submit-pool <id32hex> <pool.json> <bundle> <delivery> <outputs>\n\
                 Inspect/cancel: --job-status <id32hex> | --job-cancel <id32hex>\n\
                 Wait and replay diagnostics: --job-wait [--live-stderr] <id32hex> [timeout-seconds]\n\
                 --live-stderr shows a bounded whole-Cargo stderr prefix while running, then verifies it before replaying the exact suffix.\n\
                 Cargo stdout and artifact readiness remain withheld until verified completion and installation. A gap defers stderr; a failed console write never retries.\n\
                 Follow live NDJSON previews: --job-follow <id32hex> [timeout-seconds]\n\
                 Recover: --job-resume <id32hex> <new-delivery> [old-prefix-directory]\n\
                 Confirm release: --job-acknowledge <id32hex> <owned-delivery>\n\
                 Finish local installation: --job-recover-local <id32hex> <owned-delivery>\n\
                 Jobs require a running daemon and a prepared source/toolchain binding. Inspect listen_address before connecting the worker.\n\
                 Reuse the same job ID after a lost response. Resume retrieves the original result without executing again.\n\
                 TLS requires RABS_COORD_TLS_CA, RABS_COORD_TLS_CERT and RABS_COORD_TLS_KEY.\n\
                 The operator lane is plaintext loopback only, not authenticated fleet transport.\n\
                 \n\
                 Runs until SIGTERM/SIGINT; prints the obligation-accounted\n\
                 shutdown receipt (JSON) as its final stdout line.\n\
                 Config: [rabs] table ($RABS_CONFIG or ~/.config/rch/config.toml);\n\
                 prepared_concurrency = 4 controls 1..32 owned execution/recovery slots.\n\
                 env: RABS_SOCKET_PATH, RABS_LOG_LEVEL, RABS_PREPARED_CONCURRENCY, RABS_CI_PREWARM_POLICY.\n\
                 SPECULATION / PREWARM:\n\
                   --speculation-status                Query live pressure, ROI panel, and default-on posture\n\
                   --speculation-gate [request.json]   Record latency/pressure sample and evaluate default-on gate\n\
                   --git-prewarm <event.json>          Trigger post-checkout/post-merge/CI-push critical-path prewarm\n\
                   --ci-prewarm-promote <claim.json>   Submit a signed S011 CI canonical prewarm trust-tier claim\n\
                 INCIDENT BUNDLES (R008):\n\
                   --incident-record <event.json>      Record an authoritative incident event on live rabsd\n\
                   --incident-bundle <id> [--namespace <ns>] [--offline]\n\
                                                       Collect an authoritative v2 incident bundle (live or read-only offline)\n\
                   --incident-advisory <class>         Emit an explicit advisory-only template (never claims containment)\n\
                   --incident-list [--namespace <ns>] [--offline]\n\
                                                       List recorded incidents scoped to a namespace"
            );
            return;
        }
        Some(
            remote_mode @ ("--canonical-compile-remote-service" | "--canonical-compile-remote"),
        ) => {
            if args.len() != 2 {
                report_canonical_error(format_args!("usage: rabsd {remote_mode} <profile.json>"));
                std::process::exit(2);
            }
            #[cfg(target_os = "linux")]
            {
                let config = match load_config() {
                    Ok(config) => config,
                    Err(error) => {
                        report_canonical_error(format_args!("rabsd: {error}"));
                        std::process::exit(2);
                    }
                };
                use rabs_protocol::subscriber_interest::ChildTermination;

                let path = std::path::Path::new(&args[1]);
                let result = if remote_mode == "--canonical-compile-remote-service" {
                    rabsd::coord::canonical_local::remote_service::run_service_profile(
                        path,
                        config.release_authorization,
                        config.build_identity,
                    )
                    .map(|()| ChildTermination::Exited(0))
                } else {
                    rabsd::coord::canonical_local::remote_service::run_client_profile(
                        path,
                        config.release_authorization,
                        config.build_identity,
                    )
                };
                let termination = match result {
                    Ok(termination) => termination,
                    Err(error) => {
                        report_canonical_error(format_args!("rabsd {remote_mode}: {error}"));
                        ChildTermination::Exited(
                            if error.kind() == std::io::ErrorKind::InvalidInput {
                                2
                            } else {
                                1
                            },
                        )
                    }
                };
                rabsd::coord::canonical_local::exit_like(termination);
            }
            #[cfg(not(target_os = "linux"))]
            {
                report_canonical_error(format_args!("rabsd {remote_mode} requires Linux support"));
                std::process::exit(2);
            }
        }
        Some("--canonical-compile-service") => {
            if args.len() != 2 {
                report_canonical_error(format_args!(
                    "usage: rabsd --canonical-compile-service <service.json>"
                ));
                std::process::exit(2);
            }
            #[cfg(target_os = "linux")]
            {
                let config = match load_config() {
                    Ok(config) => config,
                    Err(error) => {
                        report_canonical_error(format_args!("rabsd: {error}"));
                        std::process::exit(2);
                    }
                };
                let result = rabsd::coord::canonical_local::service::run_service_profile(
                    std::path::Path::new(&args[1]),
                    config.release_authorization,
                    config.build_identity,
                );
                let code = match result {
                    Ok(()) => 0,
                    Err(error) => {
                        report_canonical_error(format_args!("rabsd canonical service: {error}"));
                        if error.kind() == std::io::ErrorKind::InvalidInput {
                            2
                        } else {
                            1
                        }
                    }
                };
                std::process::exit(code);
            }
            #[cfg(not(target_os = "linux"))]
            {
                report_canonical_error(format_args!(
                    "rabsd canonical service requires Linux namespace support"
                ));
                std::process::exit(2);
            }
        }
        Some("--canonical-compile-local") => {
            if args.len() != 2 {
                report_canonical_error(format_args!(
                    "usage: rabsd --canonical-compile-local <profile.json>"
                ));
                std::process::exit(2);
            }
            #[cfg(target_os = "linux")]
            {
                let config = match load_config() {
                    Ok(config) => config,
                    Err(error) => {
                        report_canonical_error(format_args!("rabsd: {error}"));
                        std::process::exit(2);
                    }
                };
                let result = rabsd::coord::canonical_local::run_profile_with_release(
                    std::path::Path::new(&args[1]),
                    config.release_authorization,
                    config.build_identity,
                );
                let termination = match result {
                    Ok(termination) => termination,
                    Err(error) => {
                        report_canonical_error(format_args!(
                            "rabsd canonical compilation: {error}"
                        ));
                        rabs_protocol::subscriber_interest::ChildTermination::Exited(
                            if error.kind() == std::io::ErrorKind::InvalidInput {
                                2
                            } else {
                                1
                            },
                        )
                    }
                };
                rabsd::coord::canonical_local::exit_like(termination);
            }
            #[cfg(not(target_os = "linux"))]
            {
                report_canonical_error(format_args!(
                    "rabsd canonical check requires Linux namespace support"
                ));
                std::process::exit(2);
            }
        }
        Some("--worker-prepare") => {
            std::process::exit(run_prepare(&args[1..]));
        }
        Some("--worker-exec-loopback") => {
            std::process::exit(worker_exec::run(&args[1..]));
        }
        Some("--worker-exec-tls") => {
            std::process::exit(worker_exec::run_tls(&args[1..]));
        }
        Some("--worker-build-loopback") => {
            std::process::exit(worker_exec::run_build(&args[1..]));
        }
        Some("--worker-build-tls") => {
            std::process::exit(worker_exec::run_build_tls(&args[1..]));
        }
        Some("--atp-object-serve") => {
            std::process::exit(worker_exec::run_atp_object_serve(&args[1..]));
        }
        Some("--atp-object-fetch") => {
            std::process::exit(worker_exec::run_atp_object_fetch(&args[1..]));
        }
        Some("--cross-edge-coord-serve") => {
            std::process::exit(worker_exec::run_cross_edge_coord_serve(&args[1..]));
        }
        Some(
            "--job-build"
            | "--job-submit"
            | "--job-submit-allocated"
            | "--job-submit-pool"
            | "--job-status"
            | "--job-wait"
            | "--job-follow"
            | "--job-cancel"
            | "--job-resume"
            | "--job-acknowledge"
            | "--job-recover-local",
        ) => {
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    prepared_jobs::report_client_error(format_args!(
                        "rabsd: config error: {error}"
                    ));
                    std::process::exit(1);
                }
            };
            std::process::exit(prepared_jobs::run(&args, &config.socket_path));
        }
        Some("--doctor") => {
            let code = run_doctor();
            std::process::exit(code);
        }
        Some("--coord-status") => {
            // Live query over the real socket: connect, hello, status.
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    report_canonical_error(format_args!("rabsd: config error: {error}"));
                    std::process::exit(1);
                }
            };
            match daemon_json_exchange(&config.socket_path, &serde_json::json!({"kind": "status"}))
            {
                Ok(reply) => {
                    println!("{reply}");
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--speculation-status") => {
            if args.len() != 1 {
                eprintln!("usage: rabsd --speculation-status");
                std::process::exit(2);
            }
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("rabsd: config error: {error}");
                    std::process::exit(1);
                }
            };
            match daemon_json_exchange(
                &config.socket_path,
                &serde_json::json!({"kind": "speculation-status"}),
            ) {
                Ok(reply) => {
                    println!("{reply}");
                    let refused = serde_json::from_str::<serde_json::Value>(&reply)
                        .ok()
                        .and_then(|v| {
                            v.get("kind")
                                .and_then(serde_json::Value::as_str)
                                .map(|k| k == "refusal")
                        })
                        .unwrap_or(false);
                    if refused {
                        std::process::exit(1);
                    }
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--speculation-gate") => {
            if args.len() > 2 {
                eprintln!("usage: rabsd --speculation-gate [request.json]");
                std::process::exit(2);
            }
            let mut request = if let Some(path) = args.get(1) {
                match read_bounded_cli_json(std::path::Path::new(path)) {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("rabsd --speculation-gate: {error}");
                        std::process::exit(2);
                    }
                }
            } else {
                serde_json::json!({})
            };
            let Some(map) = request.as_object_mut() else {
                eprintln!("rabsd --speculation-gate: request JSON must be an object");
                std::process::exit(2);
            };
            map.insert("kind".to_owned(), serde_json::json!("speculation-gate"));
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("rabsd: config error: {error}");
                    std::process::exit(1);
                }
            };
            match daemon_json_exchange(&config.socket_path, &request) {
                Ok(reply) => {
                    println!("{reply}");
                    let refused = serde_json::from_str::<serde_json::Value>(&reply)
                        .ok()
                        .and_then(|v| {
                            v.get("kind")
                                .and_then(serde_json::Value::as_str)
                                .map(|k| k == "refusal")
                        })
                        .unwrap_or(false);
                    if refused {
                        std::process::exit(1);
                    }
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some(trigger @ ("--git-prewarm" | "--ci-prewarm-promote")) => {
            if args.len() != 2 {
                eprintln!("usage: rabsd {trigger} <payload.json>");
                std::process::exit(2);
            }
            let mut request = match read_bounded_cli_json(std::path::Path::new(&args[1])) {
                Ok(value) => value,
                Err(error) => {
                    eprintln!("rabsd {trigger}: {error}");
                    std::process::exit(2);
                }
            };
            let Some(map) = request.as_object_mut() else {
                eprintln!("rabsd {trigger}: payload JSON must be an object");
                std::process::exit(2);
            };
            let kind = if trigger == "--git-prewarm" {
                "git-prewarm"
            } else {
                "ci-prewarm-promote"
            };
            map.insert("kind".to_owned(), serde_json::json!(kind));
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("rabsd: config error: {error}");
                    std::process::exit(1);
                }
            };
            match daemon_json_exchange(&config.socket_path, &request) {
                Ok(reply) => {
                    println!("{reply}");
                    let refused = serde_json::from_str::<serde_json::Value>(&reply)
                        .ok()
                        .and_then(|v| {
                            v.get("kind")
                                .and_then(serde_json::Value::as_str)
                                .map(|k| k == "refusal")
                        })
                        .unwrap_or(false);
                    if refused {
                        std::process::exit(1);
                    }
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--shadow-report") => {
            match rabsd::edge::shadow::shadow_report(&state_directory_or_exit()) {
                Ok(report) => {
                    println!("{report}");
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: shadow report: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--incident-advisory") => {
            if args.len() != 2 {
                eprintln!("usage: rabsd --incident-advisory <incident-class>");
                std::process::exit(2);
            }
            let Some(class) = rabs_protocol::incident_bundle::IncidentClass::from_str_id(&args[1])
            else {
                eprintln!("rabsd: unknown incident class '{}'", args[1]);
                std::process::exit(2);
            };
            println!(
                "{}",
                rabsd::edge::incident::advisory_bundle_json(class, 0, Vec::new())
            );
            return;
        }
        Some("--incident-record") => {
            if args.len() != 2 {
                eprintln!("usage: rabsd --incident-record <event.json>");
                std::process::exit(2);
            }
            let mut request = match read_bounded_cli_json(std::path::Path::new(&args[1])) {
                Ok(value) => value,
                Err(error) => {
                    eprintln!("rabsd: --incident-record: {error}");
                    std::process::exit(2);
                }
            };
            let Some(map) = request.as_object_mut() else {
                eprintln!("rabsd: --incident-record payload must be a JSON object");
                std::process::exit(2);
            };
            map.insert("kind".to_owned(), serde_json::json!("incident-record"));
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("rabsd: config error: {error}");
                    std::process::exit(1);
                }
            };
            match daemon_json_exchange(&config.socket_path, &request) {
                Ok(reply) => {
                    println!("{reply}");
                    let refused = serde_json::from_str::<serde_json::Value>(&reply)
                        .ok()
                        .and_then(|v| {
                            v.get("kind")
                                .and_then(serde_json::Value::as_str)
                                .map(|k| k == "refusal")
                        })
                        .unwrap_or(false);
                    if refused {
                        std::process::exit(1);
                    }
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--incident-bundle") => {
            if args.len() < 2 {
                eprintln!(
                    "usage: rabsd --incident-bundle <incident-id> [--namespace <ns>] [--offline]"
                );
                std::process::exit(2);
            }
            let incident_id = args[1].clone();
            let mut namespace: Option<String> = None;
            let mut offline = false;
            let mut idx = 2usize;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--namespace" => {
                        idx += 1;
                        let Some(val) = args.get(idx) else {
                            eprintln!("rabsd: --namespace requires a value");
                            std::process::exit(2);
                        };
                        namespace = Some(val.clone());
                    }
                    "--offline" => offline = true,
                    other => {
                        eprintln!("rabsd: unknown --incident-bundle option '{other}'");
                        std::process::exit(2);
                    }
                }
                idx += 1;
            }
            if offline {
                let store = match rabsd::edge::incident::IncidentStore::open_read_only(
                    &state_directory_or_exit(),
                ) {
                    Ok(store) => store,
                    Err(error) => {
                        eprintln!("rabsd: incident store: {error}");
                        std::process::exit(1);
                    }
                };
                match store.collect_bundle(&incident_id, namespace.as_deref()) {
                    Ok(bundle) => {
                        println!("{bundle}");
                        return;
                    }
                    Err(error) => {
                        eprintln!("rabsd: {error}");
                        std::process::exit(1);
                    }
                }
            }
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("rabsd: config error: {error}");
                    std::process::exit(1);
                }
            };
            let request = serde_json::json!({
                "kind": "incident-bundle",
                "incident_id": incident_id,
                "namespace": namespace,
            });
            match daemon_json_exchange(&config.socket_path, &request) {
                Ok(reply) => {
                    println!("{reply}");
                    let refused = serde_json::from_str::<serde_json::Value>(&reply)
                        .ok()
                        .and_then(|v| {
                            v.get("kind")
                                .and_then(serde_json::Value::as_str)
                                .map(|k| k == "refusal")
                        })
                        .unwrap_or(false);
                    if refused {
                        std::process::exit(1);
                    }
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--incident-list") => {
            let mut namespace: Option<String> = None;
            let mut offline = false;
            let mut idx = 1usize;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--namespace" => {
                        idx += 1;
                        let Some(val) = args.get(idx) else {
                            eprintln!("rabsd: --namespace requires a value");
                            std::process::exit(2);
                        };
                        namespace = Some(val.clone());
                    }
                    "--offline" => offline = true,
                    other => {
                        eprintln!("rabsd: unknown --incident-list option '{other}'");
                        std::process::exit(2);
                    }
                }
                idx += 1;
            }
            if offline {
                let store = match rabsd::edge::incident::IncidentStore::open_read_only(
                    &state_directory_or_exit(),
                ) {
                    Ok(store) => store,
                    Err(error) => {
                        eprintln!("rabsd: incident store: {error}");
                        std::process::exit(1);
                    }
                };
                println!("{}", store.list_incidents(namespace.as_deref()));
                return;
            }
            let config = match load_config() {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("rabsd: config error: {error}");
                    std::process::exit(1);
                }
            };
            let request = serde_json::json!({
                "kind": "incident-list",
                "namespace": namespace,
            });
            match daemon_json_exchange(&config.socket_path, &request) {
                Ok(reply) => {
                    println!("{reply}");
                    let refused = serde_json::from_str::<serde_json::Value>(&reply)
                        .ok()
                        .and_then(|v| {
                            v.get("kind")
                                .and_then(serde_json::Value::as_str)
                                .map(|k| k == "refusal")
                        })
                        .unwrap_or(false);
                    if refused {
                        std::process::exit(1);
                    }
                    return;
                }
                Err(error) => {
                    eprintln!("rabsd: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--check-config") => match load_config() {
            Ok(config) => {
                state_directory_or_exit();
                let release_mode = match config.release_authorization {
                    rabs_protocol::release_authorization::ReleaseAuthorizationMode::Advisory => {
                        "advisory"
                    }
                    rabs_protocol::release_authorization::ReleaseAuthorizationMode::Required => {
                        "required"
                    }
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "v": 1,
                        "kind": "rabsd-config",
                        "socket_path": config.socket_path,
                        "log_level": config.log_level,
                        "prepared_concurrency": config.prepared_concurrency.get(),
                        "live_dependency": config.live_dependency,
                        "build_identity": config.build_identity,
                        "release_authorization": release_mode,
                    })
                );
                return;
            }
            Err(error) => {
                eprintln!("rabsd: config error: {error}");
                std::process::exit(1);
            }
        },
        _ => {}
    }

    let run_for = match args.first().map(String::as_str) {
        Some("--run-for-ms") => match args.get(1).and_then(|n| n.parse::<u64>().ok()) {
            Some(ms) => Some(Duration::from_millis(ms)),
            None => {
                eprintln!("rabsd: --run-for-ms requires a millisecond count");
                std::process::exit(2);
            }
        },
        Some(other) => {
            eprintln!("rabsd: unknown argument {other:?} (see --help)");
            std::process::exit(2);
        }
        None => None,
    };

    let config = match load_config() {
        Ok(config) => config,
        Err(error) => {
            report_canonical_error(format_args!("rabsd: config error: {error}"));
            std::process::exit(1);
        }
    };
    let state_dir = state_directory_or_exit();
    log_line(
        "rabsd-boot",
        &[
            ("version", VERSION),
            ("build_identity", &config.build_identity),
            ("socket_path", &config.socket_path),
            ("log_level", &config.log_level),
            (
                "prepared_concurrency",
                &config.prepared_concurrency.get().to_string(),
            ),
            (
                "live_dependency",
                if config.live_dependency { "on" } else { "off" },
            ),
        ],
    );

    let marker = std::env::var_os("RABS_BOOT_MARKER")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| default_under_home(".cache/rch/rabsd.boot"));
    // W1 (bd-hfhq2 / bd-epyez): mount the on-disk rabs-cas store ONCE,
    // before the regions exist, because two regions need the same handle:
    // the janitor owns its lifetime, and the coordinator — the only role
    // that may commit (I8/I9/I10) — publishes through it. A failed mount
    // is carried into the janitor region so it still lands in the
    // shutdown receipt as that region's abandoned obligation.
    let mounted = prepare_state_directory(&state_dir)
        .map_err(|error| format!("state root {}: {error}", state_dir.display()))
        .and_then(|()| rabsd::janitor::store::mount_and_reconcile(&state_dir.join("cas")))
        .map(std::sync::Arc::new);
    // The live coordinator (S6): shared edge<->coord in-process, with
    // the structural authority split intact — the coord region owns its
    // availability; the edge only consults it.
    let coord = std::sync::Arc::new(
        match &mounted {
            Ok(cas) => rabsd::coord::live::CoordLive::with_cas(std::sync::Arc::clone(cas)),
            Err(_) => rabsd::coord::live::CoordLive::new(),
        }
        .with_release_authorization(&config.build_identity, config.release_authorization),
    );
    let prepared_operations = if mounted.is_ok() {
        match rabsd::coord::prepared_operation::PreparedOperationStore::open_with_concurrency(
            &state_dir.join("prepared-operations"),
            config.prepared_concurrency,
        ) {
            Ok(operations) => Some(operations),
            Err(error) => {
                log_line(
                    "rabsd-prepared-jobs-unavailable",
                    &[("detail", &error.to_string())],
                );
                None
            }
        }
    } else {
        None
    };
    let ci_prewarm = match std::env::var("RABS_CI_PREWARM_POLICY") {
        Ok(path) if !path.trim().is_empty() => {
            match rabsd::edge::server::CiPrewarmAuthority::from_json_file(
                std::sync::Arc::clone(&coord),
                std::path::Path::new(path.trim()),
            ) {
                Ok(authority) => Some(std::sync::Arc::new(authority)),
                Err(error) => {
                    report_canonical_error(format_args!(
                        "rabsd: invalid RABS_CI_PREWARM_POLICY: {error}"
                    ));
                    std::process::exit(1);
                }
            }
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            report_canonical_error(format_args!(
                "rabsd: RABS_CI_PREWARM_POLICY must be valid UTF-8"
            ));
            std::process::exit(1);
        }
    };
    let obligation_tracker = std::sync::Arc::new(LiveObligationTracker::new());
    let coord_work =
        prepared_jobs::coord_work(std::sync::Arc::clone(&coord), prepared_operations.clone());
    let options = DaemonRunOptions {
        boot_started_at,
        run_for,
        boot_marker: Some(marker),
        edge_work: Some(rabsd::edge::server::edge_work(
            rabsd::edge::server::EdgeServerConfig {
                socket_path: std::path::PathBuf::from(&config.socket_path),
                state_dir: state_dir.clone(),
                coord: coord.edge_subscriber(),
                prepared_operations,
                live_dependency: config.live_dependency.then(|| {
                    rabsd::coord::live_dependency::LiveDependencyLane::new(std::sync::Arc::clone(
                        &coord,
                    ))
                }),
                ci_prewarm,
            },
        )),
        coord_work: Some(coord_work),
        telemetry_work: Some(telemetry_work(
            std::sync::Arc::clone(&coord),
            std::sync::Arc::clone(&obligation_tracker),
        )),
        // W1 (bd-hfhq2): the janitor region owns the mounted, fail-closed
        // reconciled store for the daemon lifetime — INCLUDING the GC
        // sweep + quota evidence (advisory; escalation belongs to the
        // disk-pressure subsystem). Quota arrives via RABS_QUOTA_BYTES.
        janitor_work: Some(rabsd::janitor::store::janitor_work_with_gc(
            mounted,
            std::env::var("RABS_QUOTA_BYTES")
                .ok()
                .and_then(|v| v.parse::<u64>().ok()),
            std::sync::Arc::clone(&coord),
        )),
        obligation_tracker: Some(obligation_tracker),
        ..DaemonRunOptions::default()
    };
    match run_daemon(options) {
        Ok(receipt) => {
            if receipt.recovered_from_unclean {
                log_line(
                    "rabsd-recovery",
                    &[("prior_incarnation", "died-unclean (boot marker present)")],
                );
            }
            let delivered = write_shutdown_receipt(&receipt.to_json_line());
            if let Err(error) = &delivered {
                report_canonical_error(format_args!(
                    "rabsd: shutdown receipt delivery failed after ownership drained: {error}"
                ));
            }
            std::process::exit(i32::from(!receipt.clean() || delivered.is_err()));
        }
        Err(error) => {
            report_canonical_error(format_args!("rabsd: {error}"));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod doctor_probe_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::{fs::symlink, net::UnixListener};

    #[test]
    fn concurrent_probes_preserve_preexisting_file_and_symlink_target() {
        let root = tempfile::tempdir().unwrap();
        let old_probe = root.path().join(".doctor-probe");
        let retained = root.path().join("retained");
        std::fs::write(&retained, b"caller data").unwrap();
        symlink(&retained, &old_probe).unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    probe_state_directory(root.path()).unwrap();
                });
            }
        });
        assert_eq!(std::fs::read_link(&old_probe).unwrap(), retained);
        assert_eq!(std::fs::read(retained).unwrap(), b"caller data");
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
    }

    fn probe_replies(hello: &[u8], status: Option<&[u8]>) -> bool {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let path = root.path().join("sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let mut peer = BufReader::new(listener.accept().unwrap().0);
                peer.get_ref()
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = String::new();
                peer.read_line(&mut request).unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&request).unwrap()["kind"],
                    "hello"
                );
                peer.get_mut().write_all(hello).unwrap();
                if let Some(status) = status {
                    request.clear();
                    peer.read_line(&mut request).unwrap();
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(&request).unwrap()["kind"],
                        "status"
                    );
                    // An oversized reply may be refused before its final bytes.
                    let _ = peer.get_mut().write_all(status);
                }
            });
            probe_daemon(path.to_str().unwrap())
        })
    }

    #[test]
    fn doctor_requires_complete_compatible_hello_and_status_frames() {
        let hello = b"{\"kind\":\"hello-ok\",\"transport\":1,\"application\":1}\n";
        let status = b"{\"kind\":\"coord-status\",\"v\":1,\"available\":true}\n";
        assert!(probe_replies(hello, Some(status)));
        assert!(probe_replies(
            hello,
            Some(b"{\"kind\":\"coord-status\",\"v\":1,\"available\":false}\n")
        ));
        for invalid in [
            b"error: hello-ok\n".as_slice(),
            b"{\"kind\":\"error\",\"message\":\"hello-ok\"}\n",
            b"{\"kind\":\"hello-ok\",\"transport\":2,\"application\":1}\n",
        ] {
            assert!(!probe_replies(invalid, None));
        }
        for invalid in [
            b"error: coord-status\n".as_slice(),
            b"{\"kind\":\"coord-status\"}\n",
            b"{\"kind\":\"coord-status\",\"v\":1,\"available\":\"true\"}\n",
            b"{\"kind\":\"coord-status\",\"v\":1,\"available\":true}",
        ] {
            assert!(!probe_replies(hello, Some(invalid)));
        }
        let mut oversized = vec![b' '; 128 * 1024];
        oversized.extend_from_slice(status);
        assert!(!probe_replies(hello, Some(&oversized)));
    }
}
