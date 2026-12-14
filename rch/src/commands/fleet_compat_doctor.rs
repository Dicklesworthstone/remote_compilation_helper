//! Read-only fleet schema/protocol compatibility doctor (`rch doctor --fleet`, bead R009).
//!
//! Connects [`rabs_protocol::compat_doctor::diagnose_fleet`] to real read-only probes
//! over the installed client, configured `rabsd` coordinator/edge socket, configured
//! workers (`workers.toml`), or an explicit private-fleet manifest (`--fleet-manifest`),
//! all with bounded per-peer deadlines and zero service mutations.

use anyhow::{Context, Result};
use futures::future::join_all;
use rabs_protocol::compat_doctor::{
    FleetDoctorReport, FleetFinding, FleetVerdict, NodeReport, ObservedPeer, PeerDiagnosis,
    PeerRole, PeerStatus, SUPPORTED_WRAPPER_CONTRACTS, current_node_report, diagnose_fleet,
};
use rabs_protocol::release_authorization::default_build_identity;
use rabs_protocol::version_negotiation::{VersionHello, VersionRange};
use rch_common::{ApiResponse, WorkerConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::process::Command;

use crate::commands::helpers::load_workers_from_config;
use crate::ui::OutputContext;

/// Minimum allowed per-peer timeout (milliseconds).
const MIN_PROBE_TIMEOUT_MS: u64 = 100;
/// Maximum allowed per-peer timeout (milliseconds).
const MAX_PROBE_TIMEOUT_MS: u64 = 30_000;
/// Maximum bytes accepted on one line from a peer compatibility probe.
const MAX_PROBE_REPLY_BYTES: usize = 64 * 1024;

/// Options for `rch doctor --fleet`.
#[derive(Debug, Clone)]
pub struct FleetDoctorOptions {
    /// Optional explicit fleet manifest JSON describing coordinator and peer endpoints.
    pub manifest: Option<PathBuf>,
    /// Per-peer read-only probe deadline in milliseconds.
    pub timeout_ms: u64,
}

/// Optional JSON manifest describing a fleet (or private test fleet) to diagnose read-only.
#[derive(Debug, Clone, Deserialize)]
pub struct FleetDoctorManifest {
    /// Coordinator baseline endpoint.
    pub coordinator: Option<FleetPeerSpec>,
    /// Fleet peers (clients, edge daemons, workers) evaluated independently against coordinator.
    #[serde(default)]
    pub peers: Vec<FleetPeerSpec>,
}

/// Optional hello range override for probing a peer or coordinator.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct ProbeHelloSpec {
    pub transport_min: u32,
    pub transport_current: u32,
    pub application_min: u32,
    pub application_current: u32,
}

impl ProbeHelloSpec {
    const fn to_hello(self) -> VersionHello {
        VersionHello {
            transport: VersionRange {
                minimum_compatible: self.transport_min,
                current: self.transport_current,
            },
            application: VersionRange {
                minimum_compatible: self.application_min,
                current: self.application_current,
            },
        }
    }
}

/// One peer target inside [`FleetDoctorManifest`].
#[derive(Debug, Clone, Deserialize)]
pub struct FleetPeerSpec {
    /// Human-readable peer name.
    pub name: String,
    /// Peer role (`"coordinator"`, `"edge"`, `"worker"`, `"client"`).
    #[serde(default = "default_worker_role")]
    pub role: String,
    /// Unix socket speaking RABS hello + `compat-info`.
    pub unix_socket: Option<PathBuf>,
    /// TCP `host:port` endpoint speaking RABS newline-delimited JSON hello + `compat-info`.
    pub tcp_addr: Option<String>,
    /// Local binary path probed read-only with `--compat-info` (fallback `--rabs-build-info`).
    pub binary_path: Option<PathBuf>,
    /// When true, collect compatibility data directly from this running `rch` client binary.
    #[serde(default)]
    pub local_client: bool,
    /// Remote SSH worker host (read-only probe via `rabs-wkr --compat-info`).
    pub ssh_host: Option<String>,
    /// Remote SSH user.
    pub ssh_user: Option<String>,
    /// Optional SSH identity file path.
    pub ssh_identity_file: Option<String>,
    /// Optional explicit hello range to present when handshaking with this target.
    pub probe_hello: Option<ProbeHelloSpec>,
}

fn default_worker_role() -> String {
    "worker".to_owned()
}

fn parse_role(raw: &str) -> PeerRole {
    match raw.trim().to_ascii_lowercase().as_str() {
        "client" => PeerRole::Client,
        "coordinator" | "coord" => PeerRole::Coordinator,
        "edge" | "edge_daemon" | "edge-daemon" | "daemon" => PeerRole::EdgeDaemon,
        _ => PeerRole::Worker,
    }
}

// ============================================================================
// Machine-readable JSON output types
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct VersionRangeJson {
    pub minimum_compatible: u32,
    pub current: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeReportJson {
    pub node_id: u64,
    pub transport: VersionRangeJson,
    pub application: VersionRangeJson,
    pub schema_fingerprint: u64,
    pub schema_fingerprint_hex: String,
    pub wrapper_contract: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetFindingJson {
    pub node_id: u64,
    pub peer_name: String,
    pub role: &'static str,
    pub status: &'static str,
    pub code: &'static str,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerDiagnosisJson {
    pub node_id: u64,
    pub name: String,
    pub role: &'static str,
    pub endpoint: String,
    pub build_identity: Option<String>,
    pub version: Option<String>,
    pub status: &'static str,
    pub report: Option<NodeReportJson>,
    pub probe_elapsed_ms: u64,
    pub probe_error: Option<String>,
    pub findings: Vec<FleetFindingJson>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetCountsJson {
    pub compatible: usize,
    pub stale: usize,
    pub incompatible: usize,
    pub unsupported: usize,
    pub missing: usize,
    pub unreachable: usize,
    pub total_peers: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetDoctorJson {
    pub schema_version: u32,
    pub read_only: bool,
    pub verdict: &'static str,
    pub healthy: bool,
    pub exit_code: i32,
    pub timeout_ms: u64,
    pub supported_wrapper_contracts: [u32; 2],
    pub coordinator: Option<PeerDiagnosisJson>,
    pub peers: Vec<PeerDiagnosisJson>,
    pub findings: Vec<FleetFindingJson>,
    pub counts: FleetCountsJson,
}

fn node_report_to_json(report: &NodeReport) -> NodeReportJson {
    NodeReportJson {
        node_id: report.node_id,
        transport: VersionRangeJson {
            minimum_compatible: report.hello.transport.minimum_compatible,
            current: report.hello.transport.current,
        },
        application: VersionRangeJson {
            minimum_compatible: report.hello.application.minimum_compatible,
            current: report.hello.application.current,
        },
        schema_fingerprint: report.schema_fingerprint,
        schema_fingerprint_hex: format!("{:#018x}", report.schema_fingerprint),
        wrapper_contract: report.wrapper_contract,
    }
}

fn finding_to_json(f: &FleetFinding) -> FleetFindingJson {
    FleetFindingJson {
        node_id: f.node_id,
        peer_name: f.peer_name.clone(),
        role: f.role.as_str(),
        status: f.status.as_str(),
        code: f.code,
        remediation: f.remediation.clone(),
    }
}

fn peer_diag_to_json(p: &PeerDiagnosis) -> PeerDiagnosisJson {
    PeerDiagnosisJson {
        node_id: p.node_id,
        name: p.name.clone(),
        role: p.role.as_str(),
        endpoint: p.endpoint.clone(),
        build_identity: p.build_identity.clone(),
        version: p.version.clone(),
        status: p.status.as_str(),
        report: p.report.as_ref().map(node_report_to_json),
        probe_elapsed_ms: p.probe_elapsed_ms,
        probe_error: p.probe_error.clone(),
        findings: p.findings.iter().map(finding_to_json).collect(),
    }
}

fn report_to_json(report: &FleetDoctorReport, timeout_ms: u64) -> FleetDoctorJson {
    FleetDoctorJson {
        schema_version: 1,
        read_only: true,
        verdict: report.verdict.as_str(),
        healthy: report.healthy(),
        exit_code: report.exit_code(),
        timeout_ms,
        supported_wrapper_contracts: [
            *SUPPORTED_WRAPPER_CONTRACTS.start(),
            *SUPPORTED_WRAPPER_CONTRACTS.end(),
        ],
        coordinator: report.coordinator.as_ref().map(peer_diag_to_json),
        peers: report.peers.iter().map(peer_diag_to_json).collect(),
        findings: report.findings.iter().map(finding_to_json).collect(),
        counts: FleetCountsJson {
            compatible: report.compatible_count,
            stale: report.stale_count,
            incompatible: report.incompatible_count,
            unsupported: report.unsupported_count,
            missing: report.missing_count,
            unreachable: report.unreachable_count,
            total_peers: report.peers.len(),
        },
    }
}

// ============================================================================
// Entry point
// ============================================================================

/// Execute `rch doctor --fleet` (strictly read-only, bounded per-peer deadlines).
pub async fn run_fleet_compat_doctor(
    ctx: &OutputContext,
    options: FleetDoctorOptions,
) -> Result<()> {
    let timeout_ms = options
        .timeout_ms
        .clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS);
    let timeout = Duration::from_millis(timeout_ms);

    let manifest_path = options.manifest.or_else(|| {
        std::env::var_os("RCH_FLEET_DOCTOR_MANIFEST")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    let report = if let Some(path) = manifest_path {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read fleet doctor manifest {}", path.display()))?;
        let manifest: FleetDoctorManifest = serde_json::from_str(&raw)
            .with_context(|| format!("parse fleet doctor manifest {}", path.display()))?;
        collect_and_diagnose_manifest(manifest, timeout).await
    } else {
        collect_and_diagnose_configured_fleet(timeout).await
    };

    let payload = report_to_json(&report, timeout_ms);
    if ctx.is_json() {
        let _ = ctx.json(&ApiResponse::ok("doctor.fleet", &payload));
    } else {
        print_plain_report(&report, timeout_ms);
    }

    match report.exit_code() {
        0 => Ok(()),
        code => Err(crate::doctor::DoctorExit(code).into()),
    }
}

/// Collect and diagnose every peer in an explicit manifest concurrently with bounded timeouts.
pub async fn collect_and_diagnose_manifest(
    manifest: FleetDoctorManifest,
    timeout: Duration,
) -> FleetDoctorReport {
    let default_hello = current_node_report(0).hello;
    let coordinator = match manifest.coordinator {
        Some(spec) => {
            let hello = spec
                .probe_hello
                .map_or(default_hello, ProbeHelloSpec::to_hello);
            Some(probe_peer_spec(0, &spec, hello, timeout).await)
        }
        None => None,
    };

    // Use the coordinator's genuinely observed hello range when handshaking with peers,
    // so genuine N/N-1 pairs and version-skew refusals are tested against the live coordinator.
    let peer_hello = coordinator
        .as_ref()
        .and_then(|c| c.report.as_ref().map(|r| r.hello))
        .unwrap_or(default_hello);

    let peer_futures = manifest.peers.iter().enumerate().map(|(idx, spec)| {
        let node_id = (idx as u64) + 1;
        let hello = spec
            .probe_hello
            .map_or(peer_hello, ProbeHelloSpec::to_hello);
        async move { probe_peer_spec(node_id, spec, hello, timeout).await }
    });
    let peers = join_all(peer_futures).await;
    diagnose_fleet(coordinator, &peers)
}

/// Collect and diagnose the locally configured RCH/RABS fleet read-only.
async fn collect_and_diagnose_configured_fleet(timeout: Duration) -> FleetDoctorReport {
    let default_hello = current_node_report(0).hello;

    // 1. Coordinator baseline: local rabsd socket (RABS_SOCKET_PATH or [rabs].socket_path or default).
    let rabsd_socket = resolve_rabsd_socket_path();
    let coord_spec = FleetPeerSpec {
        name: "rabsd-coordinator".to_owned(),
        role: "coordinator".to_owned(),
        unix_socket: Some(rabsd_socket),
        tcp_addr: None,
        binary_path: None,
        local_client: false,
        ssh_host: None,
        ssh_user: None,
        ssh_identity_file: None,
        probe_hello: None,
    };
    let coordinator = probe_peer_spec(0, &coord_spec, default_hello, timeout).await;
    let peer_hello = coordinator
        .report
        .as_ref()
        .map_or(default_hello, |r| r.hello);

    // 2. Installed local client (`rch`) + `rabs-wrap` (if installed) + configured SSH workers.
    let mut specs = vec![FleetPeerSpec {
        name: "local-rch-client".to_owned(),
        role: "client".to_owned(),
        unix_socket: None,
        tcp_addr: None,
        binary_path: None,
        local_client: true,
        ssh_host: None,
        ssh_user: None,
        ssh_identity_file: None,
        probe_hello: None,
    }];

    if let Some(wrap_path) = locate_sibling_or_path_binary("rabs-wrap") {
        specs.push(FleetPeerSpec {
            name: "local-rabs-wrap".to_owned(),
            role: "client".to_owned(),
            unix_socket: None,
            tcp_addr: None,
            binary_path: Some(wrap_path),
            local_client: false,
            ssh_host: None,
            ssh_user: None,
            ssh_identity_file: None,
            probe_hello: None,
        });
    }

    if let Ok(workers) = load_workers_from_config() {
        for worker in workers {
            specs.push(worker_config_to_peer_spec(&worker));
        }
    }

    let peer_futures = specs.iter().enumerate().map(|(idx, spec)| {
        let node_id = (idx as u64) + 1;
        async move { probe_peer_spec(node_id, spec, peer_hello, timeout).await }
    });
    let peers = join_all(peer_futures).await;
    diagnose_fleet(Some(coordinator), &peers)
}

fn worker_config_to_peer_spec(worker: &WorkerConfig) -> FleetPeerSpec {
    FleetPeerSpec {
        name: worker.id.as_str().to_owned(),
        role: "worker".to_owned(),
        unix_socket: None,
        tcp_addr: None,
        binary_path: None,
        local_client: false,
        ssh_host: Some(worker.host.clone()),
        ssh_user: Some(worker.user.clone()),
        ssh_identity_file: (!worker.identity_file.trim().is_empty())
            .then(|| worker.identity_file.clone()),
        probe_hello: None,
    }
}

fn locate_sibling_or_path_binary(name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    which::which(name).ok()
}

fn resolve_rabsd_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var("RABS_SOCKET_PATH")
        && !path.trim().is_empty()
    {
        return PathBuf::from(path);
    }
    let config_path = std::env::var("RABS_CONFIG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".config/rch/config.toml")));
    if let Some(cfg_path) = config_path
        && let Ok(text) = std::fs::read_to_string(&cfg_path)
        && let Ok(table) = text.parse::<toml::Table>()
        && let Some(sock) = table
            .get("rabs")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("socket_path"))
            .and_then(toml::Value::as_str)
            .filter(|s| !s.trim().is_empty())
    {
        return PathBuf::from(sock);
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.trim().is_empty()
    {
        return PathBuf::from(runtime_dir).join("rabsd.sock");
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".cache/rch/rabsd.sock")
}

// ============================================================================
// Read-only peer probes (Unix socket, TCP, local client, binary, SSH worker)
// ============================================================================

async fn probe_peer_spec(
    node_id: u64,
    spec: &FleetPeerSpec,
    hello: VersionHello,
    timeout: Duration,
) -> ObservedPeer {
    let role = parse_role(&spec.role);
    if spec.local_client {
        return ObservedPeer {
            node_id,
            name: spec.name.clone(),
            role,
            endpoint: "local://rch".to_owned(),
            build_identity: Some(default_build_identity()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            collection_status: PeerStatus::Compatible,
            report: Some(current_node_report(node_id)),
            probe_elapsed_ms: 0,
            probe_error: None,
        };
    }
    if let Some(path) = &spec.unix_socket {
        return probe_unix_socket(node_id, &spec.name, role, path, hello, timeout).await;
    }
    if let Some(addr) = &spec.tcp_addr {
        return probe_tcp_endpoint(node_id, &spec.name, role, addr, hello, timeout).await;
    }
    if let Some(bin) = &spec.binary_path {
        return probe_local_binary(node_id, &spec.name, role, bin, timeout).await;
    }
    if let Some(host) = &spec.ssh_host {
        let user = spec.ssh_user.as_deref().unwrap_or("ubuntu");
        return probe_ssh_worker(
            node_id,
            &spec.name,
            role,
            user,
            host,
            spec.ssh_identity_file.as_deref(),
            timeout,
        )
        .await;
    }

    ObservedPeer {
        node_id,
        name: spec.name.clone(),
        role,
        endpoint: "unconfigured".to_owned(),
        build_identity: None,
        version: None,
        collection_status: PeerStatus::Missing,
        report: None,
        probe_elapsed_ms: 0,
        probe_error: Some("peer entry has no endpoint, socket, binary, or SSH host".to_owned()),
    }
}

#[cfg(unix)]
async fn probe_unix_socket(
    node_id: u64,
    name: &str,
    role: PeerRole,
    path: &Path,
    hello: VersionHello,
    timeout: Duration,
) -> ObservedPeer {
    let started = Instant::now();
    let endpoint = format!("unix://{}", path.display());
    if !path.exists() {
        return ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Missing,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!("socket {} does not exist", path.display())),
        };
    }

    let io_future = async {
        let stream = UnixStream::connect(path)
            .await
            .map_err(|e| format!("connect {}: {e}", path.display()))?;
        let (reader, writer) = stream.into_split();
        let target = StreamProbeTarget {
            node_id,
            name,
            role,
            endpoint: &endpoint,
            hello,
            started,
        };
        exchange_compat_over_stream(&target, reader, writer).await
    };

    match tokio::time::timeout(timeout, io_future).await {
        Ok(Ok(peer)) => peer,
        Ok(Err(err)) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(err),
        },
        Err(_) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!("probe timed out after {}ms", timeout.as_millis())),
        },
    }
}

#[cfg(not(unix))]
async fn probe_unix_socket(
    node_id: u64,
    name: &str,
    role: PeerRole,
    path: &Path,
    _hello: VersionHello,
    _timeout: Duration,
) -> ObservedPeer {
    ObservedPeer {
        node_id,
        name: name.to_owned(),
        role,
        endpoint: format!("unix://{}", path.display()),
        build_identity: None,
        version: None,
        collection_status: PeerStatus::Unsupported,
        report: None,
        probe_elapsed_ms: 0,
        probe_error: Some("Unix domain sockets are unavailable on this platform".to_owned()),
    }
}

async fn probe_tcp_endpoint(
    node_id: u64,
    name: &str,
    role: PeerRole,
    addr: &str,
    hello: VersionHello,
    timeout: Duration,
) -> ObservedPeer {
    let started = Instant::now();
    let endpoint = format!("tcp://{addr}");
    let io_future = async {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let (reader, writer) = stream.into_split();
        let target = StreamProbeTarget {
            node_id,
            name,
            role,
            endpoint: &endpoint,
            hello,
            started,
        };
        exchange_compat_over_stream(&target, reader, writer).await
    };

    match tokio::time::timeout(timeout, io_future).await {
        Ok(Ok(peer)) => peer,
        Ok(Err(err)) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(err),
        },
        Err(_) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!("probe timed out after {}ms", timeout.as_millis())),
        },
    }
}

struct StreamProbeTarget<'a> {
    node_id: u64,
    name: &'a str,
    role: PeerRole,
    endpoint: &'a str,
    hello: VersionHello,
    started: Instant,
}

async fn exchange_compat_over_stream<R, W>(
    target: &StreamProbeTarget<'_>,
    reader: R,
    mut writer: W,
) -> std::result::Result<ObservedPeer, String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(reader);
    let hello_line = format!(
        "{{\"kind\":\"hello\",\"transport\":{{\"minimum_compatible\":{},\"current\":{}}},\"application\":{{\"minimum_compatible\":{},\"current\":{}}}}}\n",
        target.hello.transport.minimum_compatible,
        target.hello.transport.current,
        target.hello.application.minimum_compatible,
        target.hello.application.current,
    );
    writer
        .write_all(hello_line.as_bytes())
        .await
        .map_err(|e| format!("write hello: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush hello: {e}"))?;

    let hello_reply = read_bounded_line(&mut reader)
        .await?
        .ok_or_else(|| "peer closed connection before hello reply".to_owned())?;
    let hello_json: Value =
        serde_json::from_str(&hello_reply).map_err(|e| format!("parse hello reply: {e}"))?;
    match hello_json.get("kind").and_then(Value::as_str) {
        Some("hello-ok") => {}
        Some("refusal") => {
            let reason = hello_json
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let detail = hello_json
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("handshake refused");
            let status = if reason == "version" {
                PeerStatus::Incompatible
            } else {
                PeerStatus::Unsupported
            };
            return Ok(ObservedPeer {
                node_id: target.node_id,
                name: target.name.to_owned(),
                role: target.role,
                endpoint: target.endpoint.to_owned(),
                build_identity: None,
                version: None,
                collection_status: status,
                report: None,
                probe_elapsed_ms: elapsed_ms(target.started),
                probe_error: Some(format!("handshake refusal ({reason}): {detail}")),
            });
        }
        other => {
            return Ok(ObservedPeer {
                node_id: target.node_id,
                name: target.name.to_owned(),
                role: target.role,
                endpoint: target.endpoint.to_owned(),
                build_identity: None,
                version: None,
                collection_status: PeerStatus::Unsupported,
                report: None,
                probe_elapsed_ms: elapsed_ms(target.started),
                probe_error: Some(format!("unexpected hello reply kind: {other:?}")),
            });
        }
    }

    writer
        .write_all(b"{\"kind\":\"compat-info\"}\n")
        .await
        .map_err(|e| format!("write compat-info: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush compat-info: {e}"))?;

    let compat_reply = read_bounded_line(&mut reader)
        .await?
        .ok_or_else(|| "peer closed connection before compat-info reply".to_owned())?;
    Ok(parse_compat_reply(
        target.node_id,
        target.name,
        target.role,
        target.endpoint,
        &compat_reply,
        elapsed_ms(target.started),
    ))
}

async fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
) -> std::result::Result<Option<String>, String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("read probe reply: {e}"))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if total + pos > MAX_PROBE_REPLY_BYTES {
                return Err("peer probe reply exceeded 64 KiB bound".to_owned());
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        }
        if total + available.len() > MAX_PROBE_REPLY_BYTES {
            return Err("peer probe reply exceeded 64 KiB bound".to_owned());
        }
        let len = available.len();
        buf.extend_from_slice(available);
        total += len;
        reader.consume(len);
    }
    let line = String::from_utf8(buf).map_err(|e| format!("non-UTF8 probe reply: {e}"))?;
    Ok(Some(line.trim_end_matches('\r').to_owned()))
}

async fn probe_local_binary(
    node_id: u64,
    name: &str,
    role: PeerRole,
    bin: &Path,
    timeout: Duration,
) -> ObservedPeer {
    let started = Instant::now();
    let endpoint = format!("bin://{}", bin.display());
    if !bin.exists() {
        return ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Missing,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!("binary {} not found", bin.display())),
        };
    }

    let mut cmd = Command::new(bin);
    cmd.arg("--compat-info").kill_on_drop(true);
    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            parse_compat_reply(
                node_id,
                name,
                role,
                &endpoint,
                stdout.trim(),
                elapsed_ms(started),
            )
        }
        Ok(Ok(out)) => {
            // Older binary predating `--compat-info`: try `--rabs-build-info` within remaining
            // deadline to surface version without EVER guessing compatibility!
            let remaining = timeout.saturating_sub(started.elapsed());
            let (build_identity, version) = if remaining.is_zero() {
                (None, None)
            } else {
                let mut build_cmd = Command::new(bin);
                build_cmd.arg("--rabs-build-info").kill_on_drop(true);
                match tokio::time::timeout(remaining, build_cmd.output()).await {
                    Ok(Ok(b_out)) if b_out.status.success() => {
                        extract_build_info(&String::from_utf8_lossy(&b_out.stdout))
                    }
                    _ => (None, None),
                }
            };
            ObservedPeer {
                node_id,
                name: name.to_owned(),
                role,
                endpoint,
                build_identity,
                version,
                collection_status: PeerStatus::Unsupported,
                report: None,
                probe_elapsed_ms: elapsed_ms(started),
                probe_error: Some(format!(
                    "binary exited {} on --compat-info (no guessed compatibility)",
                    out.status
                )),
            }
        }
        Ok(Err(e)) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!("spawn {}: {e}", bin.display())),
        },
        Err(_) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!(
                "binary probe timed out after {}ms",
                timeout.as_millis()
            )),
        },
    }
}

async fn probe_ssh_worker(
    node_id: u64,
    name: &str,
    role: PeerRole,
    user: &str,
    host: &str,
    identity_file: Option<&str>,
    timeout: Duration,
) -> ObservedPeer {
    let started = Instant::now();
    let endpoint = format!("ssh://{user}@{host}");
    if !is_safe_ssh_token(user) || !is_safe_ssh_token(host) {
        return ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unsupported,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some("invalid SSH user or host in fleet peer specification".to_owned()),
        };
    }
    let connect_secs = timeout.as_secs().clamp(1, 30);

    // Plain POSIX sh locating rabs-wkr and running read-only `--compat-info`
    // (or `--rabs-build-info` fallback so legacy workers classify Unsupported, never guessed).
    let remote_cmd = "BIN=$(command -v rabs-wkr 2>/dev/null || \
        ([ -x \"$HOME/.local/bin/rabs-wkr\" ] && echo \"$HOME/.local/bin/rabs-wkr\") || \
        ([ -x /usr/local/bin/rabs-wkr ] && echo /usr/local/bin/rabs-wkr) || true); \
        if [ -z \"$BIN\" ]; then echo '{\"kind\":\"peer-missing\",\"detail\":\"rabs-wkr not installed\"}'; exit 0; fi; \
        \"$BIN\" --compat-info 2>/dev/null || \"$BIN\" --rabs-build-info 2>/dev/null || \
        echo '{\"kind\":\"peer-unsupported\",\"detail\":\"rabs-wkr predates --compat-info\"}'";

    let mut cmd = Command::new("ssh");
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg(format!("ConnectTimeout={connect_secs}"))
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new");
    if let Some(id_file) = identity_file {
        let expanded = shellexpand::tilde(id_file);
        cmd.arg("-i").arg(expanded.as_ref());
    }
    cmd.arg("--")
        .arg(format!("{user}@{host}"))
        .arg(remote_cmd)
        .kill_on_drop(true);

    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let line = stdout.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            parse_compat_reply(node_id, name, role, &endpoint, line, elapsed_ms(started))
        }
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            ObservedPeer {
                node_id,
                name: name.to_owned(),
                role,
                endpoint,
                build_identity: None,
                version: None,
                collection_status: PeerStatus::Unreachable,
                report: None,
                probe_elapsed_ms: elapsed_ms(started),
                probe_error: Some(format!(
                    "ssh exited {}: {}",
                    out.status,
                    stderr.lines().next().unwrap_or("connection failed").trim()
                )),
            }
        }
        Ok(Err(e)) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!("spawn ssh: {e}")),
        },
        Err(_) => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint,
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: elapsed_ms(started),
            probe_error: Some(format!(
                "ssh probe timed out after {}ms",
                timeout.as_millis()
            )),
        },
    }
}

fn is_safe_ssh_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && !token
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '@')
}

/// Parse a peer JSON reply strictly — NEVER synthesize or guess missing compatibility fields.
#[must_use]
pub fn parse_compat_reply(
    node_id: u64,
    name: &str,
    role: PeerRole,
    endpoint: &str,
    raw: &str,
    probe_elapsed_ms: u64,
) -> ObservedPeer {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint: endpoint.to_owned(),
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unsupported,
            report: None,
            probe_elapsed_ms,
            probe_error: Some("non-JSON compatibility probe response".to_owned()),
        };
    };

    let build_identity = val
        .get("build_identity")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let version = val
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned);

    match val.get("kind").and_then(Value::as_str) {
        Some("peer-missing") => {
            return ObservedPeer {
                node_id,
                name: name.to_owned(),
                role,
                endpoint: endpoint.to_owned(),
                build_identity,
                version,
                collection_status: PeerStatus::Missing,
                report: None,
                probe_elapsed_ms,
                probe_error: val.get("detail").and_then(Value::as_str).map(str::to_owned),
            };
        }
        Some("peer-unsupported" | "rabs-build-info") => {
            return ObservedPeer {
                node_id,
                name: name.to_owned(),
                role,
                endpoint: endpoint.to_owned(),
                build_identity,
                version,
                collection_status: PeerStatus::Unsupported,
                report: None,
                probe_elapsed_ms,
                probe_error: Some(
                    val.get("detail")
                        .and_then(Value::as_str)
                        .unwrap_or("peer exposed build info without compatibility fields")
                        .to_owned(),
                ),
            };
        }
        Some("refusal") => {
            let reason = val
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let detail = val
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("refused");
            let status = if reason == "version" {
                PeerStatus::Incompatible
            } else {
                PeerStatus::Unsupported
            };
            return ObservedPeer {
                node_id,
                name: name.to_owned(),
                role,
                endpoint: endpoint.to_owned(),
                build_identity,
                version,
                collection_status: status,
                report: None,
                probe_elapsed_ms,
                probe_error: Some(format!("peer refused compat-info ({reason}): {detail}")),
            };
        }
        Some("compat-info") => {
            if let Some(v) = val.get("v")
                && v.as_u64() != Some(1)
            {
                return ObservedPeer {
                    node_id,
                    name: name.to_owned(),
                    role,
                    endpoint: endpoint.to_owned(),
                    build_identity,
                    version,
                    collection_status: PeerStatus::Unsupported,
                    report: None,
                    probe_elapsed_ms,
                    probe_error: Some(format!("unsupported compat-info schema version: {v}")),
                };
            }
        }
        other => {
            return ObservedPeer {
                node_id,
                name: name.to_owned(),
                role,
                endpoint: endpoint.to_owned(),
                build_identity,
                version,
                collection_status: PeerStatus::Unsupported,
                report: None,
                probe_elapsed_ms,
                probe_error: Some(format!("unexpected compat reply kind: {other:?}")),
            };
        }
    }

    let transport = parse_range(val.get("transport"));
    let application = parse_range(val.get("application"));
    let schema_fingerprint = val.get("schema_fingerprint").and_then(Value::as_u64);
    let wrapper_contract = val
        .get("wrapper_contract")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let stale = val.get("stale").and_then(Value::as_bool).unwrap_or(false);

    match (transport, application, schema_fingerprint, wrapper_contract) {
        (Some(transport), Some(application), Some(schema_fingerprint), Some(wrapper_contract)) => {
            ObservedPeer {
                node_id,
                name: name.to_owned(),
                role,
                endpoint: endpoint.to_owned(),
                build_identity,
                version,
                collection_status: if stale {
                    PeerStatus::Stale
                } else {
                    PeerStatus::Compatible
                },
                report: Some(NodeReport {
                    node_id,
                    hello: VersionHello {
                        transport,
                        application,
                    },
                    schema_fingerprint,
                    wrapper_contract,
                }),
                probe_elapsed_ms,
                probe_error: stale.then(|| {
                    val.get("stale_reason")
                        .and_then(Value::as_str)
                        .unwrap_or("peer flagged its own compatibility state as stale")
                        .to_owned()
                }),
            }
        }
        _ => ObservedPeer {
            node_id,
            name: name.to_owned(),
            role,
            endpoint: endpoint.to_owned(),
            build_identity,
            version,
            collection_status: PeerStatus::Unsupported,
            report: None,
            probe_elapsed_ms,
            probe_error: Some(
                "incomplete compat-info payload (missing transport, application, schema_fingerprint, or wrapper_contract)"
                    .to_owned(),
            ),
        },
    }
}

fn parse_range(value: Option<&Value>) -> Option<VersionRange> {
    let obj = value?.as_object()?;
    let min = u32::try_from(obj.get("minimum_compatible")?.as_u64()?).ok()?;
    let cur = u32::try_from(obj.get("current")?.as_u64()?).ok()?;
    if min > cur {
        return None;
    }
    Some(VersionRange {
        minimum_compatible: min,
        current: cur,
    })
}

fn extract_build_info(raw: &str) -> (Option<String>, Option<String>) {
    let Ok(val) = serde_json::from_str::<Value>(raw.trim()) else {
        return (None, None);
    };
    let build_identity = val
        .get("build_identity")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let version = val
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned);
    (build_identity, version)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// ============================================================================
// Plain human-readable output
// ============================================================================

fn print_plain_report(report: &FleetDoctorReport, timeout_ms: u64) {
    println!(
        "RABS Fleet Compatibility Doctor (read-only, timeout={}ms)",
        timeout_ms
    );
    println!("================================================================");

    if let Some(coord) = &report.coordinator {
        print_peer_line("Coordinator", coord);
    } else {
        println!("Coordinator: [MISSING] none configured");
    }

    println!();
    println!("Peers ({}):", report.peers.len());
    for peer in &report.peers {
        print_peer_line("  Peer", peer);
    }

    if !report.findings.is_empty() {
        println!();
        println!("Findings & Remediation ({}):", report.findings.len());
        for (idx, finding) in report.findings.iter().enumerate() {
            println!(
                "  {}. [{}] {} ({}): {}",
                idx + 1,
                finding.code,
                finding.peer_name,
                finding.status.as_str(),
                finding.remediation
            );
        }
    }

    println!();
    let verdict_label = match report.verdict {
        FleetVerdict::Healthy => "HEALTHY",
        FleetVerdict::PartialFailure => "PARTIAL_FAILURE",
        FleetVerdict::Incompatible => "INCOMPATIBLE",
    };
    println!(
        "Verdict: {verdict_label} (exit={}) | compatible={} stale={} incompatible={} unsupported={} missing={} unreachable={}",
        report.exit_code(),
        report.compatible_count,
        report.stale_count,
        report.incompatible_count,
        report.unsupported_count,
        report.missing_count,
        report.unreachable_count,
    );
}

fn print_peer_line(prefix: &str, peer: &PeerDiagnosis) {
    let badge = match peer.status {
        PeerStatus::Compatible => "COMPATIBLE",
        PeerStatus::Stale => "STALE",
        PeerStatus::Incompatible => "INCOMPATIBLE",
        PeerStatus::Unsupported => "UNSUPPORTED",
        PeerStatus::Missing => "MISSING",
        PeerStatus::Unreachable => "UNREACHABLE",
    };
    let detail = if let Some(nr) = &peer.report {
        format!(
            "transport={}..={} app={}..={} schema={:#018x} wrapper=v{}",
            nr.hello.transport.minimum_compatible,
            nr.hello.transport.current,
            nr.hello.application.minimum_compatible,
            nr.hello.application.current,
            nr.schema_fingerprint,
            nr.wrapper_contract,
        )
    } else {
        peer.probe_error
            .as_deref()
            .unwrap_or("no compatibility telemetry")
            .to_owned()
    };
    let build = peer
        .build_identity
        .as_deref()
        .or(peer.version.as_deref())
        .unwrap_or("unknown-build");
    println!(
        "{prefix}: [{badge}] {} ({}, {}, build={}, {}ms) — {detail}",
        peer.name,
        peer.role.as_str(),
        peer.endpoint,
        build,
        peer.probe_elapsed_ms
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_compat_reply_refuses_incomplete_or_build_info_only_payloads() {
        let incomplete =
            r#"{"kind":"compat-info","transport":{"minimum_compatible":1,"current":1}}"#;
        let obs = parse_compat_reply(1, "p1", PeerRole::Worker, "tcp://x", incomplete, 5);
        assert_eq!(obs.collection_status, PeerStatus::Unsupported);
        assert!(obs.report.is_none());

        let build_only = r#"{"schema":1,"kind":"rabs-build-info","tool":"rabs-wkr","version":"2.1.43","build_identity":"rabs-2.1.43","compiled_source":null}"#;
        let obs2 = parse_compat_reply(2, "p2", PeerRole::Worker, "ssh://x", build_only, 9);
        assert_eq!(obs2.collection_status, PeerStatus::Unsupported);
        assert_eq!(obs2.build_identity.as_deref(), Some("rabs-2.1.43"));
        assert!(obs2.report.is_none());

        let inverted_range = r#"{"kind":"compat-info","transport":{"minimum_compatible":5,"current":1},"application":{"minimum_compatible":1,"current":1},"schema_fingerprint":123,"wrapper_contract":4}"#;
        let obs3 = parse_compat_reply(3, "p3", PeerRole::Worker, "tcp://x", inverted_range, 4);
        assert_eq!(obs3.collection_status, PeerStatus::Unsupported);
        assert!(obs3.report.is_none());

        let unknown_schema_v = r#"{"kind":"compat-info","v":99,"transport":{"minimum_compatible":1,"current":1},"application":{"minimum_compatible":1,"current":1},"schema_fingerprint":123,"wrapper_contract":4}"#;
        let obs4 = parse_compat_reply(4, "p4", PeerRole::Worker, "tcp://x", unknown_schema_v, 4);
        assert_eq!(obs4.collection_status, PeerStatus::Unsupported);
        assert!(obs4.report.is_none());

        assert!(is_safe_ssh_token("ubuntu"));
        assert!(is_safe_ssh_token("194.163.156.231"));
        assert!(!is_safe_ssh_token(""));
        assert!(!is_safe_ssh_token("-oProxyCommand=bad"));
        assert!(!is_safe_ssh_token("user name"));
        assert!(!is_safe_ssh_token("a@b"));
    }
}
