//! Schema/protocol compatibility doctor (bead R009; plan §105;
//! composes J002 negotiation, the schema-registry fingerprint, and
//! the wrapper-contract matrix).
//!
//! `rch doctor --fleet` collects one [`NodeReport`] per node and this
//! module diagnoses the set against the coordinator's own report:
//!
//! - PROTOCOL: every node must negotiate with the coordinator (J002
//!   overlap on transport AND application) — a refusal becomes a
//!   finding carrying both ranges and a remediation naming exactly
//!   what to upgrade;
//! - N/N-1 POLICY: application `current` more than one behind the
//!   fleet maximum is flagged even when it still negotiates — the
//!   fleet must never depend on older-than-N-1 skew;
//! - SCHEMA EPOCH: a node whose schema-registry fingerprint differs
//!   from the coordinator's is flagged (same version number with
//!   different schemas is the WORST skew — it would misread, not
//!   refuse);
//! - WRAPPER CONTRACT: the wrapper-contract version each node
//!   enforces must sit inside the supported matrix.
//!
//! A healthy fleet diagnoses to ZERO findings (the suite proves the
//! doctor is not a scold that always finds something).

use crate::release_authorization::default_build_identity;
use crate::schema_registry::registry_fingerprint;
use crate::version_negotiation::{Negotiation, VersionHello, VersionRange, negotiate};

/// The wrapper-contract versions this build supports (inclusive).
pub const SUPPORTED_WRAPPER_CONTRACTS: core::ops::RangeInclusive<u32> = 3..=4;

/// Wrapper-contract version enforced by this build.
pub const CURRENT_WRAPPER_CONTRACT: u32 = 4;

/// Transport protocol version range spoken by this build.
pub const CURRENT_TRANSPORT_RANGE: VersionRange = VersionRange {
    minimum_compatible: 1,
    current: 1,
};

/// Application protocol version range spoken by this build.
pub const CURRENT_APPLICATION_RANGE: VersionRange = VersionRange {
    minimum_compatible: 1,
    current: 1,
};

/// Construct this binary's own authoritative [`NodeReport`] from compiled
/// protocol ranges, live schema-registry fingerprint, and wrapper contract.
#[must_use]
pub fn current_node_report(node_id: u64) -> NodeReport {
    NodeReport {
        node_id,
        hello: VersionHello {
            transport: CURRENT_TRANSPORT_RANGE,
            application: CURRENT_APPLICATION_RANGE,
        },
        schema_fingerprint: registry_fingerprint(),
        wrapper_contract: CURRENT_WRAPPER_CONTRACT,
    }
}

/// Emit a read-only JSON compatibility document for a known RABS/RCH tool
/// (`--compat-info` / control-socket `"compat-info"`).
///
/// Closed tool allowlist ensures JSON interpolation stays safe without
/// introducing runtime dependencies into `rabs-protocol`.
#[must_use]
pub fn compat_info_json_for_tool(tool: &str) -> Option<String> {
    if !matches!(tool, "rch" | "rabsd" | "rabs-wkr" | "rabs-wrap") {
        return None;
    }
    let report = current_node_report(0);
    let build_identity = default_build_identity();
    Some(format!(
        "{{\"kind\":\"compat-info\",\"v\":1,\"tool\":\"{tool}\",\
         \"version\":\"{}\",\"build_identity\":\"{build_identity}\",\
         \"transport\":{{\"minimum_compatible\":{},\"current\":{}}},\
         \"application\":{{\"minimum_compatible\":{},\"current\":{}}},\
         \"schema_fingerprint\":{},\"schema_fingerprint_hex\":\"{:#018x}\",\
         \"wrapper_contract\":{},\"supported_wrapper_contracts\":[{},{}]}}",
        env!("CARGO_PKG_VERSION"),
        report.hello.transport.minimum_compatible,
        report.hello.transport.current,
        report.hello.application.minimum_compatible,
        report.hello.application.current,
        report.schema_fingerprint,
        report.schema_fingerprint,
        report.wrapper_contract,
        SUPPORTED_WRAPPER_CONTRACTS.start(),
        SUPPORTED_WRAPPER_CONTRACTS.end(),
    ))
}

/// Handle a standalone `--compat-info` CLI flag for a known binary without
/// touching configuration, files, sockets, or services.
#[must_use]
pub fn compat_info_for_args<I, A>(tool: &str, args: I) -> Option<String>
where
    I: IntoIterator<Item = A>,
    A: AsRef<std::ffi::OsStr>,
{
    let mut iter = args.into_iter();
    if !iter
        .next()
        .is_some_and(|arg| arg.as_ref() == std::ffi::OsStr::new("--compat-info"))
        || iter.next().is_some()
    {
        return None;
    }
    compat_info_json_for_tool(tool)
}

/// One node's compatibility report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeReport {
    /// Node identity.
    pub node_id: u64,
    /// Transport + application version ranges (the J002 hello).
    pub hello: VersionHello,
    /// The node's schema-registry fingerprint.
    pub schema_fingerprint: u64,
    /// The wrapper contract version the node's wrappers enforce.
    pub wrapper_contract: u32,
}

/// One diagnosed problem, with its remediation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The affected node.
    pub node_id: u64,
    /// What is wrong (stable code).
    pub code: &'static str,
    /// The operator remediation.
    pub remediation: String,
}

/// The doctor's verdict for a fleet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Findings, node order (empty = healthy fleet).
    pub findings: Vec<Finding>,
}

impl DoctorReport {
    /// Whether the fleet is fully compatible.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Diagnose a fleet against the coordinator's own report.
#[must_use]
pub fn diagnose(coordinator: &NodeReport, fleet: &[NodeReport]) -> DoctorReport {
    let mut findings = Vec::new();
    let fleet_app_max = fleet
        .iter()
        .map(|n| n.hello.application.current)
        .chain([coordinator.hello.application.current])
        .max()
        .unwrap_or(0);
    for node in fleet {
        findings.extend(diagnose_node_against(coordinator, node, fleet_app_max));
    }
    DoctorReport { findings }
}

fn diagnose_node_against(
    coordinator: &NodeReport,
    node: &NodeReport,
    fleet_app_max: u32,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // 1. Protocol negotiation with the coordinator.
    if let Negotiation::Refused(refusal) = negotiate(&coordinator.hello, &node.hello) {
        findings.push(Finding {
            node_id: node.node_id,
            code: "PROTOCOL_NEGOTIATION_REFUSED",
            remediation: format!(
                "node {} cannot negotiate ({:?} layer): coordinator speaks \
                 {}..={}, node speaks {}..={}; upgrade the older side into \
                 the overlap",
                node.node_id,
                refusal.layer,
                refusal.ours.minimum_compatible,
                refusal.ours.current,
                refusal.theirs.minimum_compatible,
                refusal.theirs.current,
            ),
        });
    }
    // 2. N/N-1: more than one behind the fleet max application.
    if node.hello.application.current.saturating_add(1) < fleet_app_max {
        findings.push(Finding {
            node_id: node.node_id,
            code: "OLDER_THAN_N_MINUS_1",
            remediation: format!(
                "node {} runs application v{} while the fleet max is v{}; \
                 the N/N-1 policy supports at most one version of skew — \
                 upgrade node {} to v{} or v{}",
                node.node_id,
                node.hello.application.current,
                fleet_app_max,
                node.node_id,
                fleet_app_max - 1,
                fleet_app_max,
            ),
        });
    }
    // 3. Schema fingerprint agreement.
    if node.schema_fingerprint != coordinator.schema_fingerprint {
        findings.push(Finding {
            node_id: node.node_id,
            code: "SCHEMA_FINGERPRINT_MISMATCH",
            remediation: format!(
                "node {} schema fingerprint {:#x} differs from the \
                 coordinator's {:#x}: same-version/different-schema skew \
                 would MISREAD rather than refuse — redeploy node {} from \
                 the coordinator's build",
                node.node_id, node.schema_fingerprint, coordinator.schema_fingerprint, node.node_id,
            ),
        });
    }
    // 4. Wrapper-contract matrix.
    if !SUPPORTED_WRAPPER_CONTRACTS.contains(&node.wrapper_contract) {
        findings.push(Finding {
            node_id: node.node_id,
            code: "WRAPPER_CONTRACT_UNSUPPORTED",
            remediation: format!(
                "node {} enforces wrapper contract v{} outside the \
                 supported matrix v{}..=v{}; update its rch wrappers",
                node.node_id,
                node.wrapper_contract,
                SUPPORTED_WRAPPER_CONTRACTS.start(),
                SUPPORTED_WRAPPER_CONTRACTS.end(),
            ),
        });
    }
    findings
}

/// Role of an observed fleet peer in `rch doctor --fleet` (bead R009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerRole {
    /// Local installed `rch` / `rabs-wrap` client.
    Client,
    /// Coordinator (`rabsd` coordinator role).
    Coordinator,
    /// Local edge daemon (`rabsd` edge role).
    EdgeDaemon,
    /// Remote or private-fleet worker (`rabs-wkr` / worker endpoint).
    Worker,
}

impl PeerRole {
    /// Canonical lowercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Coordinator => "coordinator",
            Self::EdgeDaemon => "edge",
            Self::Worker => "worker",
        }
    }
}

/// Explicit, non-guessed compatibility status for one fleet peer (bead R009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerStatus {
    /// Peer returned complete compatibility telemetry and passed all checks.
    Compatible,
    /// Peer violates N/N-1 skew policy or reports stale compatibility metadata.
    Stale,
    /// Peer failed protocol negotiation, schema fingerprint, or wrapper-contract checks.
    Incompatible,
    /// Peer responded without complete compatibility telemetry (never guessed compatible).
    Unsupported,
    /// Configured peer binary, socket, or endpoint is absent.
    Missing,
    /// Peer failed to respond within the bounded probe deadline or refused connection.
    Unreachable,
}

impl PeerStatus {
    /// Canonical lowercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::Stale => "stale",
            Self::Incompatible => "incompatible",
            Self::Unsupported => "unsupported",
            Self::Missing => "missing",
            Self::Unreachable => "unreachable",
        }
    }
}

/// Raw read-only probe observation for one peer before fleet diagnosis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPeer {
    /// Numeric node ID for [`NodeReport`] correlation.
    pub node_id: u64,
    /// Human-readable peer identifier (e.g. `"coordinator"`, `"worker-a"`).
    pub name: String,
    /// Role in the RABS fleet.
    pub role: PeerRole,
    /// Probed endpoint, socket path, or binary path.
    pub endpoint: String,
    /// Observed build identity string, if returned by the peer.
    pub build_identity: Option<String>,
    /// Observed semantic version string, if returned by the peer.
    pub version: Option<String>,
    /// Raw collection status (`Compatible` when complete `report` was gathered,
    /// or `Incompatible`/`Unsupported`/`Missing`/`Stale`/`Unreachable`).
    pub collection_status: PeerStatus,
    /// Complete compatibility report ONLY when every field was genuinely observed.
    pub report: Option<NodeReport>,
    /// Wall-clock probe duration in milliseconds.
    pub probe_elapsed_ms: u64,
    /// Raw transport/handshake/probe error detail when collection did not succeed.
    pub probe_error: Option<String>,
}

/// One fleet-level finding linked to a specific peer and explicit remediation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetFinding {
    /// Numeric node ID.
    pub node_id: u64,
    /// Peer name.
    pub peer_name: String,
    /// Peer role.
    pub role: PeerRole,
    /// Resulting peer status.
    pub status: PeerStatus,
    /// Stable finding code.
    pub code: &'static str,
    /// Explicit actionable remediation.
    pub remediation: String,
}

/// Independent diagnosis for one fleet peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDiagnosis {
    /// Numeric node ID.
    pub node_id: u64,
    /// Peer name.
    pub name: String,
    /// Peer role.
    pub role: PeerRole,
    /// Probed endpoint.
    pub endpoint: String,
    /// Observed build identity, if available.
    pub build_identity: Option<String>,
    /// Observed version, if available.
    pub version: Option<String>,
    /// Final diagnosed status (never guessed).
    pub status: PeerStatus,
    /// Complete compatibility report when genuinely observed.
    pub report: Option<NodeReport>,
    /// Wall-clock probe duration in milliseconds.
    pub probe_elapsed_ms: u64,
    /// Probe error detail, if any.
    pub probe_error: Option<String>,
    /// Findings scoped to this peer.
    pub findings: Vec<FleetFinding>,
}

/// Overall fleet compatibility verdict and bounded exit-code mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FleetVerdict {
    /// Every configured peer responded and passed all compatibility checks.
    Healthy,
    /// No confirmed skew/incompatibility, but one or more peers are unreachable,
    /// missing, or lack compatibility telemetry (partial fleet visibility).
    PartialFailure,
    /// One or more peers (or the coordinator) have confirmed protocol refusal,
    /// schema drift, N/N-1 staleness, or unsupported wrapper contract, or the
    /// coordinator itself is unavailable.
    Incompatible,
}

impl FleetVerdict {
    /// Canonical lowercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PartialFailure => "partial_failure",
            Self::Incompatible => "incompatible",
        }
    }

    /// Bounded process exit code (`0` healthy, `1` partial failure, `2` incompatible).
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Healthy => 0,
            Self::PartialFailure => 1,
            Self::Incompatible => 2,
        }
    }
}

/// Full read-only fleet compatibility report produced by `rch doctor --fleet` (bead R009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetDoctorReport {
    /// Diagnosed coordinator baseline, if configured/observed.
    pub coordinator: Option<PeerDiagnosis>,
    /// Independent per-peer diagnoses in deterministic input order.
    pub peers: Vec<PeerDiagnosis>,
    /// Flattened list of all findings across coordinator and peers.
    pub findings: Vec<FleetFinding>,
    /// Aggregate verdict.
    pub verdict: FleetVerdict,
    /// Count of compatible peers (excluding coordinator).
    pub compatible_count: usize,
    /// Count of stale peers.
    pub stale_count: usize,
    /// Count of incompatible peers.
    pub incompatible_count: usize,
    /// Count of unsupported-telemetry peers.
    pub unsupported_count: usize,
    /// Count of missing peers.
    pub missing_count: usize,
    /// Count of unreachable peers.
    pub unreachable_count: usize,
}

impl FleetDoctorReport {
    /// True only when the coordinator and every peer are `Compatible` with zero findings.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.verdict == FleetVerdict::Healthy && self.findings.is_empty()
    }

    /// Bounded process exit code for CLI callers.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        self.verdict.exit_code()
    }
}

/// Diagnose a complete observed fleet (coordinator + peers) without ever guessing
/// compatibility for unreachable, missing, or unsupported peers (bead R009).
#[must_use]
pub fn diagnose_fleet(
    coordinator: Option<ObservedPeer>,
    peers: &[ObservedPeer],
) -> FleetDoctorReport {
    let mut all_findings = Vec::new();
    let coord_report = coordinator.as_ref().and_then(|c| c.report.clone());

    let fleet_app_max = peers
        .iter()
        .filter_map(|p| p.report.as_ref().map(|r| r.hello.application.current))
        .chain(coord_report.as_ref().map(|r| r.hello.application.current))
        .max()
        .unwrap_or(0);

    // 1. Diagnose coordinator itself.
    let coordinator_diag = match coordinator {
        None => {
            all_findings.push(FleetFinding {
                node_id: 0,
                peer_name: "coordinator".to_owned(),
                role: PeerRole::Coordinator,
                status: PeerStatus::Missing,
                code: "COORDINATOR_UNAVAILABLE",
                remediation: "no coordinator endpoint configured or reachable; start rabsd or \
                              point RABS_SOCKET_PATH / --fleet-manifest at the live coordinator \
                              before trusting fleet compatibility"
                    .to_owned(),
            });
            None
        }
        Some(coord) => {
            let mut findings = Vec::new();
            let status = if let Some(ref nr) = coord.report {
                let mut status = if coord.collection_status == PeerStatus::Stale {
                    findings.push(FleetFinding {
                        node_id: coord.node_id,
                        peer_name: coord.name.clone(),
                        role: coord.role,
                        status: PeerStatus::Stale,
                        code: "PEER_STALE_METADATA",
                        remediation: format!(
                            "coordinator '{}' ({}) reported stale metadata ({}); restart or redeploy it",
                            coord.name,
                            coord.endpoint,
                            coord
                                .probe_error
                                .as_deref()
                                .unwrap_or("stale compatibility state"),
                        ),
                    });
                    PeerStatus::Stale
                } else {
                    PeerStatus::Compatible
                };
                if !SUPPORTED_WRAPPER_CONTRACTS.contains(&nr.wrapper_contract) {
                    findings.push(FleetFinding {
                        node_id: coord.node_id,
                        peer_name: coord.name.clone(),
                        role: coord.role,
                        status: PeerStatus::Incompatible,
                        code: "WRAPPER_CONTRACT_UNSUPPORTED",
                        remediation: format!(
                            "coordinator '{}' enforces wrapper contract v{} outside supported \
                             matrix v{}..=v{}; upgrade rabsd",
                            coord.name,
                            nr.wrapper_contract,
                            SUPPORTED_WRAPPER_CONTRACTS.start(),
                            SUPPORTED_WRAPPER_CONTRACTS.end(),
                        ),
                    });
                    status = PeerStatus::Incompatible;
                }
                if nr.hello.application.current.saturating_add(1) < fleet_app_max {
                    findings.push(FleetFinding {
                        node_id: coord.node_id,
                        peer_name: coord.name.clone(),
                        role: coord.role,
                        status: PeerStatus::Stale,
                        code: "OLDER_THAN_N_MINUS_1",
                        remediation: format!(
                            "coordinator '{}' runs application v{} while fleet max is v{}; \
                             upgrade coordinator to v{} or v{}",
                            coord.name,
                            nr.hello.application.current,
                            fleet_app_max,
                            fleet_app_max - 1,
                            fleet_app_max,
                        ),
                    });
                    if status != PeerStatus::Incompatible {
                        status = PeerStatus::Stale;
                    }
                }
                status
            } else {
                let status = if coord.collection_status == PeerStatus::Compatible {
                    PeerStatus::Unsupported
                } else {
                    coord.collection_status
                };
                let (code, remediation) = collection_failure_finding(&coord, status);
                findings.push(FleetFinding {
                    node_id: coord.node_id,
                    peer_name: coord.name.clone(),
                    role: coord.role,
                    status,
                    code,
                    remediation,
                });
                status
            };
            all_findings.extend(findings.iter().cloned());
            Some(PeerDiagnosis {
                node_id: coord.node_id,
                name: coord.name,
                role: coord.role,
                endpoint: coord.endpoint,
                build_identity: coord.build_identity,
                version: coord.version,
                status,
                report: coord.report,
                probe_elapsed_ms: coord.probe_elapsed_ms,
                probe_error: coord.probe_error,
                findings,
            })
        }
    };

    // 2. Diagnose each peer independently.
    let mut diagnosed_peers = Vec::with_capacity(peers.len());
    let mut compatible_count = 0usize;
    let mut stale_count = 0usize;
    let mut incompatible_count = 0usize;
    let mut unsupported_count = 0usize;
    let mut missing_count = 0usize;
    let mut unreachable_count = 0usize;

    for peer in peers {
        let mut peer_findings = Vec::new();
        let status = match (&coord_report, &peer.report, peer.collection_status) {
            (_, None, raw_status) => {
                let effective = if raw_status == PeerStatus::Compatible {
                    PeerStatus::Unsupported
                } else {
                    raw_status
                };
                let (code, remediation) = collection_failure_finding(peer, effective);
                peer_findings.push(FleetFinding {
                    node_id: peer.node_id,
                    peer_name: peer.name.clone(),
                    role: peer.role,
                    status: effective,
                    code,
                    remediation,
                });
                effective
            }
            (None, Some(peer_nr), _) => {
                // Coordinator unavailable: NEVER guess compatibility! Still check wrapper contract.
                let mut effective = PeerStatus::Unsupported;
                if !SUPPORTED_WRAPPER_CONTRACTS.contains(&peer_nr.wrapper_contract) {
                    peer_findings.push(FleetFinding {
                        node_id: peer.node_id,
                        peer_name: peer.name.clone(),
                        role: peer.role,
                        status: PeerStatus::Incompatible,
                        code: "WRAPPER_CONTRACT_UNSUPPORTED",
                        remediation: format!(
                            "peer '{}' ({}) enforces wrapper contract v{} outside supported \
                             matrix v{}..=v{}; update its wrappers",
                            peer.name,
                            peer.endpoint,
                            peer_nr.wrapper_contract,
                            SUPPORTED_WRAPPER_CONTRACTS.start(),
                            SUPPORTED_WRAPPER_CONTRACTS.end(),
                        ),
                    });
                    effective = PeerStatus::Incompatible;
                }
                peer_findings.push(FleetFinding {
                    node_id: peer.node_id,
                    peer_name: peer.name.clone(),
                    role: peer.role,
                    status: effective,
                    code: "COORDINATOR_UNAVAILABLE_UNVERIFIED",
                    remediation: format!(
                        "peer '{}' ({}) responded with telemetry, but coordinator baseline is \
                         unavailable; compatibility cannot be guessed — restore coordinator and \
                         re-run `rch doctor --fleet`",
                        peer.name, peer.endpoint
                    ),
                });
                effective
            }
            (Some(coord_nr), Some(peer_nr), raw_status) => {
                let mut effective = PeerStatus::Compatible;
                if raw_status == PeerStatus::Stale {
                    peer_findings.push(FleetFinding {
                        node_id: peer.node_id,
                        peer_name: peer.name.clone(),
                        role: peer.role,
                        status: PeerStatus::Stale,
                        code: "PEER_STALE_METADATA",
                        remediation: format!(
                            "peer '{}' ({}) reported stale compatibility metadata ({}); \
                             refresh or restart the peer",
                            peer.name,
                            peer.endpoint,
                            peer.probe_error
                                .as_deref()
                                .unwrap_or("stale compatibility state"),
                        ),
                    });
                    effective = PeerStatus::Stale;
                }
                let base_findings = diagnose_node_against(coord_nr, peer_nr, fleet_app_max);
                for f in base_findings {
                    let finding_status = if f.code == "OLDER_THAN_N_MINUS_1" {
                        PeerStatus::Stale
                    } else {
                        PeerStatus::Incompatible
                    };
                    if finding_status == PeerStatus::Incompatible {
                        effective = PeerStatus::Incompatible;
                    } else if effective == PeerStatus::Compatible {
                        effective = PeerStatus::Stale;
                    }
                    peer_findings.push(FleetFinding {
                        node_id: peer.node_id,
                        peer_name: peer.name.clone(),
                        role: peer.role,
                        status: finding_status,
                        code: f.code,
                        remediation: format!(
                            "peer '{}' ({}): {}",
                            peer.name, peer.endpoint, f.remediation
                        ),
                    });
                }
                effective
            }
        };

        match status {
            PeerStatus::Compatible => compatible_count += 1,
            PeerStatus::Stale => stale_count += 1,
            PeerStatus::Incompatible => incompatible_count += 1,
            PeerStatus::Unsupported => unsupported_count += 1,
            PeerStatus::Missing => missing_count += 1,
            PeerStatus::Unreachable => unreachable_count += 1,
        }
        all_findings.extend(peer_findings.iter().cloned());
        diagnosed_peers.push(PeerDiagnosis {
            node_id: peer.node_id,
            name: peer.name.clone(),
            role: peer.role,
            endpoint: peer.endpoint.clone(),
            build_identity: peer.build_identity.clone(),
            version: peer.version.clone(),
            status,
            report: peer.report.clone(),
            probe_elapsed_ms: peer.probe_elapsed_ms,
            probe_error: peer.probe_error.clone(),
            findings: peer_findings,
        });
    }

    let coord_incompatible_or_unavailable = coordinator_diag
        .as_ref()
        .is_none_or(|c| c.status != PeerStatus::Compatible);

    let verdict = if incompatible_count > 0 || stale_count > 0 || coord_incompatible_or_unavailable
    {
        FleetVerdict::Incompatible
    } else if unreachable_count > 0 || missing_count > 0 || unsupported_count > 0 {
        FleetVerdict::PartialFailure
    } else {
        FleetVerdict::Healthy
    };

    FleetDoctorReport {
        coordinator: coordinator_diag,
        peers: diagnosed_peers,
        findings: all_findings,
        verdict,
        compatible_count,
        stale_count,
        incompatible_count,
        unsupported_count,
        missing_count,
        unreachable_count,
    }
}

fn collection_failure_finding(peer: &ObservedPeer, status: PeerStatus) -> (&'static str, String) {
    let detail = peer
        .probe_error
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("no detail");
    match status {
        PeerStatus::Incompatible => (
            "PROTOCOL_NEGOTIATION_REFUSED",
            format!(
                "peer '{}' ({}) refused protocol handshake ({detail}); upgrade the older side \
                 into a compatible version range and re-run `rch doctor --fleet`",
                peer.name, peer.endpoint
            ),
        ),
        PeerStatus::Unsupported => (
            "PEER_UNSUPPORTED_TELEMETRY",
            format!(
                "peer '{}' ({}) responded without complete compatibility telemetry ({detail}); \
                 compatibility is NOT guessed — upgrade peer to a build exposing `compat-info`",
                peer.name, peer.endpoint
            ),
        ),
        PeerStatus::Missing => (
            "PEER_MISSING",
            format!(
                "peer '{}' ({}) is missing ({detail}); install or start the configured service \
                 and re-run `rch doctor --fleet`",
                peer.name, peer.endpoint
            ),
        ),
        PeerStatus::Stale => (
            "PEER_STALE_METADATA",
            format!(
                "peer '{}' ({}) reported stale compatibility state ({detail}); restart or \
                 redeploy the peer",
                peer.name, peer.endpoint
            ),
        ),
        PeerStatus::Unreachable | PeerStatus::Compatible => (
            "PEER_UNREACHABLE",
            format!(
                "peer '{}' ({}) did not respond within bounded deadline ({}ms: {detail}); \
                 check service liveness/network and re-run `rch doctor --fleet`",
                peer.name, peer.endpoint, peer.probe_elapsed_ms
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version_negotiation::VersionRange;

    fn healthy_node(node_id: u64) -> NodeReport {
        NodeReport {
            node_id,
            hello: VersionHello {
                transport: VersionRange {
                    minimum_compatible: 1,
                    current: 2,
                },
                application: VersionRange {
                    minimum_compatible: 3,
                    current: 5,
                },
            },
            schema_fingerprint: 0xABCD_EF01,
            wrapper_contract: 4,
        }
    }

    #[test]
    fn a_healthy_fleet_diagnoses_to_zero_findings() {
        // The doctor is not a scold: a compatible fleet is HEALTHY.
        let coordinator = healthy_node(0);
        let fleet = [healthy_node(1), healthy_node(2), healthy_node(3)];
        let report = diagnose(&coordinator, &fleet);
        assert!(
            report.healthy(),
            "unexpected findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn n_minus_1_skew_is_healthy_older_is_flagged() {
        // One-behind negotiates and passes policy.
        let coordinator = healthy_node(0);
        let mut n_minus_1 = healthy_node(1);
        n_minus_1.hello.application = VersionRange {
            minimum_compatible: 3,
            current: 4,
        };
        assert!(diagnose(&coordinator, &[n_minus_1]).healthy());
        // Two-behind: SEEDED skew — flagged with remediation naming
        // the exact upgrade target (THE acceptance).
        // Still negotiates (overlap at v3) — the finding is the
        // POLICY violation alone, not a protocol refusal.
        let mut stale = healthy_node(2);
        stale.hello.application = VersionRange {
            minimum_compatible: 2,
            current: 3,
        };
        let report = diagnose(&coordinator, &[stale]);
        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        assert_eq!(finding.code, "OLDER_THAN_N_MINUS_1");
        assert_eq!(finding.node_id, 2);
        assert!(finding.remediation.contains("upgrade node 2 to v4 or v5"));
    }

    #[test]
    fn negotiation_refusal_carries_both_ranges_in_the_remediation() {
        // A node whose transport range has NO overlap with the
        // coordinator: the finding names both ranges.
        let coordinator = healthy_node(0);
        let mut ancient = healthy_node(7);
        ancient.hello.transport = VersionRange {
            minimum_compatible: 0,
            current: 0,
        };
        let report = diagnose(&coordinator, &[ancient]);
        let finding = report
            .findings
            .iter()
            .find(|f| f.code == "PROTOCOL_NEGOTIATION_REFUSED")
            .expect("refusal flagged");
        assert!(finding.remediation.contains("coordinator speaks 1..=2"));
        assert!(finding.remediation.contains("node speaks 0..=0"));
    }

    #[test]
    fn schema_fingerprint_mismatch_is_the_worst_skew() {
        // Same versions, DIFFERENT schema fingerprints: negotiation
        // succeeds, and the doctor still flags it — misreading is
        // worse than refusing.
        let coordinator = healthy_node(0);
        let mut drifted = healthy_node(4);
        drifted.schema_fingerprint = 0xDEAD_BEEF;
        let report = diagnose(&coordinator, &[drifted]);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].code, "SCHEMA_FINGERPRINT_MISMATCH");
        assert!(report.findings[0].remediation.contains("redeploy node 4"));
    }

    #[test]
    fn wrapper_contract_matrix_is_enforced_and_multiple_findings_stack() {
        // A node can be wrong in several ways at once; every finding
        // surfaces (the doctor never stops at the first).
        let coordinator = healthy_node(0);
        let mut broken = healthy_node(9);
        broken.wrapper_contract = 1; // outside 3..=4
        broken.schema_fingerprint = 0x1111;
        let report = diagnose(&coordinator, &[broken]);
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"WRAPPER_CONTRACT_UNSUPPORTED"));
        assert!(codes.contains(&"SCHEMA_FINGERPRINT_MISMATCH"));
        assert_eq!(report.findings.len(), 2);
    }

    #[test]
    fn r009_fleet_diagnosis_distinguishes_all_peer_states_without_guessing() {
        let coord = ObservedPeer {
            node_id: 0,
            name: "coordinator".to_owned(),
            role: PeerRole::Coordinator,
            endpoint: "unix:///tmp/coord.sock".to_owned(),
            build_identity: Some("rabs-2.1.43-coord".to_owned()),
            version: Some("2.1.43".to_owned()),
            collection_status: PeerStatus::Compatible,
            report: Some(healthy_node(0)),
            probe_elapsed_ms: 4,
            probe_error: None,
        };

        // 1. Genuine N/N-1 pair (app v4 vs coordinator v5) -> Compatible!
        let mut n_minus_1_nr = healthy_node(1);
        n_minus_1_nr.hello.application = VersionRange {
            minimum_compatible: 3,
            current: 4,
        };
        let n_minus_1 = ObservedPeer {
            node_id: 1,
            name: "worker-n-minus-1".to_owned(),
            role: PeerRole::Worker,
            endpoint: "tcp://127.0.0.1:9001".to_owned(),
            build_identity: Some("rabs-2.1.42".to_owned()),
            version: Some("2.1.42".to_owned()),
            collection_status: PeerStatus::Compatible,
            report: Some(n_minus_1_nr),
            probe_elapsed_ms: 5,
            probe_error: None,
        };

        // 2. Older than N-1 (app v3 vs fleet max v5) -> Stale!
        let mut stale_nr = healthy_node(2);
        stale_nr.hello.application = VersionRange {
            minimum_compatible: 2,
            current: 3,
        };
        let stale_peer = ObservedPeer {
            node_id: 2,
            name: "worker-stale".to_owned(),
            role: PeerRole::Worker,
            endpoint: "tcp://127.0.0.1:9002".to_owned(),
            build_identity: Some("rabs-2.1.40".to_owned()),
            version: Some("2.1.40".to_owned()),
            collection_status: PeerStatus::Compatible,
            report: Some(stale_nr),
            probe_elapsed_ms: 6,
            probe_error: None,
        };

        // 3. Unsupported protocol (handshake refused) -> Incompatible!
        let unsupported_proto = ObservedPeer {
            node_id: 3,
            name: "worker-proto-skew".to_owned(),
            role: PeerRole::Worker,
            endpoint: "tcp://127.0.0.1:9003".to_owned(),
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Incompatible,
            report: None,
            probe_elapsed_ms: 3,
            probe_error: Some("coordinator speaks 1..=2, node speaks 99..=99".to_owned()),
        };

        // 4. Schema drift -> Incompatible!
        let mut drifted_nr = healthy_node(4);
        drifted_nr.schema_fingerprint = 0xDEAD_BEEF;
        let schema_drift = ObservedPeer {
            node_id: 4,
            name: "worker-schema-drift".to_owned(),
            role: PeerRole::Worker,
            endpoint: "tcp://127.0.0.1:9004".to_owned(),
            build_identity: Some("rabs-2.1.43-drift".to_owned()),
            version: Some("2.1.43".to_owned()),
            collection_status: PeerStatus::Compatible,
            report: Some(drifted_nr),
            probe_elapsed_ms: 5,
            probe_error: None,
        };

        // 5. Legacy peer without compat telemetry -> Unsupported (NEVER guessed Compatible!).
        let legacy_peer = ObservedPeer {
            node_id: 5,
            name: "worker-legacy".to_owned(),
            role: PeerRole::Worker,
            endpoint: "tcp://127.0.0.1:9005".to_owned(),
            build_identity: Some("rabs-2.0.0".to_owned()),
            version: Some("2.0.0".to_owned()),
            collection_status: PeerStatus::Unsupported,
            report: None,
            probe_elapsed_ms: 8,
            probe_error: Some("peer refused compat-info frame".to_owned()),
        };

        // 6. Missing peer -> Missing!
        let missing_peer = ObservedPeer {
            node_id: 6,
            name: "worker-missing".to_owned(),
            role: PeerRole::Worker,
            endpoint: "/nonexistent/rabs-wkr".to_owned(),
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Missing,
            report: None,
            probe_elapsed_ms: 1,
            probe_error: Some("binary not installed".to_owned()),
        };

        // 7. Unresponsive worker -> Unreachable!
        let unreachable_peer = ObservedPeer {
            node_id: 7,
            name: "worker-hung".to_owned(),
            role: PeerRole::Worker,
            endpoint: "tcp://127.0.0.1:9007".to_owned(),
            build_identity: None,
            version: None,
            collection_status: PeerStatus::Unreachable,
            report: None,
            probe_elapsed_ms: 300,
            probe_error: Some("timed out after 300ms".to_owned()),
        };

        let mixed = diagnose_fleet(
            Some(coord.clone()),
            &[
                n_minus_1.clone(),
                stale_peer,
                unsupported_proto,
                schema_drift,
                legacy_peer,
                missing_peer,
                unreachable_peer.clone(),
            ],
        );
        assert_eq!(mixed.verdict, FleetVerdict::Incompatible);
        assert_eq!(mixed.exit_code(), 2);
        assert_eq!(mixed.compatible_count, 1);
        assert_eq!(mixed.stale_count, 1);
        assert_eq!(mixed.incompatible_count, 2);
        assert_eq!(mixed.unsupported_count, 1);
        assert_eq!(mixed.missing_count, 1);
        assert_eq!(mixed.unreachable_count, 1);
        assert_eq!(mixed.peers[0].status, PeerStatus::Compatible);
        assert_eq!(mixed.peers[1].status, PeerStatus::Stale);
        assert_eq!(mixed.peers[2].status, PeerStatus::Incompatible);
        assert_eq!(mixed.peers[3].status, PeerStatus::Incompatible);
        assert_eq!(mixed.peers[4].status, PeerStatus::Unsupported);
        assert_eq!(mixed.peers[5].status, PeerStatus::Missing);
        assert_eq!(mixed.peers[6].status, PeerStatus::Unreachable);

        // Partial failure (only unresponsive worker alongside genuine N/N-1 pair) -> exit 1!
        let partial = diagnose_fleet(Some(coord.clone()), &[n_minus_1.clone(), unreachable_peer]);
        assert_eq!(partial.verdict, FleetVerdict::PartialFailure);
        assert_eq!(partial.exit_code(), 1);
        assert_eq!(partial.compatible_count, 1);
        assert_eq!(partial.unreachable_count, 1);

        // Full healthy fleet (coordinator + genuine N/N-1 pair) -> exit 0!
        let healthy = diagnose_fleet(Some(coord), std::slice::from_ref(&n_minus_1));
        assert_eq!(healthy.verdict, FleetVerdict::Healthy);
        assert!(healthy.healthy());
        assert_eq!(healthy.exit_code(), 0);

        // Unavailable coordinator MUST NOT guess peer compatibility!
        let no_coord = diagnose_fleet(None, &[n_minus_1]);
        assert_eq!(no_coord.verdict, FleetVerdict::Incompatible);
        assert_eq!(no_coord.compatible_count, 0);
        assert_eq!(no_coord.peers[0].status, PeerStatus::Unsupported);

        // Built-in compat_info_for_args JSON works for known tools and refuses unknown tools.
        let rabsd_info = compat_info_for_args("rabsd", ["--compat-info"]).expect("rabsd compat");
        assert!(rabsd_info.contains("\"kind\":\"compat-info\""));
        assert!(rabsd_info.contains("\"wrapper_contract\":4"));
        assert!(compat_info_for_args("unknown", ["--compat-info"]).is_none());
    }

    #[test]
    fn e019_sandbox_doctor_reports_capability_matrix_and_findings() {
        let full_probe = SandboxDoctorProbeInput {
            node_id: 1,
            user_mount_pid_net_namespaces: true,
            cgroup_v2_delegated: true,
            seccomp_bpf_tsync: true,
            landlock_abi_version: 3,
        };
        let matrix = probe_host_sandbox_capabilities(&full_probe);
        assert!(matrix.strict_hermetic_capable());
        assert_eq!(
            matrix.effective_profile,
            crate::authority_matrix::IsolationProfile::StrictHermeticLinux
        );
        assert!(
            matrix.findings.is_empty(),
            "fully capable host should produce zero doctor findings"
        );

        // Missing cgroup v2 delegation and seccomp degrades profile and reports actionable findings.
        let degraded_probe = SandboxDoctorProbeInput {
            node_id: 2,
            user_mount_pid_net_namespaces: true,
            cgroup_v2_delegated: false,
            seccomp_bpf_tsync: false,
            landlock_abi_version: 0,
        };
        let degraded = probe_host_sandbox_capabilities(&degraded_probe);
        assert!(!degraded.strict_hermetic_capable());
        assert_eq!(
            degraded.effective_profile,
            crate::authority_matrix::IsolationProfile::HostSandboxAudit
        );
        let codes: Vec<&str> = degraded.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"SANDBOX_CGROUP_V2_UNAVAILABLE"));
        assert!(codes.contains(&"SANDBOX_SECCOMP_BPF_UNAVAILABLE"));
        assert!(codes.contains(&"SANDBOX_LANDLOCK_UNAVAILABLE"));

        // Missing namespaces degrades all the way to VolatileLocal.
        let no_ns_probe = SandboxDoctorProbeInput {
            node_id: 3,
            user_mount_pid_net_namespaces: false,
            cgroup_v2_delegated: false,
            seccomp_bpf_tsync: false,
            landlock_abi_version: 0,
        };
        let no_ns = probe_host_sandbox_capabilities(&no_ns_probe);
        assert_eq!(
            no_ns.effective_profile,
            crate::authority_matrix::IsolationProfile::VolatileLocal
        );
        assert!(
            no_ns
                .findings
                .iter()
                .any(|f| f.code == "SANDBOX_NAMESPACES_UNAVAILABLE")
        );
    }

    #[test]
    fn e019_failure_bundle_generated_on_induced_sandbox_setup_failure() {
        let probe = SandboxDoctorProbeInput {
            node_id: 7,
            user_mount_pid_net_namespaces: true,
            cgroup_v2_delegated: false,
            seccomp_bpf_tsync: true,
            landlock_abi_version: 2,
        };
        let capability_matrix = probe_host_sandbox_capabilities(&probe);

        let bundle = generate_sandbox_failure_bundle(
            [0x42; 32],
            99,
            SandboxFailurePhase::CgroupV2Attach,
            13, // EACCES
            vec![
                SandboxMountEntry {
                    source: "overlay".into(),
                    target: "/rabs/execroot/ws".into(),
                    fstype: "overlay".into(),
                    read_only: true,
                },
                SandboxMountEntry {
                    source: "tmpfs".into(),
                    target: "/rabs/execroot/out".into(),
                    fstype: "tmpfs".into(),
                    read_only: false,
                },
            ],
            vec![
                SandboxNamespaceEntry {
                    ns_kind: "mnt".into(),
                    entered: true,
                    detail: "mnt:[4026532210]".into(),
                },
                SandboxNamespaceEntry {
                    ns_kind: "cgroup".into(),
                    entered: false,
                    detail: "permission denied opening cgroup.procs".into(),
                },
            ],
            SandboxCgroupState {
                slice_path: "/sys/fs/cgroup/rabs.slice/act-99".into(),
                controllers_enabled: vec!["cpu".into(), "memory".into()],
                memory_peak_bytes: 0,
                oom_kill_count: 0,
                pids_current: 1,
            },
            vec![
                "helper: entered user+mount+pid namespaces".into(),
                "helper: failed to write PID to /sys/fs/cgroup/rabs.slice/act-99/cgroup.procs (EACCES)".into(),
            ],
            vec![SandboxDeniedOperation {
                operation: "openat(O_WRONLY)".into(),
                target: "/sys/fs/cgroup/rabs.slice/act-99/cgroup.procs".into(),
                enforcer: "dac_cgroup_v2".into(),
                errno: 13,
            }],
            capability_matrix,
        );

        assert_eq!(bundle.attempt_id, 99);
        assert_eq!(bundle.phase, SandboxFailurePhase::CgroupV2Attach);
        assert_eq!(bundle.errno, 13);
        assert_eq!(bundle.mounts.len(), 2);
        assert_eq!(bundle.namespaces.len(), 2);
        assert_eq!(
            bundle.cgroup_state.slice_path,
            "/sys/fs/cgroup/rabs.slice/act-99"
        );
        assert_eq!(bundle.helper_logs.len(), 2);
        assert_eq!(bundle.denied_operations.len(), 1);
        assert!(
            !bundle.capability_matrix.strict_hermetic_capable(),
            "bundle records the host capability matrix at the moment of failure"
        );
        assert_ne!(bundle.bundle_digest, [0u8; 32]);
    }
}

/// Host sandbox capability probe inputs collected by `rch doctor` (bead E019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDoctorProbeInput {
    /// Host/worker node identifier.
    pub node_id: u64,
    /// Whether `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET` works.
    pub user_mount_pid_net_namespaces: bool,
    /// Whether a writable cgroup v2 slice with delegated `cpu`, `memory`, `io`, `pids` is available.
    pub cgroup_v2_delegated: bool,
    /// Whether `SECCOMP_SET_MODE_FILTER` with `SECCOMP_FILTER_FLAG_TSYNC` works.
    pub seccomp_bpf_tsync: bool,
    /// Supported Landlock ABI version (`0` if unsupported/disabled on host kernel).
    pub landlock_abi_version: u32,
}

/// Host sandbox capability matrix and doctor findings (bead E019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCapabilityMatrix {
    /// Host/worker node identifier.
    pub node_id: u64,
    /// Namespace isolation available.
    pub namespaces_ok: bool,
    /// cgroup v2 resource envelope available.
    pub cgroup_v2_ok: bool,
    /// seccomp-bpf syscall filter available.
    pub seccomp_ok: bool,
    /// Landlock LSM ABI version (`0` = unavailable).
    pub landlock_abi_version: u32,
    /// Highest `IsolationProfile` the host can legitimately claim.
    pub effective_profile: crate::authority_matrix::IsolationProfile,
    /// Remediation findings for any missing capability.
    pub findings: Vec<Finding>,
}

impl SandboxCapabilityMatrix {
    /// Whether the host meets the full `StrictHermeticLinux` capability contract.
    #[must_use]
    pub const fn strict_hermetic_capable(&self) -> bool {
        self.namespaces_ok && self.cgroup_v2_ok && self.seccomp_ok
    }
}

/// Probe and evaluate host sandbox capabilities for `rch doctor` (bead E019).
#[must_use]
pub fn probe_host_sandbox_capabilities(input: &SandboxDoctorProbeInput) -> SandboxCapabilityMatrix {
    let mut findings = Vec::new();
    if !input.user_mount_pid_net_namespaces {
        findings.push(Finding {
            node_id: input.node_id,
            code: "SANDBOX_NAMESPACES_UNAVAILABLE",
            remediation: format!(
                "node {} cannot create user/mount/pid/net namespaces; enable \
                 kernel.unprivileged_userns_clone=1 or install the audited namespace helper",
                input.node_id
            ),
        });
    }
    if !input.cgroup_v2_delegated {
        findings.push(Finding {
            node_id: input.node_id,
            code: "SANDBOX_CGROUP_V2_UNAVAILABLE",
            remediation: format!(
                "node {} lacks a delegated cgroup v2 slice (cpu, memory, io, pids); \
                 configure systemd Delegate=yes on rabs-wkr.service",
                input.node_id
            ),
        });
    }
    if !input.seccomp_bpf_tsync {
        findings.push(Finding {
            node_id: input.node_id,
            code: "SANDBOX_SECCOMP_BPF_UNAVAILABLE",
            remediation: format!(
                "node {} lacks seccomp-bpf TSYNC support; verify CONFIG_SECCOMP_FILTER=y \
                 and container seccomp profile",
                input.node_id
            ),
        });
    }
    if input.landlock_abi_version == 0 {
        findings.push(Finding {
            node_id: input.node_id,
            code: "SANDBOX_LANDLOCK_UNAVAILABLE",
            remediation: format!(
                "node {} reports Landlock ABI 0; enable lsm=landlock,... in kernel boot parameters \
                 for defense-in-depth filesystem restriction",
                input.node_id
            ),
        });
    }

    let effective_profile = if input.user_mount_pid_net_namespaces
        && input.cgroup_v2_delegated
        && input.seccomp_bpf_tsync
    {
        crate::authority_matrix::IsolationProfile::StrictHermeticLinux
    } else if input.user_mount_pid_net_namespaces {
        crate::authority_matrix::IsolationProfile::HostSandboxAudit
    } else {
        crate::authority_matrix::IsolationProfile::VolatileLocal
    };

    SandboxCapabilityMatrix {
        node_id: input.node_id,
        namespaces_ok: input.user_mount_pid_net_namespaces,
        cgroup_v2_ok: input.cgroup_v2_delegated,
        seccomp_ok: input.seccomp_bpf_tsync,
        landlock_abi_version: input.landlock_abi_version,
        effective_profile,
        findings,
    }
}

/// Phase in which a sandbox setup or enforcement failure occurred (bead E019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxFailurePhase {
    /// Creating `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET`.
    NamespaceSetup,
    /// Bind-mounting canonical execroot directories or `pivot_root`.
    MountAndPivotRoot,
    /// Attaching child PID or configuring limits in cgroup v2 slice.
    CgroupV2Attach,
    /// Installing seccomp-bpf or Landlock ruleset pre-exec.
    SeccompOrLandlockInstall,
    /// Runtime enforcement denied an operation (e.g. closed-view read escape or forbidden syscall).
    RuntimeEnforcementDenied,
}

/// Captured mount-table entry in a sandbox failure bundle (bead E019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxMountEntry {
    /// Mount source device or fstype tag.
    pub source: String,
    /// Canonical mount target inside the sandbox.
    pub target: String,
    /// Filesystem type (`overlay`, `bind`, `tmpfs`, `proc`).
    pub fstype: String,
    /// Whether mounted `MS_RDONLY`.
    pub read_only: bool,
}

/// Captured namespace state entry in a sandbox failure bundle (bead E019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxNamespaceEntry {
    /// Namespace kind (`user`, `mnt`, `pid`, `net`, `uts`, `ipc`, `cgroup`).
    pub ns_kind: String,
    /// Whether the helper successfully entered/configured this namespace.
    pub entered: bool,
    /// Inode or diagnostic detail.
    pub detail: String,
}

/// Captured cgroup v2 resource state in a sandbox failure bundle (bead E019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCgroupState {
    /// Delegated cgroup v2 slice path.
    pub slice_path: String,
    /// Active controllers in `cgroup.subtree_control`.
    pub controllers_enabled: Vec<String>,
    /// Peak memory usage (`memory.peak`).
    pub memory_peak_bytes: u64,
    /// Recorded OOM kills (`memory.events` `oom_kill`).
    pub oom_kill_count: u64,
    /// Current PIDs (`pids.current`).
    pub pids_current: u32,
}

/// Denied operation recorded during sandbox setup or runtime enforcement (bead E019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDeniedOperation {
    /// Syscall or filesystem operation name.
    pub operation: String,
    /// Target path or resource.
    pub target: String,
    /// Enforcing layer (`seccomp`, `landlock`, `canonical_mount_ro`, `dac_cgroup_v2`).
    pub enforcer: String,
    /// OS errno returned (`EACCES = 13`, `EPERM = 1`, `EROFS = 30`, etc.).
    pub errno: i32,
}

/// Diagnostic bundle emitted when sandbox setup or enforcement fails (bead E019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxFailureBundle {
    /// Action key digest that triggered the sandboxed execution.
    pub action_key_digest: [u8; 32],
    /// Attempt identifier.
    pub attempt_id: u64,
    /// Setup/enforcement phase that failed.
    pub phase: SandboxFailurePhase,
    /// OS errno code at failure.
    pub errno: i32,
    /// Mount table snapshot at failure time.
    pub mounts: Vec<SandboxMountEntry>,
    /// Namespace status snapshot at failure time.
    pub namespaces: Vec<SandboxNamespaceEntry>,
    /// cgroup v2 state snapshot at failure time.
    pub cgroup_state: SandboxCgroupState,
    /// Bounded helper log lines.
    pub helper_logs: Vec<String>,
    /// Denied operations leading to the failure.
    pub denied_operations: Vec<SandboxDeniedOperation>,
    /// Host capability matrix captured by the doctor probe.
    pub capability_matrix: SandboxCapabilityMatrix,
    /// Deterministic content digest over the failure bundle.
    pub bundle_digest: [u8; 32],
}

/// Generate a deterministic `SandboxFailureBundle` on induced or live sandbox setup/enforcement failure (bead E019).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn generate_sandbox_failure_bundle(
    action_key_digest: [u8; 32],
    attempt_id: u64,
    phase: SandboxFailurePhase,
    errno: i32,
    mounts: Vec<SandboxMountEntry>,
    namespaces: Vec<SandboxNamespaceEntry>,
    cgroup_state: SandboxCgroupState,
    helper_logs: Vec<String>,
    denied_operations: Vec<SandboxDeniedOperation>,
    capability_matrix: SandboxCapabilityMatrix,
) -> SandboxFailureBundle {
    let mut acc: u64 = 0xCBF2_9CE4_8422_2325;
    for b in action_key_digest {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(0x0100_0000_01B3);
    }
    acc ^= attempt_id;
    acc = acc.wrapping_mul(0x0100_0000_01B3);
    acc ^= errno as u64;
    acc = acc.wrapping_mul(0x0100_0000_01B3);
    acc ^= (mounts.len() as u64)
        .wrapping_shl(16)
        .wrapping_add(namespaces.len() as u64)
        .wrapping_add(denied_operations.len() as u64);
    let mut bundle_digest = [0u8; 32];
    for (i, chunk) in bundle_digest.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let word = acc.wrapping_add((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        *chunk = word.to_le_bytes();
    }

    SandboxFailureBundle {
        action_key_digest,
        attempt_id,
        phase,
        errno,
        mounts,
        namespaces,
        cgroup_state,
        helper_logs,
        denied_operations,
        capability_matrix,
        bundle_digest,
    }
}
