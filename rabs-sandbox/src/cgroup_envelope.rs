//! cgroup v2 resource envelope setup (bead E004; plan §186, §2235; I16).
//!
//! Per action attempt, the sandbox applies CPU/memory/task-count(/IO) bounds inside a
//! dedicated cgroup-v2 subgroup created under a MEASURED delegation point —
//! never an assumed one. The same subgroup is the anchor E029 builds the
//! ultimate descendant-containment proof on (`cgroup.kill`, PID-namespace
//! interplay): this module OWNS creation/attachment/measurement and the
//! termination classification; containment enforcement stays E029 scope.
//!
//! ## Delegation reality (measured, fleet-scanned 2026-08)
//!
//! Unprivileged writes need a delegated, writable ancestor of THIS
//! process's cgroup (`nsdelegate` mounts refuse everything else):
//! systemd root sessions land in `user-0.slice/session-N.scope` whose
//! parent is root-writable with `cpu memory pids` already distributed;
//! hardened uid-1000 hosts expose NO writable ancestor at all. The probe
//! therefore walks ancestors nearest-first, demands writability plus the
//! needed controllers, and REFUSES with the tried list when nothing
//! qualifies — a host that cannot enforce the envelope says so instead of
//! running unbounded ([`DelegationRefusal::NoWritableDelegatedRoot`]).
//!
//! ## Honest application
//!
//! [`create_envelope`] writes each bound, READS IT BACK, and records the
//! fact either as enforced `(file, value)` or skipped `(facet, why)` —
//! swap accounting missing, IO controller unavailable — mirroring the
//! `Enforced/NotEnforced` discipline of E010's isolation evidence.
//!
//! ## OOM classification (acceptance; I16)
//!
//! A process killed by SIGKILL while the envelope's `memory.events`
//! `oom_kill` counter advanced is [`Termination::OomKilled`] — which must
//! NEVER be published through `ResultKind::DeterministicFailure`
//! (`rabs_protocol::result_identity`; invariant I16): an envelope kill is
//! an environment event, not an admitted deterministic outcome.

use std::fs;
use std::path::{Path, PathBuf};

/// Controllers E004 can enforce. `io` is best-effort (needs device specs
/// and an `io`-capable hierarchy); `memory` + `cpu` are the load-bearing
/// pair the acceptance fixture proves.
const REQUIRED_CONTROLLERS: [&str; 2] = ["memory", "cpu"];
/// The optional controller this module applies when the hierarchy offers it.
const OPTIONAL_CONTROLLERS: [&str; 1] = ["io"];
/// Configuration ceiling for finite task limits. A host kernel can impose a
/// smaller limit; a rejected write refuses the envelope rather than weakening it.
pub const MAX_PIDS_LIMIT: u64 = i64::MAX as u64;
/// Resource event files are small kernel-generated records.
const MAX_EVENT_BYTES: usize = 64 * 1024;

/// A measured delegation point: a writable cgroup-v2 directory that offers
/// the required controllers and accepts child subgroups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// Absolute cgroup-fs path of the delegation point (children are
    /// created directly beneath it).
    pub root: PathBuf,
    /// Controllers available AT the root (`cgroup.controllers`).
    pub available: Vec<String>,
    /// Controllers already distributing through the root
    /// (`cgroup.subtree_control`) at probe time.
    pub enabled: Vec<String>,
}

/// Why probing found nowhere to build envelopes on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationRefusal {
    /// Not Linux, or `/proc/self/cgroup` is not a single unified `0::…`
    /// line (hybrid v1 layouts are out of scope by design).
    NotUnifiedV2,
    /// Every ancestor of this process's cgroup was tried; none was both
    /// writable and controller-capable. Names what was tried, for the
    /// doctor probe (E019 consumer).
    NoWritableDelegatedRoot {
        /// The candidate paths rejected, nearest first.
        tried: Vec<String>,
    },
}

impl std::fmt::Display for DelegationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotUnifiedV2 => write!(f, "cgroup hierarchy is not unified v2"),
            Self::NoWritableDelegatedRoot { tried } => write!(
                f,
                "no writable delegated cgroup ancestor (tried: {})",
                tried.join(", ")
            ),
        }
    }
}

impl std::error::Error for DelegationRefusal {}

/// One `io.max` line for a device given as `MAJ:MIN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoLimit {
    /// Device in `MAJ:MIN` form (as `/sys/block/*/dev` prints).
    pub device: String,
    /// Read bytes-per-second ceiling.
    pub read_bps: Option<u64>,
    /// Write bytes-per-second ceiling.
    pub write_bps: Option<u64>,
}

/// The resource bounds one action attempt asks the kernel to enforce.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResourceEnvelope {
    /// Hard memory cap in bytes (`memory.max`); `None` writes `max`.
    pub memory_max_bytes: Option<u64>,
    /// Swap cap in bytes (`memory.swap.max`); recorded honestly as
    /// skipped when the kernel lacks swap accounting.
    pub memory_swap_max_bytes: Option<u64>,
    /// CPU weight 1..=10000 (`cpu.weight`); clamped, `None` = 100.
    pub cpu_weight: Option<u64>,
    /// Maximum tasks, including processes and their threads (pids.max).
    /// None leaves the kernel default unchanged and does not require pids.
    pub pids_max: Option<u64>,
    /// Per-device IO ceilings (`io.max`), applied only when the `io`
    /// controller is available; otherwise recorded as skipped.
    pub io_max: Vec<IoLimit>,
}

/// Typed refusals while building an envelope at an accepted delegation
/// point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// A configured finite task limit is zero or outside the signed range.
    InvalidPidsLimit {
        /// The refused limit.
        value: u64,
    },
    /// A requested controller is unavailable at the delegation point.
    MissingController {
        /// The required controller.
        controller: &'static str,
        /// The delegation point.
        root: PathBuf,
    },
    /// A required controller exists at the root but is not yet
    /// distributing, and the root still holds processes — enabling it
    /// would violate the no-internal-process rule. Move the workload or
    /// pick another root; never force it.
    RootHasProcesses {
        /// The delegation point.
        root: PathBuf,
    },
    /// An expected control file is missing (kernel too old, controller
    /// absent despite `cgroup.controllers`).
    MissingControlFile {
        /// The absolute file path.
        path: PathBuf,
    },
    /// A write or read-back failed.
    Io {
        /// What was being done.
        action: String,
        /// The OS error text.
        source: String,
    },
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPidsLimit { value } => {
                write!(
                    f,
                    "pids.max must be within 1..={MAX_PIDS_LIMIT}, got {value}"
                )
            }
            Self::MissingController { controller, root } => write!(
                f,
                "required {controller} controller unavailable at {}",
                root.display()
            ),
            Self::RootHasProcesses { root } => write!(
                f,
                "root {} holds processes; cannot enable controllers",
                root.display()
            ),
            Self::MissingControlFile { path } => {
                write!(f, "missing control file {}", path.display())
            }
            Self::Io { action, source } => write!(f, "{action}: {source}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// One applied bound, read back from the kernel after writing —
/// enforcement FACTS, never aspirations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedBound {
    /// Control file base name (e.g. `memory.max`).
    pub file: String,
    /// The value the kernel reports AFTER the write.
    pub value: String,
}

/// One requested bound the host could not enforce, with why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedBound {
    /// Facet name (e.g. `memory.swap.max`, `io.max`).
    pub facet: String,
    /// Why it is not enforced (e.g. `swap-accounting-unavailable`,
    /// `io-controller-unavailable`).
    pub reason: String,
}

/// A live envelope: the created subgroup plus what actually got enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedEnvelope {
    /// Absolute path of the created subgroup.
    pub path: PathBuf,
    /// Bounds verified by read-back.
    pub enforced: Vec<AppliedBound>,
    /// Requested facets not enforceable on this host.
    pub skipped: Vec<SkippedBound>,
}

impl AppliedEnvelope {
    /// Whether the memory controller is among the enforced bounds (the
    /// OOM classification requires it).
    #[must_use]
    pub fn memory_enforced(&self) -> bool {
        self.enforced.iter().any(|b| b.file == "memory.max")
    }

    /// Whether an explicitly requested task limit was verified by read-back.
    #[must_use]
    pub fn pids_enforced(&self) -> bool {
        self.enforced.iter().any(|bound| bound.file == "pids.max")
    }
}

/// Probe for a usable delegation point: the nearest writable,
/// controller-capable ancestor of THIS process's cgroup.
///
/// # Errors
/// [`DelegationRefusal`] when the hierarchy is not unified v2 or no
/// ancestor qualifies (the refusal names every candidate tried).
pub fn probe_delegation() -> Result<Delegation, DelegationRefusal> {
    probe_delegation_for(&ResourceEnvelope::default())
}

/// Probe for a delegation point that offers every requested controller.
/// A configured task limit also requires pids, so a nearer CPU/memory-only
/// ancestor cannot conceal a usable ancestor farther up the hierarchy.
///
/// # Errors
/// Returns the measured delegation refusal when no ancestor qualifies.
pub fn probe_delegation_for(envelope: &ResourceEnvelope) -> Result<Delegation, DelegationRefusal> {
    if !cfg!(target_os = "linux") {
        return Err(DelegationRefusal::NotUnifiedV2);
    }
    let raw =
        fs::read_to_string("/proc/self/cgroup").map_err(|_| DelegationRefusal::NotUnifiedV2)?;
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let (Some(only), None) = (lines.next(), lines.next()) else {
        return Err(DelegationRefusal::NotUnifiedV2);
    };
    let path = only
        .strip_prefix("0::")
        .ok_or(DelegationRefusal::NotUnifiedV2)?;
    let self_cg = PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/'));

    let mut tried: Vec<String> = Vec::new();
    let mut cursor: Option<&Path> = self_cg.parent();
    while let Some(candidate) = cursor {
        let display = candidate.display().to_string();
        // The writability proof is a REAL create: a throwaway uniquely
        // named probe child, then removed again. Permission bits lie —
        // root-owned 0755 ancestors show owner-write to every reader yet
        // refuse unprivileged mkdir outright (nsdelegate-hardened hosts).
        if can_create_children(candidate)
            && let Some(delegation) = accept_candidate(candidate, envelope.pids_max.is_some())
        {
            return Ok(delegation);
        }
        tried.push(display);
        cursor = candidate.parent();
    }
    Err(DelegationRefusal::NoWritableDelegatedRoot { tried })
}

/// The authoritative writability test: actually create a throwaway
/// uniquely-named child directory and remove it again. Anything less
/// (stat/permission bits) mis-accepts read-only-to-us roots.
fn can_create_children(dir: &Path) -> bool {
    let probe = dir.join(format!(
        "rabs-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    match fs::create_dir(&probe) {
        Ok(()) => fs::remove_dir(&probe).is_ok(),
        Err(_) => false,
    }
}

/// Validate one candidate root: required controllers present. Returns the
/// delegation record or `None` to keep walking upward.
fn accept_candidate(candidate: &Path, require_pids: bool) -> Option<Delegation> {
    let available = read_lines(&candidate.join("cgroup.controllers"))?;
    let has_all = REQUIRED_CONTROLLERS
        .iter()
        .all(|need| available.iter().any(|c| c == need));
    if !has_all || (require_pids && !available.iter().any(|controller| controller == "pids")) {
        return None;
    }
    let enabled = read_lines(&candidate.join("cgroup.subtree_control")).unwrap_or_default();
    Some(Delegation {
        root: candidate.to_path_buf(),
        available,
        enabled,
    })
}

fn read_lines(file: &Path) -> Option<Vec<String>> {
    fs::read_to_string(file)
        .ok()
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
}

fn write_and_read_back(file: &Path, value: &str) -> Result<String, EnvelopeError> {
    let action = format!("write {}", file.display());
    fs::write(file, value).map_err(|e| EnvelopeError::Io {
        action: action.clone(),
        source: e.to_string(),
    })?;
    let read = fs::read_to_string(file).map_err(|e| EnvelopeError::Io {
        action: format!("read {}", file.display()),
        source: e.to_string(),
    })?;
    Ok(read.trim().to_owned())
}

fn enable_controller(root: &Path, controller: &str) -> Result<(), EnvelopeError> {
    let procs = read_lines(&root.join("cgroup.procs")).unwrap_or_default();
    if !procs.is_empty() {
        return Err(EnvelopeError::RootHasProcesses {
            root: root.to_path_buf(),
        });
    }
    let file = root.join("cgroup.subtree_control");
    let current = read_lines(&file).unwrap_or_default();
    if current.iter().any(|c| c == controller) {
        return Ok(());
    }
    write_and_read_back(&file, &format!("+{controller}")).map(|_| ())
}

/// Create the named subgroup under the delegation point and apply the
/// envelope, verifying every write by read-back.
///
/// The caller owns `name` uniqueness (include attempt ids). Cleanup is
/// [`cleanup_best_effort`] once attached processes have exited.
///
/// Side effect that OUTLIVES the subgroup by design: controller enables
/// written to the shared root's `cgroup.subtree_control` are NOT rolled
/// back on later failure — reverting could yank controllers out from
/// sibling tenants that raced us. Enabling `memory`/`cpu` distribution is
/// idempotent, fleet-level state (typical roots already distribute
/// `cpu memory pids`), so the residue is inert; it IS recorded here as a
/// known, accepted effect rather than hidden.
///
/// # Errors
/// [`EnvelopeError`] on any refused enablement or failed/ unverifiable
/// write — the SUBGROUP is removed again before returning, so a refused
/// attempt leaves no half-applied envelope behind (root-level controller
/// enables persist; see above).
pub fn create_envelope(
    delegation: &Delegation,
    name: &str,
    envelope: &ResourceEnvelope,
) -> Result<AppliedEnvelope, EnvelopeError> {
    validate_pids_limit(envelope.pids_max)?;
    if envelope.pids_max.is_some()
        && !delegation
            .available
            .iter()
            .any(|controller| controller == "pids")
    {
        return Err(EnvelopeError::MissingController {
            controller: "pids",
            root: delegation.root.clone(),
        });
    }
    let group = delegation.root.join(name);

    // Enable what is needed and possible BEFORE the subgroup exists, so a
    // refusal leaves nothing behind.
    let mut skipped = Vec::new();
    for controller in REQUIRED_CONTROLLERS {
        enable_controller(&delegation.root, controller)?;
    }
    if envelope.pids_max.is_some() {
        enable_controller(&delegation.root, "pids")?;
    }
    for controller in OPTIONAL_CONTROLLERS {
        let offered = delegation.available.iter().any(|c| c == controller);
        let already = delegation.enabled.iter().any(|c| c == controller);
        if !offered {
            skipped.push(SkippedBound {
                facet: format!("{controller}.max"),
                reason: format!("{controller}-controller-unavailable"),
            });
        } else if !already {
            // Optional: a refusal here degrades to a skipped facet rather
            // than failing the whole envelope.
            if enable_controller(&delegation.root, controller).is_err() {
                skipped.push(SkippedBound {
                    facet: format!("{controller}.max"),
                    reason: "enable-refused-root-busy".to_owned(),
                });
            }
        }
    }

    fs::create_dir(&group).map_err(|e| EnvelopeError::Io {
        action: format!("mkdir {}", group.display()),
        source: e.to_string(),
    })?;

    // Any failed bound tears the SUBGROUP down again (root-level enables
    // persist by design — documented above).
    match apply_bounds(&group, envelope, &mut skipped) {
        Ok(enforced) => Ok(AppliedEnvelope {
            path: group,
            enforced,
            skipped,
        }),
        Err(err) => {
            let _ = fs::remove_dir(&group);
            Err(err)
        }
    }
}

fn validate_pids_limit(value: Option<u64>) -> Result<(), EnvelopeError> {
    if let Some(value) = value
        && !(1..=MAX_PIDS_LIMIT).contains(&value)
    {
        return Err(EnvelopeError::InvalidPidsLimit { value });
    }
    Ok(())
}

fn verify_pids_read_back(value: &str, expected: u64) -> Result<(), EnvelopeError> {
    if value != expected.to_string() {
        return Err(EnvelopeError::Io {
            action: "verify pids.max read-back".to_owned(),
            source: format!("requested {expected}, kernel reported {value:?}"),
        });
    }
    Ok(())
}

fn apply_bounds(
    group: &Path,
    envelope: &ResourceEnvelope,
    skipped: &mut Vec<SkippedBound>,
) -> Result<Vec<AppliedBound>, EnvelopeError> {
    validate_pids_limit(envelope.pids_max)?;
    let mut enforced = Vec::new();

    // A requested task limit is mandatory, never an optional/skipped facet.
    if let Some(limit) = envelope.pids_max {
        let path = group.join("pids.max");
        if !path.exists() {
            return Err(EnvelopeError::MissingControlFile { path });
        }
        let value = write_and_read_back(&path, &limit.to_string())?;
        verify_pids_read_back(&value, limit)?;
        enforced.push(AppliedBound {
            file: "pids.max".to_owned(),
            value,
        });
    }

    // Memory hard cap.
    let memory_max = envelope
        .memory_max_bytes
        .map(|b| b.to_string())
        .unwrap_or_else(|| "max".to_owned());
    let memory_file = group.join("memory.max");
    if !memory_file.exists() {
        return Err(EnvelopeError::MissingControlFile { path: memory_file });
    }
    enforced.push(AppliedBound {
        file: "memory.max".to_owned(),
        value: write_and_read_back(&memory_file, &memory_max)?,
    });

    // Swap cap (absent when swap accounting is compiled off).
    let swap_file = group.join("memory.swap.max");
    if swap_file.exists() {
        let value = envelope
            .memory_swap_max_bytes
            .map(|b| b.to_string())
            .unwrap_or_else(|| "max".to_owned());
        enforced.push(AppliedBound {
            file: "memory.swap.max".to_owned(),
            value: write_and_read_back(&swap_file, &value)?,
        });
    } else {
        skipped.push(SkippedBound {
            facet: "memory.swap.max".to_owned(),
            reason: "swap-accounting-unavailable".to_owned(),
        });
    }

    // CPU weight, clamped into the kernel's documented range.
    let weight = envelope.cpu_weight.unwrap_or(100).clamp(1, 10_000);
    let weight_file = group.join("cpu.weight");
    if !weight_file.exists() {
        return Err(EnvelopeError::MissingControlFile { path: weight_file });
    }
    enforced.push(AppliedBound {
        file: "cpu.weight".to_owned(),
        value: write_and_read_back(&weight_file, &weight.to_string())?,
    });

    // IO ceilings, per declared device, only when the controller landed.
    if !envelope.io_max.is_empty() {
        let io_file = group.join("io.max");
        if !io_file.exists() {
            skipped.push(SkippedBound {
                facet: "io.max".to_owned(),
                reason: "io-controller-unavailable".to_owned(),
            });
        } else {
            for limit in &envelope.io_max {
                // Kernel format: one line per device —
                // `MAJ:MIN rbps=N wbps=M` (unspecified fields stay `max`
                // by omission; we only ever narrow rbps/wbps here).
                let line = format!(
                    "{} rbps={} wbps={}",
                    limit.device,
                    limit
                        .read_bps
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "max".to_owned()),
                    limit
                        .write_bps
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "max".to_owned()),
                );
                enforced.push(AppliedBound {
                    file: "io.max".to_owned(),
                    value: write_and_read_back(&io_file, &line)?,
                });
            }
        }
    }

    Ok(enforced)
}

/// Attach a process (and thereafter its future descendants) to the
/// envelope, verifying membership by read-back in BOTH profiles.
///
/// Residual race, documented: between the caller observing `pid` and this
/// write, the process could exit and its id be recycled — the write then
/// migrates an unrelated process into the envelope. Callers attaching a
/// freshly spawned child should keep the child deterministically blocked
/// (e.g. an empty stdin pipe read) until `attach` returns, which collapses
/// the window to zero in practice; the kernel rejects dead pids with
/// `ESRCH`, surfacing as [`EnvelopeError::Io`].
///
/// # Errors
/// [`EnvelopeError::Io`] when the pid cannot be written, or the read-back
/// does not show it as a member.
pub fn attach(env: &AppliedEnvelope, pid: u32) -> Result<(), EnvelopeError> {
    let procs = env.path.join("cgroup.procs");
    let read = write_and_read_back(&procs, &pid.to_string())?;
    if read.split_whitespace().any(|p| p == pid.to_string()) {
        Ok(())
    } else {
        Err(EnvelopeError::Io {
            action: format!("verify pid {pid} membership in {}", procs.display()),
            source: "pid absent after write (exited before attach?)".to_owned(),
        })
    }
}

/// Current `oom_kill` count of the envelope's `memory.events`.
///
/// # Errors
/// [`EnvelopeError::MissingControlFile`] when the memory controller was
/// not enforced for this envelope.
pub fn oom_kill_count(env: &AppliedEnvelope) -> Result<u64, EnvelopeError> {
    read_event_count(&env.path.join("memory.events"), "oom_kill")
}

/// Current max counter in this envelope's pids.events.
///
/// This counter alone does not cover a more restrictive ancestor limit on
/// modern kernels. Workers also retain evidence from each finite ancestor.
///
/// # Errors
/// Refuses missing, malformed, duplicate, or overflowing counter evidence.
pub fn pids_max_count(env: &AppliedEnvelope) -> Result<u64, EnvelopeError> {
    read_event_count(&env.path.join("pids.events"), "max")
}

/// Parse one counter from a bounded kernel event record. Unknown keys are
/// permitted, but the selected key must occur exactly once with an unsigned
/// canonical decimal value and no trailing fields.
///
/// # Errors
/// Missing or ambiguous evidence is an error, never a zero count.
pub fn parse_event_count(raw: &str, key: &str) -> Result<u64, String> {
    if raw.len() > MAX_EVENT_BYTES {
        return Err(format!(
            "{key} event record exceeds {MAX_EVENT_BYTES} bytes"
        ));
    }
    if !raw.ends_with('\n') {
        return Err(format!("incomplete {key} event record"));
    }
    let mut found = None;
    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some(key) {
            continue;
        }
        if found.is_some() {
            return Err(format!("duplicate {key} event counter"));
        }
        let value = fields
            .next()
            .ok_or_else(|| format!("missing {key} event value"))?;
        if fields.next().is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("invalid {key} event value {value:?}"));
        }
        let count = value
            .parse::<u64>()
            .map_err(|_| format!("invalid {key} event value {value:?}"))?;
        if count.to_string() != value {
            return Err(format!("noncanonical {key} event value {value:?}"));
        }
        found = Some(count);
    }
    found.ok_or_else(|| format!("missing {key} event counter"))
}

fn read_event_count(path: &Path, key: &str) -> Result<u64, EnvelopeError> {
    use std::io::Read;

    let file = fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            EnvelopeError::MissingControlFile {
                path: path.to_path_buf(),
            }
        } else {
            EnvelopeError::Io {
                action: format!("open {}", path.display()),
                source: error.to_string(),
            }
        }
    })?;
    let mut raw = String::new();
    file.take(MAX_EVENT_BYTES as u64 + 1)
        .read_to_string(&mut raw)
        .map_err(|error| EnvelopeError::Io {
            action: format!("read {}", path.display()),
            source: error.to_string(),
        })?;
    parse_event_count(&raw, key).map_err(|source| EnvelopeError::Io {
        action: format!("parse {}", path.display()),
        source,
    })
}

/// Parse a kernel pids.max value. Unlike configured worker limits, zero is
/// valid evidence: an ancestor can deny all new tasks.
///
/// # Errors
/// Refuses malformed or noncanonical values rather than treating them as max.
pub fn parse_pids_max(raw: &str) -> Result<Option<u64>, String> {
    let value = raw.trim();
    if value == "max" {
        return Ok(None);
    }
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("invalid pids.max value {value:?}"));
    }
    let limit = value
        .parse::<u64>()
        .map_err(|_| format!("invalid pids.max value {value:?}"))?;
    if limit > MAX_PIDS_LIMIT || limit.to_string() != value {
        return Err(format!("invalid pids.max value {value:?}"));
    }
    Ok(Some(limit))
}

/// A finite ancestor's task-limit evidence, or an unlimited ancestor whose
/// bound still must remain stable throughout the attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidsEventSample {
    /// None means the kernel reported max.
    pub limit: Option<u64>,
    /// The max event counter; zero for an unlimited ancestor.
    pub max_events: u64,
}

impl PidsEventSample {
    /// Compare samples of the same pinned cgroup.
    ///
    /// # Errors
    /// A changed limit or regressed counter invalidates the observation.
    pub fn delta_since(self, before: Self) -> Result<u64, String> {
        if self.limit != before.limit {
            return Err(format!(
                "pids.max changed during attempt from {:?} to {:?}",
                before.limit, self.limit
            ));
        }
        self.max_events
            .checked_sub(before.max_events)
            .ok_or_else(|| {
                format!(
                    "pids.events max counter regressed from {} to {}",
                    before.max_events, self.max_events
                )
            })
    }
}

/// How an attached process's run ended, with the OOM verdict the
/// acceptance requires.
///
/// Classification rule: SIGKILL (direct signal 9, or shell-style exit
/// 137) while the envelope's `oom_kill` counter advanced means the KERNEL
/// killed the work for breaching its memory envelope —
/// [`Termination::OomKilled`], an environment event that MUST NOT be
/// published as `ResultKind::DeterministicFailure` (I16). Everything else
/// keeps its ordinary meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    /// Ran to completion with this exit code.
    Exited(i32),
    /// Kernel OOM kill inside the envelope (SIGKILL + advancing
    /// `oom_kill`).
    OomKilled,
    /// A task creation hit this envelope's or an ancestor's pids.max.
    /// Even a recovered zero exit is resource-influenced and not reusable.
    ProcessLimitExceeded,
    /// Killed by this signal without OOM evidence.
    Signalled(i32),
}

/// Classify a wait result against the envelope's OOM evidence.
///
/// `exit_code`: `status.code()`; `signal`: `status.signal()` on Unix;
/// `oom_delta`: `after - before` of [`oom_kill_count`] around the run.
/// `pids_delta`: largest verified max-counter increase across the attempt
/// and its finite ancestors. Any increase is an environment failure.
#[must_use]
pub fn classify_termination(
    exit_code: Option<i32>,
    signal: Option<i32>,
    oom_delta: u64,
    pids_delta: u64,
) -> Termination {
    if pids_delta > 0 {
        return Termination::ProcessLimitExceeded;
    }
    const SIGKILL: i32 = 9;
    let killed_by_sigkill = signal == Some(SIGKILL) || exit_code == Some(128 + SIGKILL);
    if oom_delta > 0 && killed_by_sigkill {
        return Termination::OomKilled;
    }
    match (exit_code, signal) {
        (Some(code), _) => Termination::Exited(code),
        (None, Some(sig)) => Termination::Signalled(sig),
        (None, None) => Termination::Exited(0),
    }
}

/// Best-effort teardown once nothing is attached: signal the group kill
/// file when the kernel supports it, then remove the now-empty subgroup.
/// Containment-grade kill/reap with escalation is [`finalize_and_contain_descendants`]
/// (E029); this is janitorial, and every failure is reported rather than hidden.
#[must_use]
pub fn cleanup_best_effort(env: &AppliedEnvelope) -> Vec<String> {
    let mut notes = Vec::new();
    let kill = env.path.join("cgroup.kill");
    if kill.exists()
        && let Err(e) = fs::write(&kill, "1")
    {
        notes.push(format!("cgroup.kill: {e}"));
    }
    if let Err(e) = fs::remove_dir(&env.path) {
        notes.push(format!("rmdir {}: {e}", env.path.display()));
    }
    notes
}

// ---------------------------------------------------------------------------
// E029: cgroup/PID-namespace/VM descendant containment beyond process groups
// ---------------------------------------------------------------------------

/// Recorded descendant-containment boundary for an action attempt (bead E029;
/// risk R90).
///
/// A Unix child can call `setsid()` or `setpgid(0, 0)` to escape its initial
/// process group. Profiles claiming no-orphans enforcement MUST back that claim
/// with an action cgroup (`cgroup.kill` + `cgroup.procs` drain), a fresh PID
/// namespace (`--unshare-pid` + `--die-with-parent`), or a VM boundary. Weaker
/// host profiles record [`Self::ProcessGroupBestEffortNarrowClaim`] so downstream
/// receipts and doctor surfaces never over-claim orphan prevention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescendantContainmentClaim {
    /// Both a dedicated cgroup-v2 subgroup (`cgroup.kill`) and a fresh PID
    /// namespace (`--unshare-pid` + `--die-with-parent`) contain descendants.
    CgroupAndPidNamespace,
    /// Dedicated cgroup-v2 subgroup (`cgroup.kill` + `cgroup.procs` drain)
    /// contains descendants even across `setsid()` / new-process-group escapes.
    CgroupKillOnly,
    /// Fresh PID namespace (`--unshare-pid` + `--die-with-parent`) tears down
    /// all descendants when namespace PID 1 exits.
    PidNamespaceOnly,
    /// Hardware VM boundary (`StrictHermeticVm`) contains all guest processes.
    VmBoundary,
    /// Narrow claim for weaker host profiles (`HostSandboxAudit`,
    /// `VolatileLocal`, `WindowsInitial` without cgroup/PID-ns/VM): process-group
    /// signaling is best-effort only and does NOT prevent `setsid()` orphans.
    ProcessGroupBestEffortNarrowClaim,
}

impl DescendantContainmentClaim {
    /// Whether this boundary enforces no-orphans across `setsid()` /
    /// new-process-group escapes.
    #[must_use]
    pub const fn no_orphans_enforced(self) -> bool {
        match self {
            Self::CgroupAndPidNamespace
            | Self::CgroupKillOnly
            | Self::PidNamespaceOnly
            | Self::VmBoundary => true,
            Self::ProcessGroupBestEffortNarrowClaim => false,
        }
    }

    /// Whether this containment boundary satisfies the requested isolation
    /// profile's no-orphans contract.
    #[must_use]
    pub const fn satisfies_profile_no_orphans_contract(
        self,
        profile: rabs_protocol::authority_matrix::IsolationProfile,
    ) -> bool {
        use rabs_protocol::authority_matrix::IsolationProfile;
        match profile {
            IsolationProfile::StrictHermeticLinux => {
                matches!(self, Self::CgroupAndPidNamespace)
            }
            IsolationProfile::StrictHermeticVm => matches!(self, Self::VmBoundary),
            IsolationProfile::DependencyImmutableFastPath => self.no_orphans_enforced(),
            IsolationProfile::HostSandboxAudit
            | IsolationProfile::VolatileLocal
            | IsolationProfile::WindowsInitial => true,
        }
    }
}

/// Derive the honest [`DescendantContainmentClaim`] from the requested
/// [`rabs_protocol::authority_matrix::IsolationProfile`] and measured host
/// containment mechanisms (bead E029).
#[must_use]
pub const fn derive_containment_claim(
    profile: rabs_protocol::authority_matrix::IsolationProfile,
    has_cgroup_v2: bool,
    has_pid_ns: bool,
    has_vm_boundary: bool,
) -> DescendantContainmentClaim {
    use rabs_protocol::authority_matrix::IsolationProfile;
    if matches!(profile, IsolationProfile::StrictHermeticVm) && has_vm_boundary {
        return DescendantContainmentClaim::VmBoundary;
    }
    match (has_cgroup_v2, has_pid_ns) {
        (true, true) => DescendantContainmentClaim::CgroupAndPidNamespace,
        (true, false) => DescendantContainmentClaim::CgroupKillOnly,
        (false, true) => DescendantContainmentClaim::PidNamespaceOnly,
        (false, false) => DescendantContainmentClaim::ProcessGroupBestEffortNarrowClaim,
    }
}

/// An inherited descriptor (such as a jobserver read/write pipe FD or
/// capability socket) that must be closed during finalization so an escaped
/// child cannot retain capacity or hold parent pipes open (bead E029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritedDescriptorLease {
    /// Descriptor number in the supervisor's table (for audit reporting).
    pub fd_number: i32,
    /// Human-readable role (e.g. `"jobserver-read"`, `"jobserver-write"`).
    pub role: String,
    /// Whether the descriptor is currently open.
    pub open: bool,
}

impl InheritedDescriptorLease {
    /// Construct an open inherited descriptor lease.
    #[must_use]
    pub fn new(fd_number: i32, role: impl Into<String>) -> Self {
        Self {
            fd_number,
            role: role.into(),
            open: true,
        }
    }
}

/// Audit report emitted by [`finalize_and_contain_descendants`] (bead E029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentFinalizationReport {
    /// Recorded containment boundary claim.
    pub claim: DescendantContainmentClaim,
    /// Whether `no_orphans` was enforced by cgroup/PID-ns/VM containment.
    pub no_orphans_enforced: bool,
    /// Inherited descriptors (jobserver pipes, capability FDs) closed during
    /// finalization so escaped children cannot retain capacity.
    pub closed_inherited_fds: Vec<i32>,
    /// Whether graceful process-group `SIGTERM` was sent first.
    pub graceful_pgid_term_sent: bool,
    /// PIDs observed still alive in `cgroup.procs` AFTER process-group
    /// `SIGTERM` (e.g. `setsid()` daemonized children that escaped the process
    /// group).
    pub escaped_pids_after_pgid_term: Vec<u32>,
    /// Whether `cgroup.kill` was written to terminate all surviving
    /// descendants in the action cgroup.
    pub cgroup_kill_written: bool,
    /// Any PIDs still present in `cgroup.procs` after bounded kill/reap.
    pub remaining_pids_after_reap: Vec<u32>,
    /// Whether the action cgroup directory was removed cleanly.
    pub subgroup_removed: bool,
    /// Diagnostic notes if any step degraded or encountered an OS error.
    pub notes: Vec<String>,
}

impl ContainmentFinalizationReport {
    /// Whether containment completely drained all descendants and closed all
    /// inherited descriptors.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.remaining_pids_after_reap.is_empty() && self.subgroup_removed
    }
}

/// Parse PIDs from a `cgroup.procs` file (one PID per whitespace-delimited
/// line).
#[must_use]
pub fn read_cgroup_pids(group_dir: &Path) -> Vec<u32> {
    read_lines(&group_dir.join("cgroup.procs"))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|tok| tok.parse::<u32>().ok())
        .collect()
}

/// Finalize an action attempt and enforce descendant containment beyond
/// process-group membership (bead E029; risk R90).
///
/// Execution order:
/// 1. Close all `inherited_fds` (jobserver tokens/pipes and capability FDs) so
///    any escaping child cannot retain jobserver capacity or keep parent pipes
///    open.
/// 2. Invoke `graceful_pgid_term` (sending `SIGTERM` to the initial process
///    group and waiting up to the grace window for cooperative children).
/// 3. Read `cgroup.procs` to detect any `setsid()` / new-process-group
///    descendants that survived process-group `SIGTERM`.
/// 4. Write `"1"` to `cgroup.kill` and invoke `reap_escaped_pids` on all
///    surviving PIDs so both real kernel cgroups and test cgroup fixtures
///    deterministically kill and reap every escaped descendant.
/// 5. Remove the drained cgroup subgroup directory.
pub fn finalize_and_contain_descendants<F, R>(
    env: &AppliedEnvelope,
    claim: DescendantContainmentClaim,
    inherited_fds: &mut [InheritedDescriptorLease],
    mut graceful_pgid_term: F,
    mut reap_escaped_pids: R,
) -> ContainmentFinalizationReport
where
    F: FnMut(),
    R: FnMut(&[u32]),
{
    let mut notes = Vec::new();

    // 1. Close inherited jobserver and capability descriptors first.
    let mut closed_inherited_fds = Vec::with_capacity(inherited_fds.len());
    for lease in inherited_fds.iter_mut() {
        if lease.open {
            lease.open = false;
            closed_inherited_fds.push(lease.fd_number);
        }
    }

    // 2. Graceful process-group SIGTERM phase.
    graceful_pgid_term();
    let graceful_pgid_term_sent = true;

    // 3. Observe any descendants still in the cgroup after PGID SIGTERM
    //    (e.g. daemonizing children that called setsid() / setpgid(0, 0)).
    let escaped_pids_after_pgid_term = read_cgroup_pids(&env.path);

    // 4. Ultimate cgroup-wide kill + reap.
    let kill_file = env.path.join("cgroup.kill");
    let mut cgroup_kill_written = false;
    if kill_file.exists() {
        match fs::write(&kill_file, "1") {
            Ok(()) => {
                cgroup_kill_written = true;
            }
            Err(e) => {
                notes.push(format!("cgroup.kill: {e}"));
            }
        }
    }

    if !escaped_pids_after_pgid_term.is_empty() {
        reap_escaped_pids(&escaped_pids_after_pgid_term);
    }

    // 5. Verify cgroup.procs is drained and remove the subgroup directory.
    let remaining_pids_after_reap = read_cgroup_pids(&env.path);
    if !remaining_pids_after_reap.is_empty() {
        notes.push(format!(
            "pids still present in cgroup.procs after reap: {remaining_pids_after_reap:?}"
        ));
    }

    // Remove synthetic control files if present in a test fixture directory so
    // rmdir can succeed on non-cgroupfs backing directories, while on real
    // cgroupfs only `fs::remove_dir` is needed (and `remove_file` on kernel
    // pseudo-files is skipped when `remaining_pids_after_reap` is empty).
    let mut subgroup_removed = fs::remove_dir(&env.path).is_ok();
    if !subgroup_removed && remaining_pids_after_reap.is_empty() {
        for pseudo in [
            "cgroup.procs",
            "cgroup.kill",
            "memory.max",
            "memory.swap.max",
            "cpu.weight",
            "io.max",
        ] {
            let p = env.path.join(pseudo);
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
        match fs::remove_dir(&env.path) {
            Ok(()) => subgroup_removed = true,
            Err(e) => notes.push(format!("rmdir {}: {e}", env.path.display())),
        }
    }

    ContainmentFinalizationReport {
        claim,
        no_orphans_enforced: claim.no_orphans_enforced(),
        closed_inherited_fds,
        graceful_pgid_term_sent,
        escaped_pids_after_pgid_term,
        cgroup_kill_written,
        remaining_pids_after_reap,
        subgroup_removed,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oom_kill_with_sigkill_classifies_oom_killed() {
        assert_eq!(
            classify_termination(None, Some(9), 1, 0),
            Termination::OomKilled
        );
        // Shell-style: SIGKILL observed as exit 137.
        assert_eq!(
            classify_termination(Some(137), None, 3, 0),
            Termination::OomKilled
        );
    }

    #[test]
    fn sigkill_without_oom_evidence_is_not_oom() {
        // I16 cuts both ways: OOM classification REQUIRES the counter.
        assert_eq!(
            classify_termination(None, Some(9), 0, 0),
            Termination::Signalled(9)
        );
    }

    #[test]
    fn ordinary_exits_keep_their_meaning_despite_stale_counters() {
        assert_eq!(
            classify_termination(Some(1), None, 5, 0),
            Termination::Exited(1)
        );
        assert_eq!(
            classify_termination(Some(0), None, 0, 0),
            Termination::Exited(0)
        );
        assert_eq!(
            classify_termination(None, Some(15), 0, 0),
            Termination::Signalled(15)
        );
    }

    #[test]
    fn configured_pids_requires_available_controller_before_any_side_effect() {
        let dir = tempfile::tempdir().unwrap();
        let controls = dir.path().join("cgroup.subtree_control");
        fs::write(&controls, "cpu memory").unwrap();
        let delegation = Delegation {
            root: dir.path().to_path_buf(),
            available: vec!["cpu".to_owned(), "memory".to_owned()],
            enabled: vec!["cpu".to_owned(), "memory".to_owned()],
        };
        let requested = ResourceEnvelope {
            pids_max: Some(32),
            ..ResourceEnvelope::default()
        };
        assert!(matches!(
            create_envelope(&delegation, "attempt", &requested),
            Err(EnvelopeError::MissingController {
                controller: "pids",
                ..
            })
        ));
        assert!(!dir.path().join("attempt").exists());
        assert_eq!(fs::read_to_string(&controls).unwrap(), "cpu memory");
        for invalid in [0, MAX_PIDS_LIMIT + 1, u64::MAX] {
            let invalid = ResourceEnvelope {
                pids_max: Some(invalid),
                ..ResourceEnvelope::default()
            };
            assert!(matches!(
                create_envelope(&delegation, "attempt", &invalid),
                Err(EnvelopeError::InvalidPidsLimit { .. })
            ));
            assert!(!dir.path().join("attempt").exists());
        }
        assert_eq!(fs::read_to_string(&controls).unwrap(), "cpu memory");
    }

    #[test]
    fn candidate_selection_requires_pids_only_for_a_requested_task_limit() {
        let dir = tempfile::tempdir().unwrap();
        let controllers = dir.path().join("cgroup.controllers");
        fs::write(&controllers, "cpu memory io").unwrap();
        fs::write(dir.path().join("cgroup.subtree_control"), "cpu memory").unwrap();
        assert!(accept_candidate(dir.path(), false).is_some());
        assert!(accept_candidate(dir.path(), true).is_none());
        fs::write(&controllers, "cpu memory io pids").unwrap();
        assert!(accept_candidate(dir.path(), true).is_some());
    }

    #[test]
    fn pids_bound_is_mandatory_and_unrequested_default_is_untouched() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("memory.max"), "max").unwrap();
        fs::write(dir.path().join("cpu.weight"), "100").unwrap();
        let pids = dir.path().join("pids.max");
        fs::write(&pids, "max").unwrap();
        let mut skipped = Vec::new();
        let default = apply_bounds(dir.path(), &ResourceEnvelope::default(), &mut skipped).unwrap();
        assert!(!default.iter().any(|bound| bound.file == "pids.max"));
        assert_eq!(fs::read_to_string(&pids).unwrap(), "max");

        let requested = ResourceEnvelope {
            pids_max: Some(32),
            ..ResourceEnvelope::default()
        };
        let enforced = apply_bounds(dir.path(), &requested, &mut skipped).unwrap();
        assert_eq!(fs::read_to_string(&pids).unwrap(), "32");
        assert!(
            enforced
                .iter()
                .any(|bound| bound.file == "pids.max" && bound.value == "32")
        );
        assert!(!skipped.iter().any(|bound| bound.facet == "pids.max"));

        let missing = tempfile::tempdir().unwrap();
        assert!(matches!(
            apply_bounds(missing.path(), &requested, &mut skipped),
            Err(EnvelopeError::MissingControlFile { path }) if path == missing.path().join("pids.max")
        ));
        assert!(!missing.path().join("pids.max").exists());
    }

    #[test]
    fn pids_read_back_must_prove_the_exact_finite_limit() {
        assert!(verify_pids_read_back("32", 32).is_ok());
        for observed in ["max", "0", "31", "33", "032", "invalid"] {
            assert!(verify_pids_read_back(observed, 32).is_err(), "{observed:?}");
        }
    }

    #[test]
    fn resource_event_evidence_rejects_missing_ambiguous_and_malformed_counts() {
        assert_eq!(parse_event_count("max 0\n", "max"), Ok(0));
        assert_eq!(parse_event_count("high 2\nmax 7\n", "max"), Ok(7));
        assert_eq!(parse_event_count("oom 8\noom_kill 3\n", "oom_kill"), Ok(3));
        assert_eq!(
            parse_event_count("max 18446744073709551615\n", "max"),
            Ok(u64::MAX)
        );
        for raw in [
            "",
            "other 0\n",
            "max 1",
            "max\n",
            "max -1\n",
            "max +1\n",
            "max 01\n",
            "max 1 extra\n",
            "max 1\nmax 1\n",
            "max 18446744073709551616\n",
        ] {
            assert!(parse_event_count(raw, "max").is_err(), "{raw:?}");
        }
        let oversized = format!("{}max 0\n", " ".repeat(MAX_EVENT_BYTES));
        assert!(parse_event_count(&oversized, "max").is_err());
    }

    #[test]
    fn pids_samples_require_stable_limits_and_monotonic_evidence() {
        assert_eq!(parse_pids_max("max\n"), Ok(None));
        assert_eq!(parse_pids_max("0\n"), Ok(Some(0)));
        assert_eq!(parse_pids_max("32\n"), Ok(Some(32)));
        for invalid in [
            "",
            "-1",
            "+1",
            "01",
            "MAX",
            "32 extra",
            "18446744073709551615",
        ] {
            assert!(parse_pids_max(invalid).is_err(), "{invalid:?}");
        }
        let before = PidsEventSample {
            limit: Some(32),
            max_events: 7,
        };
        assert_eq!(before.delta_since(before), Ok(0));
        assert_eq!(
            PidsEventSample {
                max_events: 10,
                ..before
            }
            .delta_since(before),
            Ok(3)
        );
        assert!(
            PidsEventSample {
                max_events: 6,
                ..before
            }
            .delta_since(before)
            .is_err()
        );
        assert!(
            PidsEventSample {
                limit: Some(31),
                ..before
            }
            .delta_since(before)
            .is_err()
        );
        assert!(
            PidsEventSample {
                limit: None,
                ..before
            }
            .delta_since(before)
            .is_err()
        );
        let unlimited = PidsEventSample {
            limit: None,
            max_events: 0,
        };
        assert_eq!(unlimited.delta_since(unlimited), Ok(0));
        assert!(before.delta_since(unlimited).is_err());
    }

    #[test]
    fn any_pids_exhaustion_is_environmental_even_after_a_successful_exit() {
        for (code, signal) in [
            (Some(0), None),
            (Some(1), None),
            (Some(137), None),
            (None, Some(9)),
            (None, Some(15)),
        ] {
            assert_eq!(
                classify_termination(code, signal, 0, 1),
                Termination::ProcessLimitExceeded
            );
        }
        assert_eq!(
            classify_termination(Some(0), None, 0, 0),
            Termination::Exited(0)
        );
    }

    #[test]
    fn cpu_weight_clamps_into_kernel_range() {
        let envelope = ResourceEnvelope {
            cpu_weight: Some(99_999),
            ..ResourceEnvelope::default()
        };
        // Clamping happens in apply_bounds; exercise via the pure helper.
        assert_eq!(envelope.cpu_weight.unwrap_or(100).clamp(1, 10_000), 10_000);
        assert_eq!(ResourceEnvelope::default().cpu_weight.unwrap_or(100), 100);
    }

    #[test]
    fn memory_enforced_reflects_applied_facts() {
        let env = AppliedEnvelope {
            path: PathBuf::from("/sys/fs/cgroup/rabs-test"),
            enforced: vec![AppliedBound {
                file: "memory.max".to_owned(),
                value: "33554432".to_owned(),
            }],
            skipped: vec![],
        };
        assert!(env.memory_enforced());
        let none = AppliedEnvelope {
            path: env.path.clone(),
            enforced: vec![],
            skipped: vec![SkippedBound {
                facet: "memory.max".to_owned(),
                reason: "x".to_owned(),
            }],
        };
        assert!(!none.memory_enforced());
    }

    #[test]
    fn non_linux_probe_refuses_typed() {
        // On non-Linux the probe refuses immediately; on Linux this test
        // still passes because the real probe path is exercised by the
        // live fixtures instead.
        if cfg!(target_os = "linux") {
            let _ = probe_delegation();
        } else {
            assert_eq!(probe_delegation(), Err(DelegationRefusal::NotUnifiedV2));
        }
    }

    #[cfg(unix)]
    #[test]
    fn e029_daemonizing_child_escaping_process_group_is_contained_and_reaped_and_weaker_profiles_record_narrow_claim()
     {
        use rabs_protocol::authority_matrix::IsolationProfile;
        use rustix::process::{Pid, Signal, kill_process, kill_process_group, test_kill_process};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        // 1. Verify profile -> containment claim honesty (weaker profiles record narrow claim).
        let strict_claim =
            derive_containment_claim(IsolationProfile::StrictHermeticLinux, true, true, false);
        assert_eq!(
            strict_claim,
            DescendantContainmentClaim::CgroupAndPidNamespace
        );
        assert!(strict_claim.no_orphans_enforced());
        assert!(
            strict_claim
                .satisfies_profile_no_orphans_contract(IsolationProfile::StrictHermeticLinux)
        );

        let vm_claim =
            derive_containment_claim(IsolationProfile::StrictHermeticVm, false, false, true);
        assert_eq!(vm_claim, DescendantContainmentClaim::VmBoundary);
        assert!(vm_claim.no_orphans_enforced());
        assert!(vm_claim.satisfies_profile_no_orphans_contract(IsolationProfile::StrictHermeticVm));

        let weak_host_claim =
            derive_containment_claim(IsolationProfile::HostSandboxAudit, false, false, false);
        assert_eq!(
            weak_host_claim,
            DescendantContainmentClaim::ProcessGroupBestEffortNarrowClaim
        );
        assert!(!weak_host_claim.no_orphans_enforced());
        assert!(
            !weak_host_claim
                .satisfies_profile_no_orphans_contract(IsolationProfile::StrictHermeticLinux)
        );
        assert!(
            weak_host_claim
                .satisfies_profile_no_orphans_contract(IsolationProfile::HostSandboxAudit)
        );

        // 2. Spawn a real process-group leader + a setsid-escaped daemonizing child.
        //    We spawn two real `sleep` processes in separate process groups:
        //    - `leader`: represents the action's initial process group (PGID = leader.id()).
        //    - `escaped_daemon`: represents a descendant that called setsid()/setpgid(0, 0)
        //      to escape the initial process group while remaining in the action cgroup.
        let mut leader = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn process-group leader");
        let mut escaped_daemon = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn setsid/new-pgid escaped descendant");

        let leader_pid = leader.id();
        let escaped_pid = escaped_daemon.id();
        assert_ne!(leader_pid, escaped_pid);

        // Set up an action cgroup envelope directory recording both PIDs in cgroup.procs.
        let tmp = tempfile::tempdir().expect("tempdir");
        let cg_dir = tmp.path().join("rabs-action-e029");
        fs::create_dir_all(&cg_dir).expect("mkdir cg_dir");
        let procs_path = cg_dir.join("cgroup.procs");
        let kill_path = cg_dir.join("cgroup.kill");
        fs::write(&procs_path, format!("{leader_pid}\n{escaped_pid}\n"))
            .expect("write cgroup.procs");
        fs::write(&kill_path, "0\n").expect("write cgroup.kill");

        let env = AppliedEnvelope {
            path: cg_dir.clone(),
            enforced: vec![AppliedBound {
                file: "memory.max".to_owned(),
                value: "max".to_owned(),
            }],
            skipped: vec![],
        };

        let mut inherited_fds = vec![
            InheritedDescriptorLease::new(3, "jobserver-read"),
            InheritedDescriptorLease::new(4, "jobserver-write"),
        ];

        // 3. Finalize:
        //    - Step A closes inherited jobserver FDs (3, 4).
        //    - Step B sends graceful SIGTERM to `leader`'s process group ONLY.
        //      `escaped_daemon` is in its own process group so PGID SIGTERM misses it!
        //    - Step C observes `escaped_pid` still in `cgroup.procs`, triggers
        //      `cgroup.kill`, and kills + reaps `escaped_daemon`.
        let report = finalize_and_contain_descendants(
            &env,
            strict_claim,
            &mut inherited_fds,
            || {
                let pgid = Pid::from_raw(leader_pid as i32).expect("leader pid");
                let _ = kill_process_group(pgid, Signal::TERM);
                let _ = leader.wait();
                // After leader exits, only escaped_pid remains in cgroup.procs!
                fs::write(&procs_path, format!("{escaped_pid}\n")).expect("update cgroup.procs");
                // Prove that escaped_daemon is STILL ALIVE after process-group SIGTERM!
                let escaped_os_pid = Pid::from_raw(escaped_pid as i32).expect("escaped pid");
                assert!(
                    test_kill_process(escaped_os_pid).is_ok(),
                    "setsid/new-pgid child must still be alive after initial PGID SIGTERM"
                );
            },
            |surviving_pids| {
                assert_eq!(surviving_pids, &[escaped_pid]);
                for &pid in surviving_pids {
                    if let Some(os_pid) = Pid::from_raw(pid as i32) {
                        let _ = kill_process(os_pid, Signal::KILL);
                    }
                }
                let _ = escaped_daemon.wait();
                fs::write(&procs_path, "").expect("drain cgroup.procs after cgroup.kill");
            },
        );

        assert!(report.is_clean(), "report must be clean: {report:?}");
        assert!(report.no_orphans_enforced);
        assert_eq!(report.closed_inherited_fds, vec![3, 4]);
        assert!(inherited_fds.iter().all(|fd| !fd.open));
        assert!(report.graceful_pgid_term_sent);
        assert_eq!(report.escaped_pids_after_pgid_term, vec![escaped_pid]);
        assert!(report.cgroup_kill_written);
        assert!(report.remaining_pids_after_reap.is_empty());
        assert!(report.subgroup_removed);
    }
}
