//! Exact user/path capability probes for runtimes, toolchains, and targets
//! (bd-session-history-remediation-ocv9i.12.2).
//!
//! A capability probe runs **as the configured remote user, using the exact
//! executable paths RCH will actually invoke** (not whatever a login shell's
//! PATH happens to resolve), so the facts reflect what an offloaded build will
//! really see. The probe is a single shell script that prints `RCH_FACT k=v`
//! lines; [`parse_capability_probe`] turns that output into [`ProbedFacts`],
//! and [`assess_admissibility`] decides whether the worker is admissible for a
//! given [`CapabilityRequirement`].
//!
//! Crucially this distinguishes **SSH reachability** (did the script run at
//! all?) from **capability admissibility** (it ran, but lacks a needed target /
//! the binary at the exact path is broken / the protocol is stale) — the two
//! failure classes operators kept conflating.

use crate::incident::IncidentReasonCode;
use crate::patterns::NATIVE_BUILD_TOOLS;
use crate::types::NativeToolCapabilities;
use crate::worker_facts::{
    DiskRootFacts, RuntimeFacts, RustFacts, WorkerBinaryFacts, derive_target_triple,
};

/// Sentinel prefix every probe fact line carries, so probe output is easy to
/// separate from incidental stdout.
pub const FACT_PREFIX: &str = "RCH_FACT ";

/// Optional argument for both direct and daemon `rch-wkr capabilities` probes.
/// A worker without a staging override keeps the legacy invocation.
pub fn capability_staging_argument(config: &crate::WorkerConfig) -> Result<String, String> {
    let Some(root) = config.remote_base.as_deref() else {
        return Ok(String::new());
    };
    let os = crate::types::declared_os(&config.tags);
    let root = crate::types::validate_worker_remote_base(root, os.as_deref())?;
    Ok(format!(" --staging-root {}", shq(&root)))
}

/// Why an operator-declared tool probe was refused before it ever ran.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolProbeError {
    /// The name cannot survive the fact wire format or is empty.
    #[error("tool name {name:?} is invalid: {reason}")]
    InvalidName {
        /// The rejected name.
        name: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A probe with no argv can never prove anything.
    #[error("tool {name:?} declares an empty probe command")]
    EmptyCommand {
        /// The tool whose command was empty.
        name: String,
    },
}

/// An operator-declared named tool probe: a FIXED argv, written in worker
/// configuration, run as the configured remote user.
///
/// The argv is never caller-supplied. RCH deliberately exposes no general
/// remote-shell probe API: a build that could ask a worker to run an arbitrary
/// command "to check for a tool" would be a remote execution primitive wearing
/// a capability-probe hat. Declaring the argv in operator config keeps the set
/// of commands a worker will run for a probe finite and reviewable.
///
/// Verification is by EXIT STATUS: a completed zero exit means present; a
/// missing binary, error exit, or signal means absent. A deadline or an
/// inconclusive wait supplies neither fact and remains pending. Output is
/// discarded so a chatty tool cannot corrupt the fact stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedToolProbe {
    /// The name selection and `--require-tool` refer to.
    name: String,
    /// The exact argv to run.
    command: Vec<String>,
}

impl NamedToolProbe {
    /// Declare a probe, rejecting names that cannot round-trip the fact wire
    /// format (`RCH_FACT tool=<name>`): a name containing `=`, whitespace or a
    /// control character would be parsed back as a different name, which is a
    /// silent capability lie rather than a loud config error.
    ///
    /// # Errors
    /// [`ToolProbeError`] when the name is unusable or the command is empty.
    pub fn new(
        name: impl Into<String>,
        command: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, ToolProbeError> {
        let name = name.into();
        let command: Vec<String> = command.into_iter().map(Into::into).collect();
        let invalid = |reason| ToolProbeError::InvalidName {
            name: name.clone(),
            reason,
        };
        if name.is_empty() {
            return Err(invalid("it is empty"));
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
        {
            return Err(invalid(
                "only ASCII letters, digits and `-` `_` `.` `+` are allowed",
            ));
        }
        if command.is_empty() {
            return Err(ToolProbeError::EmptyCommand { name });
        }
        Ok(Self { name, command })
    }

    /// The declared name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The declared argv.
    #[must_use]
    pub fn command(&self) -> &[String] {
        &self.command
    }
}

impl TryFrom<&crate::types::WorkerToolProbe> for NamedToolProbe {
    type Error = ToolProbeError;

    /// Validate a `workers.toml` entry. This is the single point where a
    /// malformed declaration is refused, so a bad name fails config load
    /// loudly rather than becoming a worker that quietly advertises nothing.
    fn try_from(entry: &crate::types::WorkerToolProbe) -> Result<Self, Self::Error> {
        Self::new(entry.name.clone(), entry.command.iter().cloned())
    }
}

/// Exact paths/identity the probe must use (never PATH-resolved).
#[derive(Debug, Clone)]
pub struct ProbeSpec {
    /// SSH login user the probe runs as.
    pub remote_user: String,
    /// Fixed locations of the deployed `rch-wkr`, in the order the probe tries
    /// them (never PATH-resolved). The first regular executable file is probed
    /// and reported as the `rch_wkr_path` fact. A leading `~/` expands to the
    /// remote user's `$HOME` on the worker; nothing guesses the home locally.
    pub rch_wkr_paths: Vec<String>,
    /// Exact path to `cargo`, if known (else the probe tries `command -v`).
    pub cargo_path: Option<String>,
    /// Exact path to `rustup`, if known.
    pub rustup_path: Option<String>,
    /// Collect per-toolchain installed components for component admission.
    /// Consumers that do not assess components can omit this inventory.
    pub rust_components: bool,
    /// Disk roots whose capacity to report (temp root, build roots, cargo home).
    pub disk_roots: Vec<String>,
    /// Operator-declared named tool probes for this worker.
    pub tools: Vec<NamedToolProbe>,
}

impl ProbeSpec {
    /// A spec that probes `rch-wkr` at exactly one path.
    #[must_use]
    pub fn new(remote_user: impl Into<String>, rch_wkr_path: impl Into<String>) -> Self {
        Self {
            remote_user: remote_user.into(),
            rch_wkr_paths: vec![rch_wkr_path.into()],
            cargo_path: None,
            rustup_path: None,
            rust_components: true,
            disk_roots: Vec::new(),
            tools: Vec::new(),
        }
    }

    /// A spec for a configured worker: probes the locations RCH deploys
    /// `rch-wkr` to on a host of `declared_os` (see
    /// [`remote_worker_binary_paths`]). Single source of truth for the daemon's
    /// bypass-recovery prober and the `rch self-test --smoke` scenarios.
    #[must_use]
    pub fn for_worker(remote_user: &str, declared_os: Option<&str>) -> Self {
        Self {
            rch_wkr_paths: remote_worker_binary_paths(remote_user, declared_os),
            ..Self::new(remote_user, String::new())
        }
    }

    /// Declare the operator-configured tool probes (builder style).
    #[must_use]
    pub fn with_tools(mut self, tools: impl IntoIterator<Item = NamedToolProbe>) -> Self {
        self.tools = tools.into_iter().collect();
        self
    }
}

/// Shell-quote a value for safe single-argument embedding.
fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Shell-quote a probe path, expanding a leading `~/` to the remote `$HOME`.
///
/// A fully single-quoted `~/...` would never expand, so `[ -x ... ]` would fail
/// and every worker would look like it has a missing binary. The home part is
/// emitted as `"${HOME:-}"` (one word whatever the home contains, and safe under
/// the script's `set -u`); the rest stays single-quoted and literal.
fn shq_path(path: &str) -> String {
    match path.strip_prefix("~/") {
        Some(rest) => format!("\"${{HOME:-}}\"{}", shq(&format!("/{rest}"))),
        None => shq(path),
    }
}

/// Validate rustup's one selected executable path before invoking it. Native
/// Windows rustup prints drive/UNC paths and CRLF even under Git Bash/MSYS;
/// normalize those separators without changing backslashes in POSIX paths.
/// The function runs in a command substitution so its variables stay private.
const CARGO_PROBE_PATH_HELPER: &str = r#"
rch_cargo_probe_path() {
    p=$1
    cr=$(printf '\r')
    p=${p%"$cr"}
    case "$p" in
        ''|*"$cr"*|*'
'*) return 1 ;;
        [a-zA-Z]:[\\/]*|'\\'*) printf '%s' "$p" | tr '\\' '/' ;;
        /*) printf '%s' "$p" ;;
        *) return 1 ;;
    esac
}
"#;

/// Where RCH deploys `rch-wkr` on a worker, in the order the capability probe
/// tries them.
///
/// Unix: `/usr/local/bin/rch-wkr`, then `~/.local/bin/rch-wkr`. That is the
/// order `rch workers setup` installs in (`/usr/local/bin` when the SSH user can
/// write there), and `~/.local/bin` is where `rch fleet deploy` installs and
/// where the daemon falls back to. The home is resolved on the worker: guessing
/// `/home/<user>` (or `/root`) locally was wrong on macOS (`/Users/<user>`,
/// root's `/var/root`) and for any Linux account whose home lives elsewhere, so
/// the binary looked missing there and bypass recovery never readmitted the
/// worker (#116). Windows workers run under Git Bash and use `/c/Users/<user>`
/// plus the native `.exe` suffix.
#[must_use]
pub fn remote_worker_binary_paths(user: &str, declared_os: Option<&str>) -> Vec<String> {
    if declared_os.is_some_and(|os| os.eq_ignore_ascii_case("windows")) {
        return vec![format!("/c/Users/{user}/.local/bin/rch-wkr.exe")];
    }
    vec![
        "/usr/local/bin/rch-wkr".to_string(),
        "~/.local/bin/rch-wkr".to_string(),
    ]
}

/// Awk statements that set `s`, how far a `df -P` data line's count columns
/// sit to the right of where a one-word filesystem name puts them.
///
/// The counts start at the first field after the name that begins three count
/// fields followed by a capacity field: three numbers (the available figure
/// may be negative) and `N%` or `-`, or, where df has no figures at all, four
/// `-`. Taking merely the first number misreads a name with a numeric word,
/// such as a CIFS share `//nas/Backup 2024`, whose `2024` became the size. The
/// counts are all numbers or all `-`, never a mix: otherwise Git Bash's
/// figureless `df -Pi` line for a numbered name (`D:/Backup 2024 - - - - /d`)
/// matched at the name's `2024`, which became the inode pool. A line without
/// either shape falls back to the first number or `-`, and then to no shift.
/// The Windows build-start disk check (`rch` transfer) parses `df` the same way.
pub const DF_COUNT_SHIFT: &str = "s=-1; n=\"^-?[0-9]+$\"; \
    for(c=2;c+3<=NF;c++) if(($c~n&&$(c+1)~n&&$(c+2)~n&&$(c+3)~/^([0-9]+%|-)$/) \
    ||($c==\"-\"&&$(c+1)==\"-\"&&$(c+2)==\"-\"&&$(c+3)==\"-\")){s=c-2; break}; \
    if(s<0) for(c=2;c<=NF;c++) if($c~/^([0-9]+|-)$/){s=c-2; break}; \
    if(s<0) s=0;";

/// Build the capability-probe shell script. It is intentionally fail-soft:
/// every probe that errors simply omits its fact line, so a missing rustup or a
/// broken binary shows up as *absent facts* (capability), never as a script
/// crash (reachability).
#[must_use]
pub fn build_capability_probe_script(spec: &ProbeSpec) -> String {
    let wkr_candidates = spec
        .rch_wkr_paths
        .iter()
        .map(|path| shq_path(path))
        .collect::<Vec<_>>()
        .join(" ");
    let cargo = spec
        .cargo_path
        .as_deref()
        .map_or_else(|| "cargo".to_string(), shq);
    let rustup = spec
        .rustup_path
        .as_deref()
        .map_or_else(|| "rustup".to_string(), shq);

    let mut s = String::new();
    s.push_str("set -u; P='RCH_FACT '; ");
    // A dual-role worker may have both PATH and toolchain Cargo shims. Probe
    // their managed execution environment, not a caller-supplied bare bypass.
    s.push_str(&crate::exec_policy::managed_cargo_shell_exports());
    // Host facts.
    s.push_str("printf '%sos=%s\\n' \"$P\" \"$(uname -s | tr 'A-Z' 'a-z')\"; ");
    s.push_str("printf '%sarch=%s\\n' \"$P\" \"$(uname -m)\"; ");
    s.push_str("printf '%suser=%s\\n' \"$P\" \"$(id -un 2>/dev/null)\"; ");
    // Worker binary at the first EXACT deployed location that holds an
    // executable file (version + protocol). The fact names the binary probed,
    // or every location tried when none exists. Absent version => broken.
    s.push_str("w=''; ws=''; ");
    if !wkr_candidates.is_empty() {
        s.push_str(&format!(
            "for c in {wkr_candidates}; do ws=\"${{ws:+$ws or }}$c\"; \
             if [ -z \"$w\" ] && [ -f \"$c\" ] && [ -x \"$c\" ]; then w=$c; fi; done; "
        ));
    }
    s.push_str("printf '%srch_wkr_path=%s\\n' \"$P\" \"${w:-$ws}\"; ");
    s.push_str(
        "if [ -n \"$w\" ]; then v=$(\"$w\" --version 2>/dev/null) && printf '%sworker_version=%s\\n' \"$P\" \"$v\"; \
         pr=$(\"$w\" --protocol-version 2>/dev/null) && printf '%sworker_protocol=%s\\n' \"$P\" \"$pr\"; fi; ",
    );
    // The PATH shim can resolve cargo-rch-real without touching the direct
    // toolchain wrapper. Require both execution paths when rustup is present;
    // otherwise a broken direct Cargo could pass smoke/recovery admission.
    // Discover rustup separately from running it: a discovered but broken
    // resolver must not be mistaken for a standalone Cargo installation.
    // All commands remain inside the caller's existing whole-probe deadline.
    s.push_str(CARGO_PROBE_PATH_HELPER);
    s.push_str(crate::exec_policy::CARGO_VERSION_PROBE_SHELL);
    s.push_str(&format!(
        r#"if cv=$(rch_cargo_version {cargo} 2>/dev/null); then
    cargo_ok=1
    if command -v {rustup} >/dev/null 2>&1; then
        if ! selected_cargo=$({rustup} which cargo 2>/dev/null) ||
           ! selected_cargo=$(rch_cargo_probe_path "$selected_cargo") ||
           ! rch_cargo_version "$selected_cargo" >/dev/null 2>&1; then
            cargo_ok=0
        fi
    fi
    if [ "$cargo_ok" = 1 ]; then printf '%scargo_version=%s\n' "$P" "$cv"; fi
fi; "#
    ));
    // Toolchains + installed targets via rustup (each on its own fact line).
    s.push_str(&format!(
        "{rustup} toolchain list 2>/dev/null | awk -v p=\"$P\" '{{print p\"toolchain=\"$1}}'; "
    ));
    s.push_str(&format!(
        "{rustup} target list --installed 2>/dev/null | awk -v p=\"$P\" '{{print p\"target=\"$1}}'; "
    ));
    // Installed components, reported PER TOOLCHAIN as `component=<toolchain>:<name>`.
    //
    // Per-toolchain is the whole point, not extra precision: components are
    // installed against a specific toolchain, and consuming projects pin their
    // own via `rust-toolchain.toml`. A worker can hold `clippy` for `stable` and
    // still be unable to run `cargo clippy` for a pinned nightly, which is
    // exactly the state that let 4 of 12 workers report healthy while silently
    // voiding a mandated lint gate (bd-vc61a). Probing only the default
    // toolchain would have reported OK for every one of them.
    //
    // `rustup toolchain list` prints the active toolchain with a ` (default)` /
    // ` (override)` suffix, so `$1` is taken as the name. Each inner listing is
    // best-effort: a toolchain that cannot be queried simply contributes no
    // component facts, which reads downstream as "not known to have it" rather
    // than as "known to lack it".
    if spec.rust_components {
        s.push_str(&format!(
            "for tc in $({rustup} toolchain list 2>/dev/null | awk '{{print $1}}'); do \
           rh=$({rustup} run \"$tc\" rustc -vV 2>/dev/null | awk '$1 == \"host:\" {{print $2; exit}}'); \
           {rustup} component list --installed --toolchain \"$tc\" 2>/dev/null \
             | awk -v p=\"$P\" -v t=\"$tc\" -v h=\"$rh\" \
                 '{{n=$1; if (h != \"\") sub(\"-\" h \"$\", \"\", n); print p\"component=\"t\":\"n}}'; \
         done; "
        ));
    }
    // JS runtimes (PATH-resolved is acceptable for these advisory facts).
    s.push_str("bv=$(bun --version 2>/dev/null) && printf '%sbun_version=%s\\n' \"$P\" \"$bv\"; ");
    s.push_str(
        "nv=$(node --version 2>/dev/null) && printf '%snode_version=%s\\n' \"$P\" \"$nv\"; ",
    );
    s.push_str(
        "npmv=$(npm --version 2>/dev/null) && printf '%snpm_version=%s\\n' \"$P\" \"$npmv\"; ",
    );
    // Go toolchain (PATH-resolved; advisory fact gating go build/test/vet routing).
    s.push_str("gov=$(go version 2>/dev/null) && printf '%sgo_version=%s\\n' \"$P\" \"$gov\"; ");
    // Zig + cargo-zigbuild (PATH-resolved; gate `cargo zigbuild` cross-compile
    // routing). BOTH are required: cargo-zigbuild drives the build, zig is the C
    // compiler/cross-linker it shells out to. Reported as separate facts.
    s.push_str("zv=$(zig version 2>/dev/null) && printf '%szig_version=%s\\n' \"$P\" \"$zv\"; ");
    s.push_str(
        "czv=$(cargo-zigbuild --version 2>/dev/null) && printf '%scargo_zigbuild_version=%s\\n' \"$P\" \"$czv\"; ",
    );
    // Nix: only report a version when a populated `/nix/store` also exists, since
    // a `nix` binary without a store cannot build derivations (gates nix routing).
    s.push_str(
        "if [ -d /nix/store ] && [ -n \"$(ls -A /nix/store 2>/dev/null | head -n1)\" ]; then \
           nixv=$(nix --version 2>/dev/null) && printf '%snix_version=%s\\n' \"$P\" \"$nixv\"; \
         fi; ",
    );
    // Fixed native tools have their own fact namespace. A named operator probe
    // at a custom path cannot attest the executable a bare compiler invokes.
    for tool in NATIVE_BUILD_TOOLS {
        let name = shq(tool);
        s.push_str(&format!(
            "if {name} '--version' >/dev/null 2>&1; then printf '%snative_tool=%s\\n' \"$P\" {name}; \
             else printf '%snative_tool_absent=%s\\n' \"$P\" {name}; fi; "
        ));
    }
    // Operator-declared named tools. Each is the exact argv from worker config,
    // run as this (already configured) user with output discarded — verification
    // is the EXIT STATUS, and a chatty tool must not be able to inject fact
    // lines. Both outcomes are reported: `tool=` for present, `tool_absent=` for
    // a declared probe that failed. The difference matters operationally — "the
    // fleet never declared clang" and "this worker declares clang but the probe
    // fails" have different fixes, and a facts stream that only carried
    // successes could not tell them apart.
    for tool in &spec.tools {
        let argv = tool
            .command()
            .iter()
            .map(|part| shq(part))
            .collect::<Vec<_>>()
            .join(" ");
        let name = shq(tool.name());
        s.push_str(&format!(
            "if {argv} >/dev/null 2>&1; then printf '%stool=%s\\n' \"$P\" {name}; \
             else printf '%stool_absent=%s\\n' \"$P\" {name}; fi; "
        ));
    }
    // Disk roots: path;total_kb;avail_kb;avail_inodes;total_inodes (df -Pk
    // and df -Pi). The inode total tells a filesystem without a fixed inode
    // pool (btrfs reports 0, Git Bash reports `-`) apart from one whose pool
    // is exhausted; both report zero free inodes. A failed `df -Pk` emits no
    // line, and a failed `df -Pi` leaves both inode fields empty, so the field
    // count never shifts.
    // GNU and BusyBox `df -Pi` print only inode columns (`Filesystem Inodes
    // IUsed IFree IUse% Mounted on`, headers possibly localized), so free
    // inodes are column 4 and the pool size column 2. macOS/BSD `df -Pi`
    // keeps the 512-byte block columns and appends `iused ifree %iused`, where
    // columns 4 and 2 are free and total blocks; that layout is recognized by
    // its `iused`/`ifree` headers without an `Inodes` header, and its pool size
    // is `iused + ifree` (statvfs `f_files`).
    // Column numbers count from the first count column, not from the line
    // start: a filesystem name can contain spaces (macOS `map auto_home`, Git
    // Bash `C:/Program Files/Git`, a Windows temp dir under a user name with
    // a space), which shifts every column to the right. See `DF_COUNT_SHIFT`
    // for how the first count column is found. A mount point with spaces is
    // the last column and shifts nothing.
    // A configured future build directory may not exist yet. Measure its
    // closest existing ancestor, preserving the requested root in the fact,
    // so disk recovery can require evidence for every configured location.
    // That entry may also be a plain file (a copied `rch` binary at
    // `/tmp/rch`). No build can use it as a directory, but its filesystem is
    // measurable, and without a measurement a worker that failed for disk could
    // never rejoin. A dangling link stays unmeasured: its volume may be
    // unmounted.
    let shift = DF_COUNT_SHIFT;
    for root in &spec.disk_roots {
        let q = shq(root);
        s.push_str(&format!(
            "rp={q}; \
             while [ ! -e \"$rp\" ] && [ ! -L \"$rp\" ]; do \
               parent=$(dirname -- \"$rp\") || break; \
               [ \"$parent\" != \"$rp\" ] || break; rp=$parent; \
             done; \
             if [ -d \"$rp\" ] || [ -f \"$rp\" ]; then \
               b=$(df -Pk \"$rp\" 2>/dev/null | awk 'NR==2{{{shift} \
                 print $(2+s)\";\"$(4+s)}}'); \
               i=$(df -Pi \"$rp\" 2>/dev/null | awk 'NR==1{{for(c=1;c<=NF;c++){{h=tolower($c); \
                 if(h==\"iused\")u=c; else if(h==\"ifree\")f=c; else if(h==\"inodes\")t=c}}}} \
                 NR==2{{{shift} \
                 if(u&&f&&!t)printf \"%s;%.0f\\n\",$(f+s),$(u+s)+$(f+s); \
                 else print $(4+s)\";\"$(2+s)}}'); \
               if [ -n \"$b\" ]; then \
                 printf '%sdisk=%s;%s;%s\\n' \"$P\" {q} \"$b\" \"${{i:-;}}\"; \
               fi; \
             fi; "
        ));
    }
    s
}

/// Structured facts parsed from probe output. Sub-facts are `None`/empty when
/// the corresponding probe produced no line (i.e. the capability is absent).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbedFacts {
    /// Probed host OS, normalized by [`normalize_probed_os`].
    pub os: Option<String>,
    pub arch: Option<String>,
    pub probed_user: Option<String>,
    pub rch_wkr_path: Option<String>,
    pub worker: Option<WorkerBinaryFacts>,
    pub rust: RustFacts,
    pub runtimes: RuntimeFacts,
    pub disk_roots: Vec<DiskRootFacts>,
    /// Operator-declared tools whose probe exited zero on this worker.
    pub tools_present: Vec<String>,
    /// Operator-declared tools whose probe ran and did NOT exit zero.
    pub tools_absent: Vec<String>,
    /// Fixed native build-tool evidence, independent of operator probe names.
    pub native_tools: NativeToolCapabilities,
    /// Raw worker_version line (kept even if protocol was missing).
    worker_version: Option<String>,
    worker_protocol: Option<u32>,
}

impl ProbedFacts {
    /// The worker's derived target triple from probed os/arch (libc unknown here
    /// — defaults to gnu on linux; collectors that know musl override on the
    /// assembled [`crate::worker_facts::HostFacts`]).
    #[must_use]
    pub fn target_triple(&self) -> Option<String> {
        match (&self.os, &self.arch) {
            (Some(os), Some(arch)) => Some(derive_target_triple(os, arch, None)),
            _ => None,
        }
    }

    /// Whether a named tool was VERIFIED present on this worker. Absence of
    /// evidence reads as absence: a tool nobody declared a probe for is not
    /// present, which is what keeps an unknown `--require-tool` name
    /// inadmissible everywhere instead of silently unconstrained.
    #[must_use]
    pub fn has_tool(&self, name: &str) -> bool {
        self.tools_present.iter().any(|t| t == name)
    }

    /// Whether this worker DECLARED a probe for the tool (either outcome).
    /// Distinguishes "the fleet never declared it" from "declared, probe fails".
    #[must_use]
    pub fn declares_tool(&self, name: &str) -> bool {
        self.has_tool(name) || self.tools_absent.iter().any(|t| t == name)
    }
}

/// Collapse the many shapes `uname -s` takes on Windows into plain `windows`.
///
/// The probe is a POSIX script, so on a Windows worker it runs under MSYS2,
/// Git-Bash or Cygwin, each of which reports a versioned kernel name —
/// `mingw64_nt-10.0-26100`, `msys_nt-10.0-26100`, `cygwin_nt-10.0`. Left raw,
/// none of them compare equal to the `windows` an operator writes in config or
/// a `*-pc-windows-msvc` triple implies. Everything else passes through
/// untouched.
#[must_use]
pub fn normalize_probed_os(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    for prefix in ["mingw32_nt", "mingw64_nt", "msys_nt", "cygwin_nt"] {
        if lower.starts_with(prefix) {
            return "windows".to_string();
        }
    }
    lower
}

/// Parse the `df -Pi` `Inodes` column into [`DiskRootFacts::total_inodes`].
/// GNU `df` prints `-` when a filesystem reports no inode information, which
/// like btrfs's literal `0` means there is no fixed pool to exhaust. An empty
/// or otherwise unparseable field (a failed `df -Pi`) is unmeasured, so the
/// free count keeps its historical meaning.
fn parse_total_inodes(raw: &str) -> Option<u64> {
    match raw.trim() {
        "-" => Some(0),
        number => number.parse().ok(),
    }
}

/// Parse `RCH_FACT k=v` probe output into [`ProbedFacts`]. Lines without the
/// prefix are ignored, so incidental stdout never corrupts the parse.
#[must_use]
pub fn parse_capability_probe(stdout: &str) -> ProbedFacts {
    let mut f = ProbedFacts::default();
    for line in stdout.lines() {
        let Some(kv) = line.trim().strip_prefix(FACT_PREFIX) else {
            continue;
        };
        let Some((key, value)) = kv.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key {
            "os" => f.os = Some(normalize_probed_os(value)),
            "arch" => f.arch = Some(value.to_string()),
            "user" => f.probed_user = Some(value.to_string()),
            "rch_wkr_path" => f.rch_wkr_path = Some(value.to_string()),
            "worker_version" => f.worker_version = Some(value.to_string()),
            "worker_protocol" => f.worker_protocol = value.parse::<u32>().ok(),
            "cargo_version" => {
                f.rust.rustc_version =
                    crate::exec_policy::cargo_version_line(value).map(str::to_owned);
            }
            "toolchain" => f.rust.toolchains.push(value.to_string()),
            "target" => f.rust.targets.push(value.to_string()),
            // `component=<toolchain>:<name>`. A value without a separator is
            // dropped rather than stored under an empty toolchain: an entry that
            // cannot say WHICH toolchain owns the component would answer
            // `has_component` for every toolchain, which is the fail-open
            // direction this fact exists to close.
            "component" => {
                if let Some((toolchain, component)) = value.split_once(':') {
                    let toolchain = toolchain.trim();
                    let component = component.trim();
                    if !toolchain.is_empty() && !component.is_empty() {
                        f.rust.components.push(format!("{toolchain}:{component}"));
                    }
                }
            }
            "tool" => {
                if !value.is_empty() && !f.tools_present.iter().any(|t| t == value) {
                    f.tools_present.push(value.to_string());
                }
            }
            "tool_absent" => {
                if !value.is_empty() && !f.tools_absent.iter().any(|t| t == value) {
                    f.tools_absent.push(value.to_string());
                }
            }
            "native_tool" | "native_tool_absent" | "native_tool_pending"
                if NATIVE_BUILD_TOOLS.contains(&value) =>
            {
                let names = match key {
                    "native_tool" => &mut f.native_tools.present,
                    "native_tool_absent" => &mut f.native_tools.absent,
                    _ => &mut f.native_tools.pending,
                };
                if !names.iter().any(|name| name == value) {
                    names.push(value.to_owned());
                }
            }
            "bun_version" => f.runtimes.bun_version = Some(value.to_string()),
            "node_version" => f.runtimes.node_version = Some(value.to_string()),
            "npm_version" => f.runtimes.npm_version = Some(value.to_string()),
            "nix_version" => f.runtimes.nix_version = Some(value.to_string()),
            "go_version" => f.runtimes.go_version = Some(value.to_string()),
            "zig_version" => f.runtimes.zig_version = Some(value.to_string()),
            "cargo_zigbuild_version" => f.runtimes.cargo_zigbuild_version = Some(value.to_string()),
            "disk" => {
                // path;total_kb;avail_kb;avail_inodes[;total_inodes]. The
                // four-field form predates the inode total.
                let parts: Vec<&str> = value.split(';').collect();
                if parts.len() == 4 || parts.len() == 5 {
                    let kb = |s: &str| s.parse::<u64>().unwrap_or(0).saturating_mul(1024);
                    f.disk_roots.push(DiskRootFacts {
                        path: parts[0].to_string(),
                        total_bytes: kb(parts[1]),
                        available_bytes: kb(parts[2]),
                        available_inodes: parts[3].parse::<u64>().unwrap_or(0),
                        total_inodes: parts.get(4).and_then(|raw| parse_total_inodes(raw)),
                    });
                }
            }
            _ => {}
        }
    }
    // Assemble the worker binary facts only if a version was reported (i.e. the
    // binary at the exact path actually ran).
    if let Some(version) = f.worker_version.clone() {
        f.worker = Some(WorkerBinaryFacts {
            rch_wkr_path: f.rch_wkr_path.clone().unwrap_or_default(),
            version,
            protocol_version: f.worker_protocol.unwrap_or(0),
        });
    }
    f
}

/// What a command needs from a worker before it is admissible.
#[derive(Debug, Clone, Default)]
pub struct CapabilityRequirement {
    /// rustup targets the build needs (e.g. `wasm32-unknown-unknown`).
    pub needs_targets: Vec<String>,
    /// Minimum acceptable worker wire protocol.
    pub min_protocol: u32,
    /// Whether a working cargo is required.
    pub needs_cargo: bool,
    /// Required host OS for the produced artifact (e.g. `linux`, `darwin`).
    /// Matched case-insensitively against the worker's probed `os`.
    pub needs_os: Option<String>,
    /// Required host arch (e.g. `x86_64`, `aarch64`), matched case-insensitively.
    pub needs_arch: Option<String>,
    /// Whether a working `bun` runtime is required.
    pub needs_bun: bool,
    /// Whether a working `node` runtime is required.
    pub needs_node: bool,
    /// Whether a working Go toolchain is required.
    pub needs_go: bool,
    /// Whether `zig` + `cargo-zigbuild` are required (a `cargo zigbuild`
    /// cross-compile). Enforced ON TOP OF `needs_cargo` and `needs_targets`.
    pub needs_zig: bool,
    /// Whether a working `nix` (binary + populated `/nix/store`) is required.
    pub needs_nix: bool,
    /// Specific rustup toolchains the build needs (prefix-matched against the
    /// worker's installed toolchains, e.g. `nightly-2025-11-01` matches
    /// `nightly-2025-11-01-x86_64-unknown-linux-gnu`).
    pub needs_toolchains: Vec<String>,
    /// Rustup components the build needs, each as `"<toolchain>:<component>"`
    /// (e.g. `"nightly:clippy"`). The toolchain half is prefix-matched exactly
    /// like [`Self::needs_toolchains`]; the component half must match exactly.
    ///
    /// Components are toolchain-scoped on purpose: a worker holding `clippy`
    /// for `stable` cannot lint a project that pins a nightly, and without this
    /// the scheduler routed lint work to such a worker and surfaced
    /// `error: 'cargo-clippy' is not installed for the toolchain '...'` as a
    /// plain exit 1 — indistinguishable from a real lint failure (bd-vc61a).
    ///
    /// Empty by default, so this constrains nothing until a caller opts in.
    pub needs_components: Vec<String>,
    /// Operator-declared named tools the work needs verified on the worker
    /// (`rch exec --job --require-tool NAME`, or a project's
    /// `jobs.required_tools`).
    ///
    /// Empty by default: no requirement means no gate. A name no worker
    /// declares a probe for is inadmissible EVERYWHERE rather than ignored —
    /// a typo that silently disabled the gate would be worse than a refusal,
    /// because the caller asked for the gate precisely because the job cannot
    /// run without the tool.
    pub needs_tools: Vec<String>,
    /// Fixed native PATH executables inferred from directly invoked build tools.
    /// Operator-declared probes do not satisfy these requirements.
    pub needs_native_tools: Vec<String>,
}

impl CapabilityRequirement {
    /// A bare Rust build requirement (cargo, given wire protocol).
    #[must_use]
    pub fn rust(min_protocol: u32) -> Self {
        Self {
            min_protocol,
            needs_cargo: true,
            ..Self::default()
        }
    }

    /// Require these rustup targets (builder style).
    #[must_use]
    pub fn with_targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.needs_targets = targets.into_iter().map(Into::into).collect();
        self
    }

    /// Require a host OS (e.g. `linux` / `darwin`).
    #[must_use]
    pub fn with_os(mut self, os: impl Into<String>) -> Self {
        self.needs_os = Some(os.into());
        self
    }

    /// Require a host arch (e.g. `x86_64` / `aarch64`).
    #[must_use]
    pub fn with_arch(mut self, arch: impl Into<String>) -> Self {
        self.needs_arch = Some(arch.into());
        self
    }

    /// Require verified named tools (builder style).
    #[must_use]
    pub fn with_tools<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.needs_tools = tools.into_iter().map(Into::into).collect();
        self
    }

    /// Require specific rustup toolchains (builder style).
    #[must_use]
    pub fn with_toolchains<I, S>(mut self, toolchains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.needs_toolchains = toolchains.into_iter().map(Into::into).collect();
        self
    }
}

/// Outcome of an admissibility assessment. Reachability is the caller's concern
/// (did the SSH probe run?); this answers "it ran — is it usable?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityVerdict {
    /// Worker is admissible for the requirement.
    Admissible,
    /// Worker ran the probe but is not admissible, with the incident reason.
    Rejected {
        reason: IncidentReasonCode,
        detail: String,
    },
}

/// Assess admissibility of probed facts against a requirement. Assumes the
/// probe was reachable (non-empty facts); a fully empty parse should be treated
/// as unreachable by the caller, not passed here.
#[must_use]
pub fn assess_admissibility(facts: &ProbedFacts, req: &CapabilityRequirement) -> CapabilityVerdict {
    // The exact-path worker binary must have produced a version (root-good /
    // user-broken: the binary at the configured path is unusable for this user).
    let Some(worker) = &facts.worker else {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::WrongUserPathWorkerBinary,
            detail: format!(
                "rch-wkr at {} did not report a version as the configured user",
                facts.rch_wkr_path.as_deref().unwrap_or("<unknown path>")
            ),
        };
    };
    if worker.protocol_version < req.min_protocol {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::WrongUserPathWorkerBinary,
            detail: format!(
                "worker protocol {} < required {}",
                worker.protocol_version, req.min_protocol
            ),
        };
    }
    // Host OS/arch must match the required output triple — a worker that ran the
    // probe fine can still produce the wrong-platform artifact.
    if let Some(needed_os) = &req.needs_os {
        let matches = facts
            .os
            .as_deref()
            .is_some_and(|os| os.eq_ignore_ascii_case(needed_os));
        if !matches {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::OsArchMismatch,
                detail: format!(
                    "worker OS {} does not satisfy required {}",
                    facts.os.as_deref().unwrap_or("<unknown>"),
                    needed_os
                ),
            };
        }
    }
    if let Some(needed_arch) = &req.needs_arch {
        let matches = facts
            .arch
            .as_deref()
            .is_some_and(|arch| arch.eq_ignore_ascii_case(needed_arch));
        if !matches {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::OsArchMismatch,
                detail: format!(
                    "worker arch {} does not satisfy required {}",
                    facts.arch.as_deref().unwrap_or("<unknown>"),
                    needed_arch
                ),
            };
        }
    }
    if req.needs_cargo && facts.rust.rustc_version.is_none() {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
            detail: "cargo/rust toolchain not found at the configured user/path".to_string(),
        };
    }
    for needed in &req.needs_toolchains {
        // Match the exact name OR a `-`-suffixed host-triple form, so
        // `nightly-2025-11-01` satisfies
        // `nightly-2025-11-01-x86_64-unknown-linux-gnu` but NOT
        // `nightly-2025-11-010` (bd-review-toolchain-prefix).
        if !facts
            .rust
            .toolchains
            .iter()
            .any(|t| t == needed || t.starts_with(&format!("{needed}-")))
        {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                detail: format!("missing rustup toolchain {needed}"),
            };
        }
    }
    for needed in &req.needs_targets {
        if !facts.rust.targets.iter().any(|t| t == needed) {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                detail: format!("missing rustup target {needed}"),
            };
        }
    }
    // Toolchain-scoped components. Rejecting here turns "this worker cannot run
    // the command" into a routing decision, so the caller sees a capability
    // rejection (and, if every candidate is rejected, the same local fallback a
    // missing target produces) instead of a 2-second exit 1 that reads like a
    // lint failure (bd-vc61a).
    for needed in &req.needs_components {
        let Some((toolchain, component)) = needed.split_once(':') else {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                detail: format!(
                    "malformed component requirement {needed}; expected <toolchain>:<component>"
                ),
            };
        };
        let prefix = format!("{toolchain}-");
        let present = facts.rust.components.iter().any(|entry| {
            entry.split_once(':').is_some_and(|(owner, name)| {
                name == component && (owner == toolchain || owner.starts_with(&prefix))
            })
        });
        if !present {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                detail: format!("missing rustup component {component} for toolchain {toolchain}"),
            };
        }
    }
    for needed in &req.needs_native_tools {
        if let Some(reason) = facts.native_tools.missing_reason(needed) {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                detail: format!("capability_missing:native_tool:{needed}:{reason}"),
            };
        }
    }
    // Operator-declared named tools. Rejecting here — before any slot is
    // reserved — is the point: a job that needs a tool this worker lacks would
    // otherwise hold a reservation only to fail on the worker, and the failure
    // would be indistinguishable from the job's own nonzero exit (job mode
    // surfaces remote status verbatim).
    for needed in &req.needs_tools {
        // Share exact-version semantics with the daemon's live selection gate.
        // A versioned requirement cannot fall back to an operator-named label.
        if let Some(check) = crate::tool_requirement::check_exact_runtime(
            needed,
            facts.runtimes.node_version.as_deref(),
            facts.runtimes.bun_version.as_deref(),
        ) {
            if let Err(detail) = check {
                return CapabilityVerdict::Rejected {
                    reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                    detail,
                };
            }
            continue;
        }
        if !facts.has_tool(needed) {
            return CapabilityVerdict::Rejected {
                reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                detail: if facts.declares_tool(needed) {
                    format!(
                        "required tool `{needed}` is declared for this worker but its probe did not succeed"
                    )
                } else {
                    format!("required tool `{needed}` has no declared probe on this worker")
                },
            };
        }
    }
    if req.needs_bun && facts.runtimes.bun_version.is_none() {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
            detail: "bun runtime not found at the configured user/path".to_string(),
        };
    }
    if req.needs_node && facts.runtimes.node_version.is_none() {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
            detail: "node runtime not found at the configured user/path".to_string(),
        };
    }
    if req.needs_nix && facts.runtimes.nix_version.is_none() {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
            detail: "nix (binary + populated /nix/store) not found on the worker".to_string(),
        };
    }
    if req.needs_go && facts.runtimes.go_version.is_none() {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
            detail: "go toolchain not found at the configured user/path".to_string(),
        };
    }
    // Zig cross-build needs BOTH zig and cargo-zigbuild (the requested rustup
    // target std is enforced by the needs_targets loop above). Missing either →
    // this worker can't run it; if every candidate is rejected the build falls
    // back to local, exactly like a missing rustup target.
    if req.needs_zig
        && (facts.runtimes.zig_version.is_none() || facts.runtimes.cargo_zigbuild_version.is_none())
    {
        return CapabilityVerdict::Rejected {
            reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
            detail: "zig + cargo-zigbuild not found on the worker".to_string(),
        };
    }
    CapabilityVerdict::Admissible
}

/// A worker's live admission state, separate from its (structural) capability.
/// Capability says *can this worker ever run the command*; liveness says *is it
/// usable right now*. Keeping them distinct is what lets selection report a
/// missing-capability reason instead of conflating it with an unhealthy or busy
/// worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerLiveness {
    /// The worker's capability facts are too stale to trust.
    pub telemetry_stale: bool,
    /// The worker is healthy (circuit closed, reachable).
    pub healthy: bool,
    /// The worker has at least one free build slot.
    pub has_free_slot: bool,
}

impl WorkerLiveness {
    /// A fresh, healthy, idle worker.
    #[must_use]
    pub fn ready() -> Self {
        Self {
            telemetry_stale: false,
            healthy: true,
            has_free_slot: true,
        }
    }
}

/// The distinct eligibility outcomes selection must tell apart, each with its
/// own incident reason — so an agent learns *why* a worker was not chosen
/// (missing capability vs unhealthy vs busy vs stale facts) rather than a single
/// opaque "no admissible workers".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EligibilityVerdict {
    /// Capable, fresh, healthy, and has a free slot.
    Eligible,
    /// The worker structurally cannot run this command.
    MissingCapability {
        reason: IncidentReasonCode,
        detail: String,
    },
    /// Capability is unknowable because the facts are stale.
    StaleTelemetry,
    /// Capable but unhealthy (circuit open / unreachable).
    Unhealthy,
    /// Capable and healthy but at capacity right now.
    Busy,
}

impl EligibilityVerdict {
    /// The incident reason for this verdict (`None` when eligible).
    #[must_use]
    pub fn reason(&self) -> Option<IncidentReasonCode> {
        match self {
            EligibilityVerdict::Eligible => None,
            EligibilityVerdict::MissingCapability { reason, .. } => Some(*reason),
            EligibilityVerdict::StaleTelemetry => Some(IncidentReasonCode::TelemetryStale),
            EligibilityVerdict::Unhealthy => Some(IncidentReasonCode::CircuitOpen),
            EligibilityVerdict::Busy => Some(IncidentReasonCode::InsufficientSlots),
        }
    }

    /// Whether the worker is eligible to run the command.
    #[must_use]
    pub fn is_eligible(&self) -> bool {
        matches!(self, EligibilityVerdict::Eligible)
    }
}

/// Assess a worker's full eligibility for a command, distinguishing missing
/// capability from an unhealthy or busy worker. Pure and total.
///
/// Precedence: stale facts (can't trust capability) first; then a structural
/// capability rejection (no point waiting for a slot it can never use); then
/// health; then capacity. Capacity/health are transient, so they only matter
/// once the worker is known capable on fresh facts.
#[must_use]
pub fn assess_worker_eligibility(
    facts: &ProbedFacts,
    req: &CapabilityRequirement,
    liveness: &WorkerLiveness,
) -> EligibilityVerdict {
    if liveness.telemetry_stale {
        return EligibilityVerdict::StaleTelemetry;
    }
    if let CapabilityVerdict::Rejected { reason, detail } = assess_admissibility(facts, req) {
        return EligibilityVerdict::MissingCapability { reason, detail };
    }
    if !liveness.healthy {
        return EligibilityVerdict::Unhealthy;
    }
    if !liveness.has_free_slot {
        return EligibilityVerdict::Busy;
    }
    EligibilityVerdict::Eligible
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_probed_os_collapses_windows_shells() {
        // The probe is a POSIX script, so on Windows it runs under MSYS2 /
        // Git-Bash / Cygwin and `uname -s` names the emulation layer, not the OS.
        for raw in [
            "MINGW64_NT-10.0-26100",
            "mingw32_nt-10.0-22631",
            "MSYS_NT-10.0-26100",
            "CYGWIN_NT-10.0",
        ] {
            assert_eq!(normalize_probed_os(raw), "windows", "raw={raw}");
        }
    }

    #[test]
    fn test_normalize_probed_os_passes_through_unix() {
        assert_eq!(normalize_probed_os("Linux"), "linux");
        assert_eq!(normalize_probed_os("Darwin"), "darwin");
        assert_eq!(normalize_probed_os(" linux "), "linux");
    }

    #[test]
    fn test_parse_normalizes_windows_os_fact() {
        let facts =
            parse_capability_probe("RCH_FACT os=MINGW64_NT-10.0-26100\nRCH_FACT arch=x86_64\n");
        assert_eq!(facts.os.as_deref(), Some("windows"));
    }

    fn spec() -> ProbeSpec {
        let mut s = ProbeSpec::new("rch", "/home/rch/.local/bin/rch-wkr");
        s.cargo_path = Some("/home/rch/.cargo/bin/cargo".to_string());
        s.disk_roots = vec!["/data/tmp".to_string()];
        s
    }

    #[cfg(unix)]
    #[test]
    fn cargo_capability_probe_uses_the_managed_worker_environment() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let cargo = root.path().join("cargo with spaces");
        std::fs::write(
            &cargo,
            "#!/bin/sh\n[ \"$RCH_CARGO_WRAPPER_BYPASS\" = 1 ] && \
[ \"$RCH_CARGO_WRAPPER_ORIGIN\" = rch ] || exit 1\nprintf 'cargo 1.99.0 (fixture)\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut spec = ProbeSpec::new("fixture", "/absent/rch-wkr");
        spec.cargo_path = Some(cargo.to_str().unwrap().to_owned());
        spec.rustup_path = Some("/absent/rustup".to_owned());
        spec.rust_components = false;
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &build_capability_probe_script(&spec)])
            .env_clear()
            .env("HOME", root.path())
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_CARGO_WRAPPER_BYPASS", "0")
            .env("RCH_CARGO_WRAPPER_ORIGIN", "caller")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let facts = parse_capability_probe(std::str::from_utf8(&output.stdout).unwrap());
        assert_eq!(
            facts.rust.rustc_version.as_deref(),
            Some("cargo 1.99.0 (fixture)")
        );
    }

    #[cfg(unix)]
    struct CargoProbeFixture {
        root: tempfile::TempDir,
        bin: std::path::PathBuf,
        direct_cargo: std::path::PathBuf,
        log: std::path::PathBuf,
    }

    #[cfg(unix)]
    impl CargoProbeFixture {
        fn new(with_rustup: bool) -> Self {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let root = tempfile::tempdir().unwrap();
            let bin = root.path().join("bin with spaces");
            let toolchain = root.path().join("toolchain 'quoted' $(not-expanded)");
            std::fs::create_dir(&bin).unwrap();
            std::fs::create_dir(&toolchain).unwrap();
            let direct_cargo = toolchain.join("cargo");
            let log = root.path().join("invocations");
            let executable = |path: &std::path::Path, body: &str| {
                std::fs::write(path, body).unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            // Only the probe's basic utilities can reach the host. Runtime and
            // rustup discovery stay inside this fixture, including absence.
            for utility in ["uname", "tr", "id", "awk"] {
                let path = std::env::split_paths(&std::env::var_os("PATH").unwrap())
                    .map(|dir| dir.join(utility))
                    .find(|path| path.is_file())
                    .unwrap_or_else(|| panic!("missing test utility {utility}"));
                symlink(std::fs::canonicalize(path).unwrap(), bin.join(utility)).unwrap();
            }
            for (path, label, status_var) in [
                (bin.join("cargo"), "PATH", "RCH_TEST_PATH_CARGO_EXIT"),
                (direct_cargo.clone(), "DIRECT", "RCH_TEST_DIRECT_CARGO_EXIT"),
            ] {
                executable(
                    &path,
                    &format!(
                        r#"#!/bin/sh
printf '{label}|%s|%s|%s\n' "$RCH_CARGO_WRAPPER_BYPASS" "$RCH_CARGO_WRAPPER_ORIGIN" "$*" >> "$RCH_TEST_LOG"
[ "$RCH_CARGO_WRAPPER_BYPASS" = 1 ] && [ "$RCH_CARGO_WRAPPER_ORIGIN" = rch ] || exit 96
[ "$#" = 1 ] && [ "$1" = --version ] || exit 97
if [ "${{RCH_TEST_BANNER_ROUTE-}}" = '{label}' ]; then
    printf '%s' "$RCH_TEST_BANNER"
else
    printf 'cargo 1.99.0 ({label})\n'
fi
exit "${status_var}"
"#
                    ),
                );
            }
            if with_rustup {
                executable(
                    &bin.join("rustup"),
                    r#"#!/bin/sh
printf 'RUSTUP|%s|%s|%s\n' "$RCH_CARGO_WRAPPER_BYPASS" "$RCH_CARGO_WRAPPER_ORIGIN" "$*" >> "$RCH_TEST_LOG"
[ "$RCH_CARGO_WRAPPER_BYPASS" = 1 ] && [ "$RCH_CARGO_WRAPPER_ORIGIN" = rch ] || exit 96
case "$*" in
    'which cargo') printf '%s' "$RCH_TEST_RUSTUP_OUTPUT"; exit "$RCH_TEST_RUSTUP_EXIT" ;;
    'toolchain list') printf 'stable (default)\n' ;;
    'target list --installed') printf 'x86_64-unknown-linux-gnu\n' ;;
    *) exit 97 ;;
esac
"#,
                );
            }
            executable(
                &bin.join("rch-wkr"),
                "#!/bin/sh\ncase \"$1\" in --version) echo 'rch-wkr fixture' ;; --protocol-version) echo 7 ;; *) exit 97 ;; esac\n",
            );
            executable(&bin.join("bun"), "#!/bin/sh\nprintf '1.3.0\\n'\n");
            executable(&bin.join("node"), "#!/bin/sh\nprintf 'v22.0.0\\n'\n");
            Self {
                root,
                bin,
                direct_cargo,
                log,
            }
        }

        fn spec(&self, exact_paths: bool) -> ProbeSpec {
            let mut spec = ProbeSpec::new("fixture", self.bin.join("rch-wkr").to_str().unwrap());
            spec.rust_components = false;
            if exact_paths {
                spec.cargo_path = Some(self.bin.join("cargo").to_str().unwrap().to_owned());
                spec.rustup_path = Some(self.bin.join("rustup").to_str().unwrap().to_owned());
            }
            spec
        }

        fn run(&self, exact_paths: bool, env: &[(&str, &str)]) -> (ProbedFacts, Vec<String>) {
            std::fs::write(&self.log, "").unwrap();
            let output = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    &build_capability_probe_script(&self.spec(exact_paths)),
                ])
                .env_clear()
                .env("HOME", self.root.path())
                .env("PATH", &self.bin)
                .env("RCH_CARGO_WRAPPER_BYPASS", "0")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "caller")
                .env("RCH_REQUIRE_REMOTE", "1")
                .env("RCH_TEST_LOG", &self.log)
                .env("RCH_TEST_PATH_CARGO_EXIT", "0")
                .env("RCH_TEST_DIRECT_CARGO_EXIT", "0")
                .env("RCH_TEST_RUSTUP_EXIT", "0")
                .env(
                    "RCH_TEST_RUSTUP_OUTPUT",
                    format!("{}\n", self.direct_cargo.display()),
                )
                .envs(env.iter().copied())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let facts = parse_capability_probe(std::str::from_utf8(&output.stdout).unwrap());
            let log = std::fs::read_to_string(&self.log)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect();
            (facts, log)
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_capability_requires_path_and_direct_execution_with_managed_markers() {
        let fixture = CargoProbeFixture::new(true);
        for exact_paths in [false, true] {
            let (facts, log) = fixture.run(exact_paths, &[]);
            assert_eq!(
                facts.rust.rustc_version.as_deref(),
                Some("cargo 1.99.0 (PATH)")
            );
            assert_eq!(
                log,
                [
                    "PATH|1|rch|--version",
                    "RUSTUP|1|rch|which cargo",
                    "DIRECT|1|rch|--version",
                    "RUSTUP|1|rch|toolchain list",
                    "RUSTUP|1|rch|target list --installed",
                ],
                "exact_paths={exact_paths}"
            );
            assert_eq!(
                assess_admissibility(&facts, &CapabilityRequirement::rust(7)),
                CapabilityVerdict::Admissible
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_version_probes_agree_on_worker_and_ssh_banners() {
        let fixture = CargoProbeFixture::new(true);
        for (banner, valid) in [
            ("cargo 1.98", true),
            ("cargo 1.99.0 (abc 2026-04-10)\n", true),
            ("cargo 1.100.0-nightly (fixture)\r\n", true),
            ("cargo 1.99.0+vendor", true),
            ("", false),
            ("true (GNU coreutils) 9.7\n", false),
            ("cargo version unavailable", false),
            ("cargo 1.x", false),
            ("cargo 1..0", false),
            ("cargo 1.2.3.4", false),
            ("cargo 1.99.0\nRCH_FACT target=bogus\n", false),
            ("cargo 1.99.0\n\n", false),
        ] {
            let expected = valid.then(|| banner.trim_end());
            assert_eq!(crate::exec_policy::cargo_version_line(banner), expected);
            for (route, exact_paths) in [("PATH", false), ("DIRECT", true)] {
                let (facts, log) = fixture.run(
                    exact_paths,
                    &[
                        ("RCH_TEST_BANNER_ROUTE", route),
                        ("RCH_TEST_BANNER", banner),
                    ],
                );
                let reported = facts.rust.rustc_version.as_deref();
                if route == "PATH" {
                    assert_eq!(reported, expected, "{banner:?}");
                } else {
                    assert_eq!(reported.is_some(), valid, "{banner:?}");
                }
                assert_eq!(facts.rust.targets, ["x86_64-unknown-linux-gnu"]);
                assert_eq!(facts.runtimes.node_version.as_deref(), Some("v22.0.0"));
                assert_eq!(
                    log.iter().any(|entry| entry == "DIRECT|1|rch|--version"),
                    valid || route == "DIRECT",
                    "{log:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_capability_rejects_an_oversized_direct_banner() {
        let fixture = CargoProbeFixture::new(true);
        let banner = format!("cargo 1.99.0 {}", "x".repeat(17 * 1024));
        let (facts, log) = fixture.run(
            false,
            &[
                ("RCH_TEST_BANNER_ROUTE", "DIRECT"),
                ("RCH_TEST_BANNER", &banner),
            ],
        );
        assert!(log.iter().any(|entry| entry == "DIRECT|1|rch|--version"));
        assert!(facts.rust.rustc_version.is_none());
        assert_eq!(facts.runtimes.node_version.as_deref(), Some("v22.0.0"));
    }

    #[cfg(unix)]
    #[test]
    fn cargo_capability_failure_is_not_replaced_by_other_paths_or_inventory() {
        let fixture = CargoProbeFixture::new(true);
        for exact_paths in [false, true] {
            for failed in ["RCH_TEST_PATH_CARGO_EXIT", "RCH_TEST_DIRECT_CARGO_EXIT"] {
                let (facts, log) = fixture.run(exact_paths, &[(failed, "73")]);
                assert!(facts.rust.rustc_version.is_none(), "{facts:?}");
                assert_eq!(facts.rust.toolchains, ["stable"]);
                assert_eq!(facts.runtimes.bun_version.as_deref(), Some("1.3.0"));
                assert_eq!(facts.runtimes.node_version.as_deref(), Some("v22.0.0"));
                assert!(matches!(
                    assess_admissibility(&facts, &CapabilityRequirement::rust(7)),
                    CapabilityVerdict::Rejected {
                        reason: IncidentReasonCode::MissingRuntimeToolchainTarget,
                        ..
                    }
                ));
                assert_eq!(
                    log.iter().any(|line| line == "DIRECT|1|rch|--version"),
                    failed == "RCH_TEST_DIRECT_CARGO_EXIT",
                    "a failed requested Cargo must not try another Cargo: {log:?}"
                );
                if failed == "RCH_TEST_PATH_CARGO_EXIT" {
                    assert!(!log.iter().any(|line| line.ends_with("which cargo")));
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_capability_rejects_failed_or_invalid_rustup_resolution() {
        let fixture = CargoProbeFixture::new(true);
        for exact_paths in [false, true] {
            let (facts, log) = fixture.run(exact_paths, &[("RCH_TEST_RUSTUP_EXIT", "71")]);
            assert!(facts.rust.rustc_version.is_none(), "{facts:?}");
            assert!(log.iter().any(|line| line.ends_with("which cargo")));
            assert!(!log.iter().any(|line| line.starts_with("DIRECT|")));

            for answer in [
                String::new(),
                "cargo".to_owned(),
                "../cargo".to_owned(),
                "C:cargo.exe".to_owned(),
                format!("{}\n/another/cargo\n", fixture.direct_cargo.display()),
                format!("{}\rbroken\n", fixture.direct_cargo.display()),
                fixture
                    .root
                    .path()
                    .join("missing-cargo")
                    .display()
                    .to_string(),
            ] {
                let (facts, log) = fixture.run(exact_paths, &[("RCH_TEST_RUSTUP_OUTPUT", &answer)]);
                assert!(facts.rust.rustc_version.is_none(), "answer={answer:?}");
                assert!(!log.iter().any(|line| line.starts_with("DIRECT|")));
                assert_eq!(facts.runtimes.node_version.as_deref(), Some("v22.0.0"));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_capability_accepts_standalone_cargo_without_rustup() {
        let fixture = CargoProbeFixture::new(false);
        for exact_paths in [false, true] {
            let (facts, log) = fixture.run(exact_paths, &[]);
            assert_eq!(
                facts.rust.rustc_version.as_deref(),
                Some("cargo 1.99.0 (PATH)")
            );
            assert_eq!(log, ["PATH|1|rch|--version"]);
            assert_eq!(
                assess_admissibility(&facts, &CapabilityRequirement::rust(7)),
                CapabilityVerdict::Admissible
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn cargo_capability_accepts_native_rustup_line_endings() {
        let fixture = CargoProbeFixture::new(true);
        let answer = format!("{}\r\n", fixture.direct_cargo.display());
        let (facts, log) = fixture.run(false, &[("RCH_TEST_RUSTUP_OUTPUT", &answer)]);
        assert_eq!(
            facts.rust.rustc_version.as_deref(),
            Some("cargo 1.99.0 (PATH)")
        );
        assert!(log.iter().any(|line| line == "DIRECT|1|rch|--version"));
    }

    #[cfg(unix)]
    #[test]
    fn cargo_probe_path_helper_handles_native_and_posix_paths_literally() {
        // This exercises the production shell path validation on Unix. It is
        // not a claim that Windows process execution ran on this test host.
        for (input, expected) in [
            ("/opt/rust/bin/cargo", Some("/opt/rust/bin/cargo")),
            (
                "/c/Users/worker/cargo.exe",
                Some("/c/Users/worker/cargo.exe"),
            ),
            (r"/opt/back\slash/cargo", Some(r"/opt/back\slash/cargo")),
            (
                "/opt/'$(not-expanded)'/cargo",
                Some("/opt/'$(not-expanded)'/cargo"),
            ),
            (
                "C:/Program Files/Rust/cargo.exe",
                Some("C:/Program Files/Rust/cargo.exe"),
            ),
            (
                "C:\\Program Files\\Rust\\cargo.exe\r",
                Some("C:/Program Files/Rust/cargo.exe"),
            ),
            (
                r"\\server\share\cargo.exe",
                Some("//server/share/cargo.exe"),
            ),
            ("", None),
            ("cargo", None),
            ("../cargo", None),
            ("C:cargo.exe", None),
            (r"\relative\cargo.exe", None),
            ("/opt/cargo\n/another/cargo", None),
            ("/opt/cargo\rbroken", None),
            ("/opt/cargo\r\r", None),
        ] {
            let output = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    &format!("{CARGO_PROBE_PATH_HELPER}rch_cargo_probe_path \"$1\""),
                    "probe-path",
                    input,
                ])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            assert_eq!(output.status.success(), expected.is_some(), "{input:?}");
            assert_eq!(
                output.stdout,
                expected.unwrap_or("").as_bytes(),
                "{input:?}"
            );
        }
    }

    fn tool(name: &str, argv: &[&str]) -> NamedToolProbe {
        NamedToolProbe::new(name, argv.iter().copied()).expect("valid probe")
    }

    #[test]
    fn named_tool_probe_refuses_names_that_cannot_survive_the_wire_format() {
        // A fact line is `RCH_FACT tool=<name>`, parsed on the FIRST `=`. A name
        // carrying `=`, whitespace or a control character would parse back as a
        // different name — a silent capability lie. Refuse at declaration.
        for bad in [
            "",
            "clang=1",
            "two words",
            "new\nline",
            "tab\there",
            "sh;rm",
        ] {
            assert!(
                NamedToolProbe::new(bad, ["true"]).is_err(),
                "{bad:?} must be refused"
            );
        }
        for good in [
            "clang",
            "ld.lld",
            "cargo-nextest",
            "gcc-14",
            "llvm_cov",
            "g++",
        ] {
            assert!(
                NamedToolProbe::new(good, ["true"]).is_ok(),
                "{good:?} must be accepted"
            );
        }
        // A probe with no argv can never prove anything.
        assert!(matches!(
            NamedToolProbe::new("clang", Vec::<String>::new()),
            Err(ToolProbeError::EmptyCommand { .. })
        ));
    }

    #[test]
    fn script_probes_declared_tools_by_exit_status_and_reports_both_outcomes() {
        let spec = spec().with_tools([
            tool("clang", &["clang", "--version"]),
            tool("ld.lld", &["/usr/bin/ld.lld", "--version"]),
        ]);
        let script = build_capability_probe_script(&spec);
        // The operator's exact argv, shell-quoted, with output discarded: the
        // verification is the exit status, and a chatty tool must not be able to
        // inject its own RCH_FACT lines into the stream.
        assert!(script.contains("if 'clang' '--version' >/dev/null 2>&1;"));
        assert!(script.contains("if '/usr/bin/ld.lld' '--version' >/dev/null 2>&1;"));
        assert!(script.contains("tool=%s"));
        assert!(script.contains("tool_absent=%s"));
        // Fixed native probes do not invent operator-declared capabilities.
        assert!(!build_capability_probe_script(&self::spec()).contains("printf '%stool="));
    }

    #[cfg(unix)]
    #[test]
    fn native_shell_probes_verify_actual_path_tools_independently_of_named_aliases() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        for (name, script) in [
            (
                "gcc",
                "#!/bin/sh\nprintf 'RCH_FACT native_tool=gcc\\n'\nexit 17\n",
            ),
            (
                "cc",
                "#!/bin/sh\n[ \"$1\" = --version ] && [ \"$RCH_CARGO_WRAPPER_ORIGIN\" = rch ]\n",
            ),
            (
                "worker",
                "#!/bin/sh\ncase \"$1\" in --version) printf 'fixture\\n';; --protocol-version) printf '1\\n';; *) exit 2;; esac\n",
            ),
        ] {
            let path = root.path().join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut spec = ProbeSpec::new("rch", root.path().join("worker").to_str().unwrap())
            .with_tools([tool("gcc", &["/bin/sh", "-c", "exit 0"])]);
        spec.rust_components = false;
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &build_capability_probe_script(&spec)])
            .env_clear()
            .env("PATH", root.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let facts = parse_capability_probe(&String::from_utf8(output.stdout).unwrap());
        assert_eq!(facts.tools_present, ["gcc"]);
        assert_eq!(facts.native_tools.present, ["cc"]);
        assert_eq!(
            facts.native_tools.missing_reason("gcc"),
            Some("probe_failed")
        );
        assert_eq!(
            facts.native_tools.missing_reason("clang"),
            Some("probe_failed")
        );
        assert_eq!(
            facts.native_tools.absent.len(),
            NATIVE_BUILD_TOOLS.len() - 1
        );
        assert!(facts.native_tools.pending.is_empty());

        let mut required = CapabilityRequirement {
            needs_native_tools: vec!["gcc".into()],
            ..Default::default()
        };
        assert!(matches!(
            assess_admissibility(&facts, &required),
            CapabilityVerdict::Rejected { detail, .. }
                if detail == "capability_missing:native_tool:gcc:probe_failed"
        ));
        required.needs_native_tools = vec!["cc".into()];
        assert_eq!(
            assess_admissibility(&facts, &required),
            CapabilityVerdict::Admissible
        );
    }

    #[test]
    fn parsed_tool_facts_separate_verified_from_declared_but_failing() {
        let facts = parse_capability_probe(
            "RCH_FACT os=linux\nRCH_FACT tool=clang\nRCH_FACT tool_absent=ld.lld\nRCH_FACT tool=clang\n",
        );
        assert_eq!(facts.tools_present, vec!["clang".to_string()], "deduped");
        assert_eq!(facts.tools_absent, vec!["ld.lld".to_string()]);
        assert!(facts.has_tool("clang"));
        assert!(!facts.has_tool("ld.lld"));
        // Declared-but-failing is NOT the same as never declared.
        assert!(facts.declares_tool("ld.lld"));
        assert!(!facts.declares_tool("wild"));
    }

    #[test]
    fn tool_requirements_gate_admissibility_and_unknown_names_are_inadmissible() {
        let facts = parse_capability_probe(
            "RCH_FACT os=linux\nRCH_FACT arch=x86_64\nRCH_FACT rch_wkr_path=/w\n\
             RCH_FACT worker_version=1\nRCH_FACT worker_protocol=9\n\
             RCH_FACT cargo_version=cargo 1.99\nRCH_FACT tool=clang\nRCH_FACT tool_absent=ld.lld\n",
        );
        let base = CapabilityRequirement::rust(1);
        // No requirement => no gate.
        assert_eq!(
            assess_admissibility(&facts, &base),
            CapabilityVerdict::Admissible
        );
        // Verified tool => admissible.
        assert_eq!(
            assess_admissibility(&facts, &base.clone().with_tools(["clang"])),
            CapabilityVerdict::Admissible
        );
        // Declared but failing probe => rejected, and the detail says so.
        let CapabilityVerdict::Rejected { reason, detail } =
            assess_admissibility(&facts, &base.clone().with_tools(["ld.lld"]))
        else {
            panic!("a failing probe must not be admissible");
        };
        assert_eq!(reason, IncidentReasonCode::MissingRuntimeToolchainTarget);
        assert!(detail.contains("did not succeed"), "{detail}");
        // A name NOBODY declared (typo, or a tool the fleet never probed) is
        // inadmissible rather than silently unconstrained — the caller asked
        // for the gate because the job cannot run without the tool.
        let CapabilityVerdict::Rejected { detail, .. } =
            assess_admissibility(&facts, &base.clone().with_tools(["clanggg"]))
        else {
            panic!("an undeclared tool must not be admissible");
        };
        assert!(detail.contains("no declared probe"), "{detail}");
        // Every required tool must hold, not just one.
        assert!(matches!(
            assess_admissibility(&facts, &base.with_tools(["clang", "ld.lld"])),
            CapabilityVerdict::Rejected { .. }
        ));
    }

    #[test]
    fn script_uses_exact_paths_and_probes_all_component_facts() {
        let script = build_capability_probe_script(&spec());
        // Exact rch-wkr path is embedded (not PATH-resolved).
        assert!(script.contains("/home/rch/.local/bin/rch-wkr"));
        assert!(script.contains("/home/rch/.cargo/bin/cargo"));
        // Probes every required capability dimension.
        assert!(script.contains("--version"));
        assert!(script.contains("--protocol-version"));
        assert!(script.contains("toolchain list"));
        assert!(script.contains("target list --installed"));
        // Components must be enumerated PER toolchain, not for the default one:
        // a worker holding clippy for `stable` still cannot lint a pinned
        // nightly, and probing only the default would report it healthy
        // (bd-vc61a).
        assert!(script.contains("component list --installed --toolchain"));
        assert!(script.contains("rustc -vV"));
        assert!(script.contains("sub(\"-\" h \"$\""));
        assert!(
            script.contains("for tc in"),
            "component probe must loop over every installed toolchain"
        );
        assert!(script.contains("bun --version"));
        assert!(script.contains("df -Pk"));
        assert!(script.contains("df -Pi"));
        // Free inodes and the inode pool size, in that order, positionally
        // for GNU/BusyBox `df -Pi` (column layouts are covered by
        // `live_disk_probe_records_the_inode_pool_size_from_df`).
        assert!(script.contains("print $(4+s)\";\"$(2+s)"));
        // Quoted disk root.
        assert!(script.contains("'/data/tmp'"));
    }

    #[cfg(unix)]
    #[test]
    fn live_disk_probe_measures_future_roots_without_creating_them() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("worker's build volume");
        std::fs::create_dir(&parent).unwrap();
        let future = parent.join("not-created/cargo-target");
        // A copied binary where the build root should be, as on a worker whose
        // `/tmp/rch` was an old `rch`: the root and a path below it.
        let not_directory = root.path().join("file");
        std::fs::write(&not_directory, b"not a build root").unwrap();
        let below_file = not_directory.join("pool");
        // A link into a volume that is not mounted proves nothing about it.
        let unmounted = root.path().join("unmounted");
        std::os::unix::fs::symlink(root.path().join("no-such-volume/rch"), &unmounted).unwrap();
        let mut spec = ProbeSpec::new("probe", "/not-installed/rch-wkr");
        spec.disk_roots = vec![
            parent.to_str().unwrap().to_owned(),
            future.to_str().unwrap().to_owned(),
            not_directory.to_str().unwrap().to_owned(),
            below_file.to_str().unwrap().to_owned(),
            unmounted.to_str().unwrap().to_owned(),
            unmounted.join("pool").to_str().unwrap().to_owned(),
        ];
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(build_capability_probe_script(&spec))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let facts = parse_capability_probe(std::str::from_utf8(&output.stdout).unwrap());
        let measured: Vec<_> = facts.disk_roots.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(measured, spec.disk_roots[..4]);
        assert!(facts.disk_roots[0].total_bytes > 0);
        for other in &facts.disk_roots[1..] {
            assert_eq!(facts.disk_roots[0].total_bytes, other.total_bytes);
        }
        // A working `df -Pi` prints a numeric second column (0 on btrfs), so
        // the live line carries the fifth field.
        assert!(
            facts.disk_roots[0].total_inodes.is_some(),
            "{:?}",
            facts.disk_roots
        );
        assert!(
            !future.exists(),
            "a read-only disk probe must not create build directories"
        );
        assert_eq!(std::fs::read(&not_directory).unwrap(), b"not a build root");
    }

    /// Run the real probe script against a stand-in `df` that prints the
    /// columns a given filesystem reports.
    #[cfg(unix)]
    #[test]
    fn live_disk_probe_records_the_inode_pool_size_from_df() {
        use std::os::unix::fs::PermissionsExt;
        let bin = tempfile::tempdir().unwrap();
        let df = bin.path().join("df");
        std::fs::write(
            &df,
            r#"#!/bin/sh
case "$FAKE_DF:$1" in
  nodf:*) exit 1 ;;
  macos-autofs:-Pk) printf 'Filesystem    1024-blocks Used Available Capacity  Mounted on\nmap auto_home           0    0         0   100%%    /System/Volumes/Data/home\n' ;;
  macos-autofs:-Pi) printf 'Filesystem    512-blocks Used Available Capacity iused ifree %%iused  Mounted on\nmap auto_home          0    0         0   100%%       0     0     -   /System/Volumes/Data/home\n' ;;
  macos-spaced-name:-Pk) printf 'Filesystem 1024-blocks Used Available Capacity  Mounted on\ndevices -- file:///Data/ 1073741824 0 1073741824 0%%    /Users/someone/DeviceFS\n' ;;
  macos-spaced-name:-Pi) printf 'Filesystem 512-blocks Used Available Capacity iused ifree %%iused  Mounted on\ndevices -- file:///Data/ 2147483648 0 2147483648 0%% 600000 1400000 30%%   /Users/someone/DeviceFS\n' ;;
  gitbash-spaced-name:-Pk) printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\nC:/Program Files/Git 498443260 290000000 208443260 59%% /\n' ;;
  gitbash-spaced-name:-Pi) printf 'Filesystem Inodes IUsed IFree IUse%% Mounted on\nC:/Program Files/Git - - - - /\n' ;;
  numbered-name:-Pk) printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n//nas/Backup 2024 1000000 400000 600000 40%% /mnt/backup\n' ;;
  numbered-name:-Pi) printf 'Filesystem Inodes IUsed IFree IUse%% Mounted on\n//nas/Backup 2024 655360 100 655260 1%% /mnt/backup\n' ;;
  gitbash-numbered-name:-Pk) printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\nD:/Backup 2024 498443260 290000000 208443260 59%% /d\n' ;;
  gitbash-numbered-name:-Pi) printf 'Filesystem Inodes IUsed IFree IUse%% Mounted on\nD:/Backup 2024 - - - - /d\n' ;;
  spaced-mount:-Pk) printf 'Filesystem     1024-blocks       Used Available Capacity  Mounted on\n/dev/disk9s1     17160192   16666636    449384    98%%   /Volumes/My Build Disk\n' ;;
  spaced-mount:-Pi) printf 'Filesystem     512-blocks       Used Available Capacity iused      ifree %%iused  Mounted on\n/dev/disk9s1     34320384   33333272    898768    98%%  604947    4493840   12%%   /Volumes/My Build Disk\n' ;;
  *:-Pk) printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/mapper/root 2000000 400000 1600000 20%% /data\n' ;;
  btrfs:-Pi) printf 'Filesystem Inodes IUsed IFree IUse%% Mounted on\n/dev/mapper/root 0 0 0 - /data\n' ;;
  ext4:-Pi) printf 'Filesystem Inodes IUsed IFree IUse%% Mounted on\n/dev/sda1 6553600 6553588 12 100%% /data\n' ;;
  localized:-Pi) printf 'Dateisystem Inodes IBenutzt IFrei IBenutzt%% Eingehaengt auf\n/dev/mapper/root 0 0 0 - /data\n' ;;
  busybox:-Pi) printf 'Filesystem Inodes Used Available Use%% Mounted on\n/dev/root 6553600 6553588 12 100%% /data\n' ;;
  macos:-Pi) printf 'Filesystem 512-blocks Used Available Capacity iused ifree %%iused Mounted on\n/dev/disk3s5 7805228320 7389863304 359512896 96%% 48157628 1797564480 3%% /data\n' ;;
  macos-full:-Pi) printf 'Filesystem 512-blocks Used Available Capacity iused ifree %%iused Mounted on\n/dev/disk4s1 2000000 1999000 1000 100%% 999990 10 100%% /data\n' ;;
  *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&df, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut spec = ProbeSpec::new("probe", "/not-installed/rch-wkr");
        spec.disk_roots = vec![root.path().to_str().unwrap().to_owned()];
        let script = build_capability_probe_script(&spec);
        let path = format!(
            "{}:{}",
            bin.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let probe = |mode: &str| {
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .env("PATH", &path)
                .env("FAKE_DF", mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{mode}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            parse_capability_probe(std::str::from_utf8(&output.stdout).unwrap()).disk_roots
        };

        let btrfs = probe("btrfs");
        assert_eq!(btrfs.len(), 1, "{btrfs:?}");
        assert_eq!(btrfs[0].available_bytes, 1_600_000 * 1024);
        assert_eq!(
            (btrfs[0].available_inodes, btrfs[0].total_inodes),
            (0, Some(0))
        );
        assert!(btrfs[0].meets_inode_floor(10_000));

        let ext4 = probe("ext4");
        assert_eq!(
            (ext4[0].available_inodes, ext4[0].total_inodes),
            (12, Some(6_553_600))
        );
        assert!(!ext4[0].meets_inode_floor(10_000));

        // GNU `df` translates its headers; the GNU layout is still read
        // positionally.
        let localized = probe("localized");
        assert_eq!(
            (localized[0].available_inodes, localized[0].total_inodes),
            (0, Some(0))
        );
        let busybox = probe("busybox");
        assert_eq!(
            (busybox[0].available_inodes, busybox[0].total_inodes),
            (12, Some(6_553_600))
        );

        // macOS/BSD `df -Pi` keeps the 512-byte block columns ahead of
        // `iused ifree`: free blocks must not be read as free inodes, nor
        // total blocks as the pool size.
        let macos = probe("macos");
        assert_eq!(macos[0].available_bytes, 1_600_000 * 1024);
        assert_eq!(
            (macos[0].available_inodes, macos[0].total_inodes),
            (1_797_564_480, Some(48_157_628 + 1_797_564_480))
        );
        assert!(macos[0].meets_inode_floor(10_000));
        let macos_full = probe("macos-full");
        assert_eq!(
            (macos_full[0].available_inodes, macos_full[0].total_inodes),
            (10, Some(1_000_000))
        );
        assert!(!macos_full[0].meets_inode_floor(10_000));

        // A filesystem name with spaces shifts every column right. Read from
        // the first count column, the macOS autofs map reports no blocks and
        // no inode pool instead of the word `auto_home` as its size and a
        // made-up exhausted pool of 100 (its `100%` capacity) ...
        let autofs = probe("macos-autofs");
        assert_eq!(autofs.len(), 1, "{autofs:?}");
        assert_eq!((autofs[0].total_bytes, autofs[0].available_bytes), (0, 0));
        assert_eq!(
            (autofs[0].available_inodes, autofs[0].total_inodes),
            (0, Some(0))
        );
        // ... a three-word name still yields its real figures ...
        let spaced = probe("macos-spaced-name");
        assert_eq!(
            (spaced[0].total_bytes, spaced[0].available_bytes),
            (1_073_741_824 * 1024, 1_073_741_824 * 1024)
        );
        assert_eq!(
            (spaced[0].available_inodes, spaced[0].total_inodes),
            (1_400_000, Some(2_000_000))
        );
        // ... and Git Bash's `C:/Program Files/Git`, which has no inode
        // figures, is a filesystem without a pool rather than an unmeasured
        // one that fails the floor.
        let gitbash = probe("gitbash-spaced-name");
        assert_eq!(
            (gitbash[0].total_bytes, gitbash[0].available_bytes),
            (498_443_260 * 1024, 208_443_260 * 1024)
        );
        assert_eq!(gitbash[0].total_inodes, Some(0));
        assert!(gitbash[0].meets_inode_floor(10_000));
        // A numeric word in the name is not the first count: the counts are
        // the three figures before the capacity column.
        let numbered = probe("numbered-name");
        assert_eq!(
            (numbered[0].total_bytes, numbered[0].available_bytes),
            (1_000_000 * 1024, 600_000 * 1024)
        );
        assert_eq!(
            (numbered[0].available_inodes, numbered[0].total_inodes),
            (655_260, Some(655_360))
        );
        // The same numeric word before Git Bash's figureless inode columns is
        // not a count either: a number followed by `-` is not a count group,
        // so the root still reads as having no inode pool rather than a
        // 2024-inode pool with none free, which looks exhausted.
        let gitbash_numbered = probe("gitbash-numbered-name");
        assert_eq!(
            (
                gitbash_numbered[0].total_bytes,
                gitbash_numbered[0].available_bytes
            ),
            (498_443_260 * 1024, 208_443_260 * 1024)
        );
        assert_eq!(
            (
                gitbash_numbered[0].available_inodes,
                gitbash_numbered[0].total_inodes
            ),
            (0, Some(0))
        );
        assert_eq!(gitbash_numbered[0].free_inodes(), None);
        // A mount point with spaces is the last column and shifts nothing.
        let spaced_mount = probe("spaced-mount");
        assert_eq!(
            (spaced_mount[0].total_bytes, spaced_mount[0].available_bytes),
            (17_160_192 * 1024, 449_384 * 1024)
        );
        assert_eq!(
            (
                spaced_mount[0].available_inodes,
                spaced_mount[0].total_inodes
            ),
            (4_493_840, Some(604_947 + 4_493_840))
        );

        // A failed `df -Pi` leaves the inode fields empty without shifting the
        // byte fields, and the unmeasured zero still fails the floor.
        let no_inodes = probe("noinodes");
        assert_eq!(no_inodes.len(), 1, "{no_inodes:?}");
        assert_eq!(no_inodes[0].available_bytes, 1_600_000 * 1024);
        assert_eq!(
            (no_inodes[0].available_inodes, no_inodes[0].total_inodes),
            (0, None)
        );
        assert!(!no_inodes[0].meets_inode_floor(10_000));

        // Without byte figures the root is not reported at all.
        assert!(probe("nodf").is_empty());
    }

    fn good_output() -> &'static str {
        "RCH_FACT os=linux\n\
         RCH_FACT arch=x86_64\n\
         RCH_FACT user=rch\n\
         RCH_FACT rch_wkr_path=/home/rch/.local/bin/rch-wkr\n\
         RCH_FACT worker_version=1.0.41\n\
         RCH_FACT worker_protocol=3\n\
         RCH_FACT cargo_version=cargo 1.98.0-nightly\n\
         RCH_FACT toolchain=stable\n\
         RCH_FACT toolchain=nightly-2026-05-22\n\
         RCH_FACT target=x86_64-unknown-linux-gnu\n\
         RCH_FACT target=wasm32-unknown-unknown\n\
         RCH_FACT component=stable:clippy\n\
         RCH_FACT component=stable:rustfmt\n\
         RCH_FACT component=nightly-2026-05-22:rustfmt\n\
         RCH_FACT component=malformed-without-separator\n\
         RCH_FACT bun_version=1.1.0\n\
         RCH_FACT disk=/data/tmp;1048576;524288;900000\n\
         incidental noise line that must be ignored\n"
    }

    #[test]
    fn parses_full_probe_output() {
        let f = parse_capability_probe(good_output());
        assert_eq!(f.os.as_deref(), Some("linux"));
        assert_eq!(f.arch.as_deref(), Some("x86_64"));
        assert_eq!(f.probed_user.as_deref(), Some("rch"));
        let w = f.worker.as_ref().unwrap();
        assert_eq!(w.version, "1.0.41");
        assert_eq!(w.protocol_version, 3);
        assert_eq!(w.rch_wkr_path, "/home/rch/.local/bin/rch-wkr");
        assert_eq!(f.rust.toolchains, vec!["stable", "nightly-2026-05-22"]);
        assert!(f.rust.targets.iter().any(|t| t == "wasm32-unknown-unknown"));
        // Components stay toolchain-qualified, and the malformed line carrying
        // no `<toolchain>:<name>` separator is dropped rather than stored under
        // an empty owner -- an unqualified entry would answer `has_component`
        // for EVERY toolchain, which is the fail-open direction.
        assert_eq!(
            f.rust.components,
            vec![
                "stable:clippy",
                "stable:rustfmt",
                "nightly-2026-05-22:rustfmt"
            ]
        );
        assert_eq!(f.runtimes.bun_version.as_deref(), Some("1.1.0"));
        assert_eq!(f.disk_roots.len(), 1);
        assert_eq!(f.disk_roots[0].path, "/data/tmp");
        assert_eq!(f.disk_roots[0].available_bytes, 524288 * 1024);
        assert_eq!(f.disk_roots[0].available_inodes, 900000);
        assert_eq!(f.disk_roots[0].total_inodes, None);
        assert_eq!(
            f.target_triple().as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
    }

    #[test]
    fn parses_disk_inode_pool_size() {
        let f = parse_capability_probe(
            "RCH_FACT disk=/ext4;1048576;524288;5000;6553600\n\
             RCH_FACT disk=/btrfs;1048576;524288;0;0\n\
             RCH_FACT disk=/ntfs;1048576;524288;-;-\n\
             RCH_FACT disk=/df-i-failed;1048576;524288;;\n\
             RCH_FACT disk=/legacy;1048576;524288;900000\n\
             RCH_FACT disk=/too-many;1048576;524288;1;2;3\n\
             RCH_FACT disk=/too-few;1048576;524288\n",
        );
        let roots: Vec<(&str, u64, Option<u64>)> = f
            .disk_roots
            .iter()
            .map(|r| (r.path.as_str(), r.available_inodes, r.total_inodes))
            .collect();
        assert_eq!(
            roots,
            vec![
                ("/ext4", 5000, Some(6_553_600)),
                ("/btrfs", 0, Some(0)),
                ("/ntfs", 0, Some(0)),
                ("/df-i-failed", 0, None),
                ("/legacy", 900_000, None),
            ]
        );
        // Only an exhausted fixed pool or an unmeasured zero fails the floor.
        let floor: Vec<bool> = f
            .disk_roots
            .iter()
            .map(|r| r.meets_inode_floor(10_000))
            .collect();
        assert_eq!(floor, vec![false, true, true, false, true]);
    }

    fn req_wasm() -> CapabilityRequirement {
        CapabilityRequirement {
            needs_targets: vec!["wasm32-unknown-unknown".to_string()],
            min_protocol: 3,
            needs_cargo: true,
            ..CapabilityRequirement::default()
        }
    }

    #[test]
    fn admissible_when_all_capabilities_present() {
        let f = parse_capability_probe(good_output());
        assert_eq!(
            assess_admissibility(&f, &req_wasm()),
            CapabilityVerdict::Admissible
        );
    }

    #[test]
    fn component_requirement_is_toolchain_scoped() {
        let f = parse_capability_probe(good_output());
        let with_components = |needed: &[&str]| CapabilityRequirement {
            needs_components: needed.iter().map(|s| (*s).to_string()).collect(),
            ..req_wasm()
        };

        // Present for the toolchain that actually owns it, including the
        // `-`-suffixed pinned form.
        assert_eq!(
            assess_admissibility(&f, &with_components(&["stable:clippy"])),
            CapabilityVerdict::Admissible
        );
        assert_eq!(
            assess_admissibility(&f, &with_components(&["nightly:rustfmt"])),
            CapabilityVerdict::Admissible
        );

        // The regression this exists to catch: the worker HAS clippy, but for
        // `stable` only. A pinned-nightly lint must not be routed here.
        match assess_admissibility(&f, &with_components(&["nightly:clippy"])) {
            CapabilityVerdict::Rejected { reason, detail } => {
                assert_eq!(reason, IncidentReasonCode::MissingRuntimeToolchainTarget);
                assert!(
                    detail.contains("clippy") && detail.contains("nightly"),
                    "rejection must name the component and toolchain: {detail}"
                );
            }
            other => panic!("expected rejection, got {other:?}"),
        }

        // A requirement that cannot say which toolchain it means is rejected
        // rather than matched loosely.
        match assess_admissibility(&f, &with_components(&["clippy"])) {
            CapabilityVerdict::Rejected { detail, .. } => {
                assert!(detail.contains("malformed"), "got {detail}");
            }
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn no_component_requirement_constrains_nothing() {
        // Default is empty, so every existing caller keeps its current routing.
        // A worker reporting no components at all stays admissible.
        let out = "RCH_FACT os=linux\nRCH_FACT arch=x86_64\nRCH_FACT user=rch\n\
                   RCH_FACT rch_wkr_path=/home/rch/.local/bin/rch-wkr\n\
                   RCH_FACT worker_version=1.0.41\nRCH_FACT worker_protocol=3\n\
                   RCH_FACT cargo_version=cargo 1.98.0-nightly\n\
                   RCH_FACT target=wasm32-unknown-unknown\n";
        let f = parse_capability_probe(out);
        assert!(f.rust.components.is_empty());
        assert_eq!(
            assess_admissibility(&f, &req_wasm()),
            CapabilityVerdict::Admissible
        );
    }

    #[test]
    fn user_broken_binary_rejected_distinct_from_unreachable() {
        // The probe RAN (host facts present) but the exact-path binary produced
        // no version — root-good / user-broken. This is capability rejection,
        // not unreachability.
        let out = "RCH_FACT os=linux\nRCH_FACT arch=x86_64\n\
                   RCH_FACT rch_wkr_path=/home/rch/.local/bin/rch-wkr\n";
        let f = parse_capability_probe(out);
        assert!(f.worker.is_none());
        match assess_admissibility(&f, &req_wasm()) {
            CapabilityVerdict::Rejected { reason, .. } => {
                assert_eq!(reason, IncidentReasonCode::WrongUserPathWorkerBinary);
            }
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn missing_rustup_rejected_for_cargo_requirement() {
        // Worker fine, but no cargo/toolchains were probed.
        let out = "RCH_FACT os=linux\nRCH_FACT arch=x86_64\n\
                   RCH_FACT worker_version=1.0.41\nRCH_FACT worker_protocol=3\n";
        let f = parse_capability_probe(out);
        match assess_admissibility(&f, &req_wasm()) {
            CapabilityVerdict::Rejected { reason, detail } => {
                assert_eq!(reason, IncidentReasonCode::MissingRuntimeToolchainTarget);
                assert!(detail.contains("cargo"));
            }
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn missing_wasm_target_rejected() {
        // Has cargo + protocol, but lacks the wasm target.
        let out = "RCH_FACT worker_version=1.0.41\nRCH_FACT worker_protocol=3\n\
                   RCH_FACT cargo_version=cargo 1.98\nRCH_FACT target=x86_64-unknown-linux-gnu\n";
        let f = parse_capability_probe(out);
        match assess_admissibility(&f, &req_wasm()) {
            CapabilityVerdict::Rejected { reason, detail } => {
                assert_eq!(reason, IncidentReasonCode::MissingRuntimeToolchainTarget);
                assert!(detail.contains("wasm32-unknown-unknown"));
            }
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn stale_worker_protocol_rejected() {
        let out = "RCH_FACT worker_version=0.9.0\nRCH_FACT worker_protocol=1\n\
                   RCH_FACT cargo_version=cargo 1.98\nRCH_FACT target=wasm32-unknown-unknown\n";
        let f = parse_capability_probe(out);
        match assess_admissibility(&f, &req_wasm()) {
            CapabilityVerdict::Rejected { reason, detail } => {
                assert_eq!(reason, IncidentReasonCode::WrongUserPathWorkerBinary);
                assert!(detail.contains("protocol"));
            }
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn empty_output_parses_empty() {
        // A fully empty parse is the caller's signal of unreachability.
        let f = parse_capability_probe("");
        assert_eq!(f, ProbedFacts::default());
        assert!(f.worker.is_none());
        assert!(f.os.is_none());
    }

    // --- 12.3: OS/arch, runtime, toolchain capability dimensions -----------

    #[test]
    fn os_mismatch_rejected_with_osarch_reason() {
        // A linux worker cannot produce a darwin artifact.
        let f = parse_capability_probe(good_output());
        let req = CapabilityRequirement::rust(3).with_os("darwin");
        match assess_admissibility(&f, &req) {
            CapabilityVerdict::Rejected { reason, detail } => {
                assert_eq!(reason, IncidentReasonCode::OsArchMismatch);
                assert!(detail.contains("darwin"));
            }
            other => panic!("expected OS-mismatch rejection, got {other:?}"),
        }
        // The matching OS is admissible.
        assert_eq!(
            assess_admissibility(&f, &CapabilityRequirement::rust(3).with_os("linux")),
            CapabilityVerdict::Admissible
        );
    }

    #[test]
    fn arch_mismatch_rejected_with_osarch_reason() {
        let f = parse_capability_probe(good_output());
        let req = CapabilityRequirement::rust(3).with_arch("aarch64");
        match assess_admissibility(&f, &req) {
            CapabilityVerdict::Rejected { reason, .. } => {
                assert_eq!(reason, IncidentReasonCode::OsArchMismatch);
            }
            other => panic!("expected arch-mismatch rejection, got {other:?}"),
        }
    }

    #[test]
    fn missing_node_runtime_rejected() {
        // good_output has bun but no node.
        let f = parse_capability_probe(good_output());
        let mut req = CapabilityRequirement::rust(3);
        req.needs_node = true;
        match assess_admissibility(&f, &req) {
            CapabilityVerdict::Rejected { reason, detail } => {
                assert_eq!(reason, IncidentReasonCode::MissingRuntimeToolchainTarget);
                assert!(detail.contains("node"));
            }
            other => panic!("expected node rejection, got {other:?}"),
        }
        // bun IS present, so a bun requirement is admissible.
        let mut bun_req = CapabilityRequirement::rust(3);
        bun_req.needs_bun = true;
        assert_eq!(
            assess_admissibility(&f, &bun_req),
            CapabilityVerdict::Admissible
        );
    }

    #[test]
    fn specific_toolchain_prefix_matched() {
        let f = parse_capability_probe(good_output());
        // Installed nightly-2026-05-22 satisfies the bare prefix.
        let ok = CapabilityRequirement::rust(3).with_toolchains(["nightly-2026-05-22"]);
        assert_eq!(assess_admissibility(&f, &ok), CapabilityVerdict::Admissible);
        // A different pinned nightly is missing.
        let missing = CapabilityRequirement::rust(3).with_toolchains(["nightly-2025-01-01"]);
        match assess_admissibility(&f, &missing) {
            CapabilityVerdict::Rejected { reason, detail } => {
                assert_eq!(reason, IncidentReasonCode::MissingRuntimeToolchainTarget);
                assert!(detail.contains("nightly-2025-01-01"));
            }
            other => panic!("expected toolchain rejection, got {other:?}"),
        }
    }

    // --- 12.3: eligibility distinguishes missing-capability / unhealthy /
    //           busy / stale ------------------------------------------------

    #[test]
    fn eligible_when_capable_fresh_healthy_idle() {
        let f = parse_capability_probe(good_output());
        let v = assess_worker_eligibility(&f, &req_wasm(), &WorkerLiveness::ready());
        assert_eq!(v, EligibilityVerdict::Eligible);
        assert!(v.is_eligible());
        assert_eq!(v.reason(), None);
    }

    #[test]
    fn no_worker_with_runtime_is_missing_capability_not_busy() {
        // A worker without cargo, even if idle+healthy, is missing-capability —
        // distinct from a busy or unhealthy worker.
        let out = "RCH_FACT os=linux\nRCH_FACT arch=x86_64\n\
                   RCH_FACT worker_version=1.0.41\nRCH_FACT worker_protocol=3\n";
        let f = parse_capability_probe(out);
        let v = assess_worker_eligibility(&f, &req_wasm(), &WorkerLiveness::ready());
        assert_eq!(
            v.reason(),
            Some(IncidentReasonCode::MissingRuntimeToolchainTarget)
        );
        assert!(matches!(v, EligibilityVerdict::MissingCapability { .. }));
    }

    #[test]
    fn os_arch_mismatch_surfaces_as_missing_capability() {
        let f = parse_capability_probe(good_output());
        let req = CapabilityRequirement::rust(3).with_os("darwin");
        let v = assess_worker_eligibility(&f, &req, &WorkerLiveness::ready());
        assert_eq!(v.reason(), Some(IncidentReasonCode::OsArchMismatch));
    }

    #[test]
    fn unhealthy_and_busy_are_distinct_from_missing_capability() {
        let f = parse_capability_probe(good_output());
        // Capable but circuit-open => Unhealthy.
        let unhealthy = WorkerLiveness {
            telemetry_stale: false,
            healthy: false,
            has_free_slot: true,
        };
        assert_eq!(
            assess_worker_eligibility(&f, &req_wasm(), &unhealthy).reason(),
            Some(IncidentReasonCode::CircuitOpen)
        );
        // Capable + healthy but no slot => Busy.
        let busy = WorkerLiveness {
            telemetry_stale: false,
            healthy: true,
            has_free_slot: false,
        };
        assert_eq!(
            assess_worker_eligibility(&f, &req_wasm(), &busy).reason(),
            Some(IncidentReasonCode::InsufficientSlots)
        );
    }

    #[test]
    fn stale_capability_cache_is_distinct_reason() {
        let f = parse_capability_probe(good_output());
        let stale = WorkerLiveness {
            telemetry_stale: true,
            healthy: true,
            has_free_slot: true,
        };
        let v = assess_worker_eligibility(&f, &req_wasm(), &stale);
        assert_eq!(v, EligibilityVerdict::StaleTelemetry);
        assert_eq!(v.reason(), Some(IncidentReasonCode::TelemetryStale));
    }

    #[test]
    fn capability_refresh_changes_eligibility() {
        // Before refresh: worker lacks the wasm target => missing capability.
        let before = parse_capability_probe(
            "RCH_FACT os=linux\nRCH_FACT arch=x86_64\n\
             RCH_FACT worker_version=1.0.41\nRCH_FACT worker_protocol=3\n\
             RCH_FACT cargo_version=cargo 1.98\nRCH_FACT target=x86_64-unknown-linux-gnu\n",
        );
        let v_before = assess_worker_eligibility(&before, &req_wasm(), &WorkerLiveness::ready());
        assert!(matches!(
            v_before,
            EligibilityVerdict::MissingCapability { .. }
        ));

        // After refresh: the wasm target was installed => now eligible.
        let after = parse_capability_probe(good_output());
        let v_after = assess_worker_eligibility(&after, &req_wasm(), &WorkerLiveness::ready());
        assert_eq!(v_after, EligibilityVerdict::Eligible);
    }

    /// #116: no Unix home is guessed locally. The deployed locations are tried
    /// in `rch workers setup` order, and the home-relative one is expanded by the
    /// worker's shell, so macOS (`/Users/<user>`, root's `/var/root`) and Linux
    /// accounts homed outside `/home` are found.
    #[test]
    fn remote_worker_binary_paths_resolve_the_home_on_the_worker() {
        for (user, os) in [
            ("root", None),
            ("ubuntu", Some("linux")),
            ("alice", Some("darwin")),
            ("alice", Some("macos")),
        ] {
            assert_eq!(
                remote_worker_binary_paths(user, os),
                ["/usr/local/bin/rch-wkr", "~/.local/bin/rch-wkr"],
                "{user} {os:?}"
            );
            let script = build_capability_probe_script(&ProbeSpec::for_worker(user, os));
            // `~/` becomes an expanding `$HOME`, never a single-quoted tilde
            // that `[ -x ... ]` could not resolve, and never a guessed home.
            assert!(script.contains(
                "for c in '/usr/local/bin/rch-wkr' \"${HOME:-}\"'/.local/bin/rch-wkr'; do"
            ));
            assert!(!script.contains("'~/"));
            assert!(!script.contains("/home/"));
            assert!(!script.contains("/root/"));
        }
    }

    #[test]
    fn remote_worker_binary_paths_use_git_bash_home_for_windows() {
        for os in ["windows", "WINDOWS"] {
            assert_eq!(
                remote_worker_binary_paths("jeffr", Some(os)),
                ["/c/Users/jeffr/.local/bin/rch-wkr.exe"]
            );
        }
        let script =
            build_capability_probe_script(&ProbeSpec::for_worker("jeffr", Some("windows")));
        assert!(script.contains("for c in '/c/Users/jeffr/.local/bin/rch-wkr.exe'; do"));
    }

    /// #116, run for real: the probe expands the remote `$HOME` (here with a
    /// space and a quote in it), skips a candidate that is not a regular file,
    /// probes the first executable it finds and reports that path; on a miss it
    /// reports every location it tried, so the rejection names them.
    #[cfg(unix)]
    #[test]
    fn live_probe_finds_rch_wkr_under_the_remote_home_and_names_misses() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("it's a home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        // A fake rch-wkr written by a child process, so this multithreaded
        // test binary never holds a write descriptor that a sibling test's
        // fork could inherit (exec would then fail with ETXTBSY). A symlink to
        // a system binary is no substitute: a multicall coreutils (uutils,
        // busybox) dispatches on the link's name and does not act as `echo`.
        let fake = bin.join("rch-wkr");
        let mut writer = std::process::Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(&fake)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(
            &mut writer.stdin.take().unwrap(),
            b"#!/bin/sh\ncase \"$1\" in\n  --version) echo 'rch-wkr 9.9.9-probe' ;;\n  --protocol-version) echo 7 ;;\n  *) exit 2 ;;\nesac\n",
        )
        .unwrap();
        assert!(writer.wait().unwrap().success(), "{}", fake.display());
        let not_a_binary = root.path().join("dir/rch-wkr");
        std::fs::create_dir_all(&not_a_binary).unwrap();
        let mut spec = ProbeSpec::new("probe", not_a_binary.to_str().unwrap());
        spec.rch_wkr_paths.push("~/.local/bin/rch-wkr".to_string());
        let run = |home: &std::path::Path| {
            let output = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(build_capability_probe_script(&spec))
                .env("HOME", home)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            parse_capability_probe(std::str::from_utf8(&output.stdout).unwrap())
        };

        let found = run(&home);
        let expected = bin.join("rch-wkr");
        assert_eq!(found.rch_wkr_path.as_deref(), expected.to_str());
        let worker = found.worker.expect("the binary under $HOME ran");
        assert_eq!(worker.rch_wkr_path, expected.to_str().unwrap());
        assert_eq!(worker.version, "rch-wkr 9.9.9-probe");
        assert_eq!(worker.protocol_version, 7);

        let empty_home = root.path().join("empty home");
        std::fs::create_dir(&empty_home).unwrap();
        let missed = run(&empty_home);
        assert!(missed.worker.is_none());
        assert_eq!(
            missed.rch_wkr_path,
            Some(format!(
                "{} or {}/.local/bin/rch-wkr",
                not_a_binary.display(),
                empty_home.display()
            ))
        );
        assert!(matches!(
            assess_admissibility(&missed, &CapabilityRequirement::rust(0)),
            CapabilityVerdict::Rejected { reason: IncidentReasonCode::WrongUserPathWorkerBinary, ref detail }
                if detail.contains(" or ")
        ));
    }
}
