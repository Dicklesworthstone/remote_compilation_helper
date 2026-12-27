//! Native disk/CPU reservation and execution supervisor.
//!
//! The guardian remains in the build's owned group while a separate process
//! performs admission, probes, scans, and receipt I/O. Filesystem stalls cannot
//! disable its heartbeat fence. A private lifetime pipe also revokes the group
//! when the guardian itself disappears. Neither process signals a historical
//! ledger PID; cancellation always uses its own current group membership.

use std::ffi::OsString;

#[cfg(unix)]
mod ledger;
#[cfg(unix)]
pub(super) use ledger::{BuildRoots, probe_build_reservations, slot_limit};
#[cfg(unix)]
mod scan;

const EXIT_BUDGET: i32 = 120;

#[cfg(unix)]
pub(super) type Result<T> = std::result::Result<T, Failure>;

#[cfg(unix)]
#[derive(Debug, Clone)]
pub(super) struct Failure {
    pub reason: &'static str,
    pub free: u64,
    pub growth: u64,
    pub detail: String,
    pub required_growth_bytes: Option<u64>,
    cpu: Option<ledger::CpuRefusal>,
}

#[cfg(unix)]
impl Failure {
    pub fn new(reason: &'static str, free: u64, growth: u64, detail: impl Into<String>) -> Self {
        Self {
            reason,
            free,
            growth,
            detail: detail.into(),
            required_growth_bytes: None,
            cpu: None,
        }
    }

    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new("monitor_unavailable", 0, 0, detail)
    }
}

#[cfg(unix)]
impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.reason, self.detail)
    }
}

#[cfg(unix)]
impl std::error::Error for Failure {}

#[cfg(unix)]
impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Self::unavailable(error.to_string())
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for Failure {
    fn from(error: rustix::io::Errno) -> Self {
        Self::unavailable(error.to_string())
    }
}

/// Synchronous entry point, before logging, runtimes, or worker child reapers.
pub fn main(arguments: &[OsString]) -> i32 {
    #[cfg(unix)]
    {
        match unix::run(arguments) {
            Ok(status) => status,
            Err(error) => {
                unix::diagnostic(format!("RCH_DISK_SUPERVISOR_UNAVAILABLE: {error}\n").as_bytes());
                EXIT_BUDGET
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = arguments;
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "RCH_DISK_SUPERVISOR_UNAVAILABLE: requires Unix process ownership"
        );
        EXIT_BUDGET
    }
}

#[cfg(unix)]
mod unix {
    use super::{EXIT_BUDGET, Failure, Result, ledger, scan};
    use std::collections::BTreeSet;
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read as _, Write as _};
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    use rustix::fs::{FileType, OFlags};
    use rustix::process::{Pid, Signal};
    use serde_json::{Value, json};

    const PROBE: &[u8] = b"rch-wkr disk-supervise v1\n";
    const CPU_PROBE: &[u8] = b"rch-wkr disk-supervise cpu-v1\n";
    const SCRIPT_PROBE: &[u8] = b"rch-wkr disk-supervise script-fd-v1\n";
    const MAX_SCRIPT_BYTES: u64 = 8 * 1024 * 1024;
    // Validate raw bytes before shell substitution can discard NULs. Only the
    // bounded reader's stdin is redirected; the workload retains its original
    // stdin and argument state. A sentinel preserves trailing newlines; unset
    // before eval also handles login profiles enabling automatic exports.
    const SCRIPT_READER: &str = r#"__rch_script=$("$1" disk-supervise read-script <&4 4<&- && printf .) || exit 125; exec 4<&-; shift; eval "unset __rch_script;${__rch_script%.}""#;
    const INTERNAL: &str = "__supervise";
    const DISK_SUFFIX: &str = "_DISK_BUDGET:";
    const MAX_RECEIPT_BYTES: usize = 8192;
    const POLL: Duration = Duration::from_millis(250);
    const TASK_POLL: Duration = Duration::from_millis(25);
    const SCAN_INTERVAL: Duration = Duration::from_secs(2);
    const MAX_SCAN_INTERVAL: Duration = Duration::from_secs(30);
    pub(super) const WALK_REST_FACTOR: u32 = 20;
    /// So many entries looked up allow the first scan another period of 30 s.
    const SCAN_PERIOD_ENTRIES: u64 = 30_000;
    /// How often held room is checked for a build that has taken it over.
    const HOLD_POLL: Duration = Duration::from_secs(2);

    #[derive(Clone)]
    struct Invocation {
        budget: u64,
        /// How far the ledger may raise the budget while the build runs.
        /// Clients that do not send it reject receipts beyond the budget.
        growth_limit: Option<u64>,
        floor: u64,
        cpu_slots: Option<u32>,
        /// What the build is known to need. Clients send it only if they
        /// understand the refusal that names it.
        memory: Option<rch_common::types::BuildMemoryNeed>,
        /// The command only receives a build's source, and is no build itself.
        source_upload: bool,
        marker: String,
        target: PathBuf,
        probes: Vec<PathBuf>,
        outputs: Vec<PathBuf>,
        receipt: Option<PathBuf>,
        receipt_initialized: bool,
        timeout: Duration,
        warm: Option<Value>,
        cargo: Option<Value>,
        cargo_required: bool,
        strict: bool,
        standalone: bool,
        script_descriptor: bool,
        /// Only hold the room, for a build that starts later.
        hold_only: bool,
        /// The room held for this build until now.
        hold: Option<ledger::Hold>,
        /// The target pool whose source folder the build uses. Only reported.
        overlay_pool: Option<String>,
        /// Opaque correlation for an opt-in benchmark. Never forwarded to the command.
        benchmark_request: Option<u64>,
        command: Vec<OsString>,
    }

    #[derive(Clone, Copy)]
    struct Timing {
        free: Duration,
        late_free: Duration,
        scan: Duration,
        late_scan: Duration,
        heartbeat: Duration,
        reservation_lock: Duration,
        admission: Duration,
        start: Duration,
        finalization: Duration,
        receipt: Duration,
        bootstrap: Duration,
        /// Held room outlives its client's last sign of life by this much.
        hold_silence: Duration,
    }

    impl Timing {
        fn from_environment() -> Result<Self> {
            let scale = rch_common::timing::TimeoutsConfig::default()
                .with_environment()
                .map_err(|error| Failure::unavailable(error.to_string()))?
                .scale;
            rch_common::timing::install(scale);
            let duration = |seconds| scale.duration(Duration::from_secs(seconds));
            Ok(Self {
                free: duration(1),
                late_free: duration(30),
                scan: duration(30),
                late_scan: duration(300),
                heartbeat: duration(3),
                reservation_lock: duration(2),
                // The upload before this can have taken many minutes, so on a
                // stalled disk a short wait costs less than starting over.
                admission: duration(30),
                // From here on the build cannot be replayed.
                start: duration(300),
                finalization: duration(2),
                receipt: duration(300),
                bootstrap: duration(40),
                hold_silence: scale.duration(rch_common::BuildDiskBudget::HOLD_SILENCE),
            })
        }

        /// The scan before the build may run on while it gets on with a large
        /// output, or a project could never build again on a network share
        /// (bd-5hrwy). On a stalled disk it soon ends, and the build can go to
        /// another worker.
        fn first_scan_allowance(&self, looked_up: u64) -> Duration {
            let periods = u32::try_from(looked_up / SCAN_PERIOD_ENTRIES).unwrap_or(u32::MAX);
            self.scan
                .saturating_mul(periods.saturating_add(1))
                .min(self.late_scan)
        }

        /// A started build cannot be replayed, so a saturated disk must not end
        /// it merely for answering late (bd-q2po3). The next free-space probe
        /// may take as long as the last one still protects the floor.
        fn free_allowance(&self, accounting: &scan::Accounting, now: Instant) -> Duration {
            accounting
                .free_sample_cover(now)
                .clamp(self.free, self.late_free)
        }

        /// An output walk may run on while free space shows that this build has
        /// not taken more than admission reserved for it: either the disk has
        /// lost less than that since admission, or since the last complete
        /// walk began, on top of what that walk proved.
        fn scan_allowance(&self, accounting: &scan::Accounting) -> Duration {
            if accounting.free_drop_within_budget() || accounting.growth_since_walk_within_budget()
            {
                self.late_scan
            } else {
                self.scan
            }
        }
    }

    /// How long to wait after an output walk that took `walk` before the next.
    ///
    /// A walk visits every file of the build's output, so a large target kept
    /// one CPU a third busy for the whole build (bd-o9wqe). Walks therefore
    /// take at most about 1/20 of the time, but only for as long as the last
    /// one covers the build (`cover`, counted from that walk's start). A build
    /// close to its budget is walked at the first rate.
    fn walk_pause(walk: Duration, cover: Duration) -> Duration {
        walk.saturating_mul(WALK_REST_FACTOR)
            .min(cover.saturating_sub(walk))
            .clamp(SCAN_INTERVAL, MAX_SCAN_INTERVAL)
    }

    fn unsigned(argument: &OsStr, positive: bool) -> Result<u64> {
        let value = argument
            .to_str()
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value <= i64::MAX as u64 && (!positive || *value != 0));
        value.ok_or_else(|| Failure::unavailable("invalid bounded unsigned decimal argument"))
    }

    fn text(argument: &OsStr) -> Result<&str> {
        argument
            .to_str()
            .ok_or_else(|| Failure::unavailable("disk protocol argument is not UTF-8"))
    }

    fn absolute(value: &Value) -> Result<PathBuf> {
        let value = value
            .as_str()
            .ok_or_else(|| Failure::unavailable("disk path is not a string"))?;
        if value.contains('\0') || !Path::new(value).is_absolute() {
            return Err(Failure::unavailable("disk paths must be absolute"));
        }
        Ok(PathBuf::from(value))
    }

    fn path_list(plan: &Value, name: &str) -> Result<Vec<PathBuf>> {
        plan.get(name)
            .and_then(Value::as_array)
            .filter(|values| !values.is_empty() && values.len() <= 64)
            .ok_or_else(|| Failure::unavailable("invalid disk path plan"))?
            .iter()
            .map(absolute)
            .collect()
    }

    fn flag(plan: &Value, name: &str) -> Result<bool> {
        match plan.get(name) {
            None => Ok(false),
            Some(Value::Bool(value)) => Ok(*value),
            _ => Err(Failure::unavailable(format!("invalid {name} flag"))),
        }
    }

    impl Invocation {
        fn parse(arguments: &[OsString]) -> Result<Self> {
            let [budget, floor, marker, target, plan, mode, command @ ..] = arguments else {
                return Err(Failure::unavailable(
                    "expected budget, floor, marker, target, plan, mode and command",
                ));
            };
            let mode = text(mode)?;
            // Workers without this mode refuse it below, and the client then
            // uploads without held room.
            let hold_only = mode == "hold";
            let (standalone, script_descriptor) = match mode {
                "standalone" => (true, false),
                "tracked" | "hold" => (false, false),
                "standalone-script-v1" => (true, true),
                "tracked-script-v1" => (false, true),
                _ => return Err(Failure::unavailable("invalid build supervisor mode")),
            };
            if (script_descriptor || hold_only) && !command.is_empty() {
                return Err(Failure::unavailable(
                    "this supervisor mode does not accept an argv command",
                ));
            }
            if !script_descriptor && !hold_only && command.is_empty() {
                return Err(Failure::unavailable(
                    "a disk-supervised command is required",
                ));
            }
            let marker = text(marker)?;
            if marker.chars().count() > 160
                || !marker.ends_with(DISK_SUFFIX)
                || marker
                    .chars()
                    .any(|ch| ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch))
            {
                return Err(Failure::unavailable("invalid disk receipt marker"));
            }
            let plan: Value = serde_json::from_str(text(plan)?)
                .map_err(|error| Failure::unavailable(format!("invalid disk plan: {error}")))?;
            if !plan.is_object() {
                return Err(Failure::unavailable("disk plan must be an object"));
            }
            let receipt = match plan.get("receipt") {
                None | Some(Value::Null) => None,
                Some(value) => Some(absolute(value)?),
            };
            let seconds = match plan.get("timeout_seconds") {
                None => 0,
                Some(value) => value
                    .as_u64()
                    .filter(|value| *value <= i64::MAX as u64)
                    .ok_or_else(|| Failure::unavailable("invalid execution deadline"))?,
            };
            let cpu_slots = plan
                .get("cpu_slots")
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|slots| u32::try_from(slots).ok())
                        .filter(|slots| *slots > 0)
                        .ok_or_else(|| Failure::unavailable("invalid CPU slot request"))
                })
                .transpose()?;
            let memory = plan
                .get("memory")
                .map(|value| {
                    serde_json::from_value(value.clone())
                        .map_err(|_| Failure::unavailable("invalid memory request"))
                })
                .transpose()?;
            let budget = unsigned(budget, true)?;
            let growth_limit = plan
                .get("growth_limit_bytes")
                .map(|value| {
                    value
                        .as_u64()
                        .filter(|limit| *limit > budget && *limit <= i64::MAX as u64)
                        .ok_or_else(|| Failure::unavailable("invalid disk growth limit"))
                })
                .transpose()?;
            let hold = plan
                .get("hold")
                .map(|value| {
                    serde_json::from_value(value.clone())
                        .map_err(|_| Failure::unavailable("invalid held room"))
                })
                .transpose()?;
            Ok(Self {
                budget,
                growth_limit,
                floor: unsigned(floor, false)?,
                cpu_slots,
                memory,
                source_upload: flag(&plan, "source_upload")?,
                marker: marker.to_owned(),
                target: absolute(&Value::String(text(target)?.to_owned()))?,
                probes: path_list(&plan, "probe")?,
                outputs: path_list(&plan, "output")?,
                receipt,
                receipt_initialized: flag(&plan, "receipt_initialized")?,
                timeout: Duration::from_secs(seconds),
                warm: plan.get("warm_policy").cloned(),
                cargo: plan.get("cargo_cache").cloned(),
                cargo_required: flag(&plan, "cargo_cache_required")?,
                strict: flag(&plan, "require_incremental_tracking")?,
                standalone,
                script_descriptor,
                hold_only,
                hold,
                // Only a hint for daemons. One that this version cannot read is
                // no reason to refuse a build.
                overlay_pool: plan
                    .get("overlay_pool")
                    .and_then(Value::as_str)
                    .filter(|pool| rch_common::pooled_target_key::is_overlay_pool(pool))
                    .map(str::to_owned),
                benchmark_request: plan.get("benchmark_request_v1").and_then(Value::as_u64),
                command: if script_descriptor {
                    vec![
                        "sh".into(),
                        "-lc".into(),
                        SCRIPT_READER.into(),
                        "sh".into(),
                        crate::native_worker_executable()?.into_os_string(),
                    ]
                } else {
                    command.to_vec()
                },
            })
        }

        fn prefix(&self) -> &str {
            self.marker
                .strip_suffix(DISK_SUFFIX)
                .expect("validated marker")
        }
    }

    pub(super) fn run(arguments: &[OsString]) -> Result<i32> {
        if arguments.len() == 1 && arguments[0] == "probe" {
            io::stdout().lock().write_all(PROBE)?;
            return Ok(0);
        }
        if arguments.len() == 1 && arguments[0] == "probe-cpu" {
            io::stdout().lock().write_all(CPU_PROBE)?;
            return Ok(0);
        }
        if arguments.len() == 1 && arguments[0] == "probe-script" {
            io::stdout().lock().write_all(SCRIPT_PROBE)?;
            return Ok(0);
        }
        if arguments.len() == 1 && arguments[0] == "read-script" {
            let mut script = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_SCRIPT_BYTES + 1)
                .read_to_end(&mut script)?;
            if script.len() as u64 > MAX_SCRIPT_BYTES || script.contains(&0) {
                return Err(Failure::unavailable(
                    "disk command script contains NUL or exceeds 8 MiB",
                ));
            }
            io::stdout().lock().write_all(&script)?;
            return Ok(0);
        }
        let timing = Timing::from_environment()?;
        if arguments
            .first()
            .is_some_and(|argument| argument == INTERNAL)
        {
            return supervisor_entry(&arguments[1..], timing);
        }
        let invocation = Invocation::parse(arguments)?;
        if invocation.hold_only {
            return hold_room(&invocation, timing);
        }
        guardian(&invocation, arguments, timing)
    }

    /// Hold the room for a build whose source is still on its way, so that no
    /// other build takes it and wastes the upload (bd-xehux.3).
    ///
    /// The entry is an ordinary one for this process's own group: every worker
    /// version counts it for exactly as long as the process lives. The build's
    /// supervisor names it in its plan and replaces it with its own entry. The
    /// answer goes to stdout, a refusal in the words of the build's own.
    fn hold_room(invocation: &Invocation, timing: Timing) -> Result<i32> {
        let (registry, hold) = match admit_hold(invocation, timing) {
            Ok(held) => held,
            Err(refusal) => {
                let refusal = failure_receipts(invocation, &refusal, false, None, None);
                io::stdout().lock().write_all(&receipt_text(&refusal)?)?;
                return Ok(EXIT_BUDGET);
            }
        };
        let (alive, client) = mpsc::channel();
        thread::Builder::new()
            .name("rch-hold-client".into())
            .spawn(move || {
                let mut bytes = [0; 256];
                loop {
                    match io::stdin().lock().read(&mut bytes) {
                        Ok(count) if count > 0 && alive.send(()).is_ok() => {}
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        // The client has ended the session.
                        _ => return,
                    }
                }
            })?;
        let ready = receipt_text(&[(format!("{}_HOLD:", invocation.prefix()), Some(json!(hold)))])?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(&ready)?;
        stdout.flush()?;
        keep_hold(&client, timing.hold_silence, || {
            // A read that raced a writer says nothing. The next one will.
            registry.holds(&hold).unwrap_or(true)
        });
        Ok(0)
    }

    fn admit_hold(
        invocation: &Invocation,
        timing: Timing,
    ) -> Result<(ledger::Registry, ledger::Hold)> {
        let process = std::process::id();
        if own_group()? != process {
            rustix::process::setpgid(None, None)?;
        }
        let boot = ledger::boot_identity()?;
        let snapshot = ledger::process_snapshot(&mut || Ok(()))?;
        // The upload may be about to create these directories.
        let probes = invocation
            .probes
            .iter()
            .map(|path| {
                crate::staging_probe_directory(path)
                    .ok_or_else(|| Failure::unavailable("no writable directory to hold room in"))
            })
            .collect::<Result<Vec<_>>>()?;
        let reservation = ledger::Reservation {
            leader_start: ledger::leader_start(process, &snapshot, &boot)?,
            boot,
            group: process,
            devices: scan::filesystem_sample(&probes)?.into_keys().collect(),
            budget: invocation.budget,
            floor: invocation.floor,
            cpu: invocation
                .cpu_slots
                .map(ledger::CpuReservation::for_worker)
                .transpose()?,
            memory: invocation.memory.map(ledger::MemoryReservation::for_worker),
            takes_over: None,
            overlay_pool: invocation.overlay_pool.clone(),
        };
        let registry = ledger::Registry::open(timing.reservation_lock)?;
        registry.admit(
            &reservation,
            || Ok((scan::filesystem_sample(&probes)?, Instant::now())),
            || Ok(()),
        )?;
        Ok((registry, ledger::Hold::from(&reservation)))
    }

    /// Return once the client is gone or silent, or the build has the room.
    fn keep_hold(client: &mpsc::Receiver<()>, silence: Duration, held: impl Fn() -> bool) {
        let mut heard = Instant::now();
        loop {
            match client.recv_timeout(HOLD_POLL) {
                Ok(()) => heard = Instant::now(),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if heard.elapsed() >= silence || !held() {
                return;
            }
        }
    }

    struct SignalState {
        interrupted: Arc<AtomicUsize>,
        registrations: Vec<signal_hook::SigId>,
    }

    impl SignalState {
        fn new() -> Result<Self> {
            let interrupted = Arc::new(AtomicUsize::new(0));
            let mut registrations = Vec::new();
            for number in [
                signal_hook::consts::SIGHUP,
                signal_hook::consts::SIGINT,
                signal_hook::consts::SIGTERM,
            ] {
                registrations.push(signal_hook::flag::register_usize(
                    number,
                    Arc::clone(&interrupted),
                    number as usize,
                )?);
            }
            // Clear inherited SIG_IGN/SA_NOCLDWAIT before any child creation.
            // The caught disposition becomes default on the supervisor exec.
            registrations.push(signal_hook::flag::register_usize(
                signal_hook::consts::SIGCHLD,
                Arc::new(AtomicUsize::new(0)),
                1,
            )?);
            Ok(Self {
                interrupted,
                registrations,
            })
        }

        fn check(&self) -> Result<()> {
            let number = self.interrupted.load(Ordering::Relaxed);
            if number == 0 {
                Ok(())
            } else {
                Err(Failure::new(
                    "interrupted",
                    0,
                    0,
                    format!("supervisor received signal {number}"),
                ))
            }
        }
    }

    impl Drop for SignalState {
        fn drop(&mut self) {
            for registration in self.registrations.drain(..) {
                signal_hook::low_level::unregister(registration);
            }
        }
    }

    fn own_group() -> Result<u32> {
        let group = rustix::process::getpgrp().as_raw_nonzero().get();
        if group <= 1 {
            return Err(Failure::unavailable("build has no isolated process group"));
        }
        Ok(group as u32)
    }

    fn kill_group(group: u32) -> ! {
        if own_group().ok() == Some(group)
            && let Some(pid) = i32::try_from(group).ok().and_then(Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, Signal::KILL);
        }
        std::process::exit(EXIT_BUDGET);
    }

    /// Supplemental diagnostics must never block a cancellation fence or
    /// change the shared stderr open description permanently.
    pub(super) fn diagnostic(bytes: &[u8]) {
        let stderr = rustix::stdio::stderr();
        if let Ok(flags) = rustix::fs::fcntl_getfl(stderr)
            && rustix::fs::fcntl_setfl(stderr, flags | OFlags::NONBLOCK).is_ok()
        {
            let _ = rustix::io::write(stderr, &bytes[..bytes.len().min(MAX_RECEIPT_BYTES + 1)]);
            let _ = rustix::fs::fcntl_setfl(stderr, flags);
        }
    }

    fn inherit(fd: &OwnedFd) -> Result<OwnedFd> {
        let inherited = rustix::io::fcntl_dupfd_cloexec(fd, 64)?;
        rustix::io::fcntl_setfd(&inherited, rustix::io::FdFlags::empty())?;
        Ok(inherited)
    }

    fn guardian(invocation: &Invocation, original: &[OsString], timing: Timing) -> Result<i32> {
        if invocation.script_descriptor {
            require_script_descriptor()?;
        }
        if invocation.standalone {
            nix::unistd::setsid().map_err(|error| Failure::unavailable(error.to_string()))?;
        }
        let group = own_group()?;
        let parent = rustix::process::getppid();
        let signals = SignalState::new()?;
        let (progress_read, progress_write) = crate::pipe_cloexec(true)?;
        let (owner_read, owner_write) = crate::pipe_cloexec(true)?;
        let inherited_progress = inherit(&progress_write)?;
        let inherited_owner = inherit(&owner_read)?;
        let mut child = Command::new(crate::native_worker_executable()?)
            .args([OsStr::new("disk-supervise"), OsStr::new(INTERNAL)])
            .arg(inherited_progress.as_raw_fd().to_string())
            .arg(inherited_owner.as_raw_fd().to_string())
            .arg(std::process::id().to_string())
            .arg(group.to_string())
            .args(original)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .envs(rch_common::MANAGED_CARGO_ENV)
            .spawn()?;
        if invocation.script_descriptor {
            nix::unistd::close(4).map_err(|error| Failure::unavailable(error.to_string()))?;
        }
        drop(inherited_progress);
        drop(inherited_owner);
        drop(progress_write);
        drop(owner_read);
        let _lifetime = owner_write;
        let mut progress = File::from(progress_read);
        watch(&mut child, &mut progress, parent, &timing, &signals).or_else(|revoked| {
            let mut value = json!({"reason": revoked.reason, "started": revoked.started});
            if let (Some(value), Some(detail)) = (value.as_object_mut(), revoked.detail.as_object())
            {
                value.extend(detail.clone());
            }
            if let Ok(receipt) = diagnostic_receipt(&[(
                format!("{}_DISK_GUARDIAN:", invocation.prefix()),
                Some(value),
            )]) {
                diagnostic(&receipt);
            }
            kill_group(group)
        })
    }

    /// Why the guardian ends a build together with its supervisor.
    #[derive(Debug)]
    struct Revoked {
        reason: &'static str,
        started: bool,
        detail: Value,
    }

    /// Wait for the supervisor's exit status while it shows that it is well.
    fn watch(
        child: &mut Child,
        progress: &mut File,
        parent: Option<Pid>,
        timing: &Timing,
        signals: &SignalState,
    ) -> std::result::Result<i32, Revoked> {
        let mut last_heartbeat = Instant::now();
        let mut started = false;
        let mut completed = false;
        let mut bytes = [0; 4096];
        let stop = |reason, started, detail| {
            Err(Revoked {
                reason,
                started,
                detail,
            })
        };
        loop {
            match progress.read(&mut bytes) {
                Ok(count) if count > 0 => {
                    started |= bytes[..count].contains(&b'S');
                    completed |= bytes[..count].contains(&b'C');
                    last_heartbeat = Instant::now();
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return stop("supervisor_exit_unconfirmed", started, json!({})),
            }
            let status = match child.try_wait() {
                Ok(status) => status,
                Err(_) => return stop("supervisor_exit_unconfirmed", started, json!({})),
            };
            if let Some(status) = status {
                if status.code().is_none() {
                    return stop(
                        "supervisor_exit_unconfirmed",
                        started,
                        json!({"wait_status": status.into_raw()}),
                    );
                }
                // Normal exit can race the preceding read. Completion must
                // survive a full heartbeat backlog within one finite window.
                let deadline = Instant::now() + timing.heartbeat;
                while !completed && Instant::now() < deadline {
                    if signals.check().is_err() || rustix::process::getppid() != parent {
                        return stop("cancelled", started, json!({}));
                    }
                    match progress.read(&mut bytes) {
                        Ok(0) => break,
                        Ok(count) => {
                            started |= bytes[..count].contains(&b'S');
                            completed |= bytes[..count].contains(&b'C');
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => return stop("supervisor_exit_unconfirmed", started, json!({})),
                    }
                }
                if signals.check().is_err() || rustix::process::getppid() != parent {
                    return stop("cancelled", started, json!({}));
                }
                if completed && Instant::now() < deadline {
                    return Ok(status.code().expect("normal supervisor exit"));
                }
                return stop(
                    "supervisor_exit_unconfirmed",
                    started,
                    json!({"wait_status": status.into_raw()}),
                );
            }
            let age = last_heartbeat.elapsed();
            let reason = if signals.check().is_err() {
                Some("cancelled")
            } else if rustix::process::getppid() != parent {
                Some("parent_lost")
            } else if age
                > if completed {
                    // The writers have stopped and the receipt is stored, so
                    // only its copy on stderr and the exit are missing
                    // (bd-4sytm). That copy can wait for a stalled disk.
                    timing.receipt
                } else if started {
                    timing.heartbeat
                } else {
                    timing.bootstrap
                }
            {
                Some("heartbeat_timeout")
            } else {
                None
            };
            if let Some(reason) = reason {
                return stop(
                    reason,
                    started,
                    json!({"heartbeat_age_seconds": age.as_secs_f64()}),
                );
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn inherited_number(argument: &OsStr) -> Result<i32> {
        let value = unsigned(argument, true)?;
        i32::try_from(value)
            .ok()
            .filter(|value| *value >= 64)
            .ok_or_else(|| Failure::unavailable("invalid private disk supervisor descriptor"))
    }

    fn close_unrelated_inherited(keep: &[i32]) -> Result<()> {
        let directory = if cfg!(target_os = "linux") {
            "/proc/self/fd"
        } else {
            "/dev/fd"
        };
        // Collect and drop read_dir before closing: no Rust-owned descriptors
        // exist here yet besides stdio, and the two explicit inherited pipes.
        let descriptors: Vec<i32> = std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|name| name.to_str().and_then(|name| name.parse().ok()))
            .filter(|fd| *fd > 2 && !keep.contains(fd))
            .collect();
        for descriptor in descriptors {
            if let Err(error) = nix::unistd::close(descriptor)
                && error != nix::errno::Errno::EBADF
            {
                return Err(Failure::unavailable(error.to_string()));
            }
        }
        Ok(())
    }

    fn require_script_descriptor() -> Result<()> {
        let path = if cfg!(target_os = "linux") {
            "/proc/self/fd/4"
        } else {
            "/dev/fd/4"
        };
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file() && !metadata.file_type().is_fifo() {
            return Err(Failure::unavailable(
                "disk command script requires a regular file or pipe on descriptor 4",
            ));
        }
        Ok(())
    }

    fn take_pipe(descriptor: i32, writable: bool) -> Result<File> {
        let path = if cfg!(target_os = "linux") {
            format!("/proc/self/fd/{descriptor}")
        } else {
            format!("/dev/fd/{descriptor}")
        };
        let pipe = OpenOptions::new()
            .read(!writable)
            .write(writable)
            .custom_flags(OFlags::NONBLOCK.bits() as i32)
            .open(path)?;
        if FileType::from_raw_mode(rustix::fs::fstat(&pipe)?.st_mode) != FileType::Fifo {
            return Err(Failure::unavailable(
                "disk supervisor handoff is not a pipe",
            ));
        }
        nix::unistd::close(descriptor).map_err(|error| Failure::unavailable(error.to_string()))?;
        Ok(pipe)
    }

    #[derive(Clone)]
    struct Heartbeat {
        writer: Arc<File>,
        guardian: u32,
        group: u32,
    }

    impl Heartbeat {
        fn owner(&self) -> Result<()> {
            if rustix::process::getppid().map(|pid| pid.as_raw_nonzero().get() as u32)
                != Some(self.guardian)
                || own_group()? != self.group
            {
                return Err(Failure::new(
                    "interrupted",
                    0,
                    0,
                    "disk guardian disappeared",
                ));
            }
            Ok(())
        }

        fn progress(&self, byte: u8) -> Result<()> {
            self.owner()?;
            match rustix::io::write(&*self.writer, &[byte]) {
                Ok(1) | Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(()),
                Ok(_) => Err(Failure::unavailable("short disk heartbeat write")),
                Err(error) => Err(error.into()),
            }
        }

        fn deliver(&self, byte: u8, allowance: Duration) -> Result<()> {
            let deadline = Instant::now() + allowance;
            loop {
                self.owner()?;
                if Instant::now() >= deadline {
                    return Err(Failure::unavailable(
                        "completion acknowledgement deadline reached",
                    ));
                }
                match rustix::io::write(&*self.writer, &[byte]) {
                    Ok(1) => {
                        self.owner()?;
                        if Instant::now() >= deadline {
                            return Err(Failure::unavailable(
                                "completion acknowledgement remained unconfirmed",
                            ));
                        }
                        return Ok(());
                    }
                    Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => thread::sleep(
                        TASK_POLL.min(deadline.saturating_duration_since(Instant::now())),
                    ),
                    _ => {
                        return Err(Failure::unavailable(
                            "completion acknowledgement remained unconfirmed",
                        ));
                    }
                }
            }
        }
    }

    fn supervisor_entry(arguments: &[OsString], timing: Timing) -> Result<i32> {
        let [progress, lifetime, guardian, group, original @ ..] = arguments else {
            return Err(Failure::unavailable("incomplete disk supervisor handoff"));
        };
        let progress = inherited_number(progress)?;
        let lifetime = inherited_number(lifetime)?;
        if progress == lifetime {
            return Err(Failure::unavailable("aliased disk supervisor pipes"));
        }
        let guardian = u32::try_from(unsigned(guardian, true)?)
            .map_err(|_| Failure::unavailable("invalid guardian PID"))?;
        let group = u32::try_from(unsigned(group, true)?)
            .map_err(|_| Failure::unavailable("invalid owned group"))?;
        if group <= 1 || own_group()? != group || guardian <= 1 {
            return Err(Failure::unavailable(
                "disk supervisor lost its group handoff",
            ));
        }
        let invocation = Invocation::parse(original)?;
        if invocation.script_descriptor {
            require_script_descriptor()?;
            close_unrelated_inherited(&[progress, lifetime, 4])?;
        } else {
            close_unrelated_inherited(&[progress, lifetime])?;
        }
        let progress = take_pipe(progress, true)?;
        let mut lifetime = take_pipe(lifetime, false)?;
        let heartbeat = Heartbeat {
            writer: Arc::new(progress),
            guardian,
            group,
        };
        heartbeat.owner()?;
        // This thread remains runnable while admission/receipt I/O is stuck.
        // The pipe has no workload writer, so EOF proves guardian death.
        thread::Builder::new()
            .name("rch-disk-owner".into())
            .spawn(move || {
                let mut byte = [0];
                loop {
                    match lifetime.read(&mut byte) {
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(TASK_POLL)
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        _ => kill_group(group),
                    }
                }
            })?;
        let mut child_signal = nix::sys::signal::SigSet::empty();
        child_signal.add(nix::sys::signal::Signal::SIGCHLD);
        child_signal
            .thread_unblock()
            .map_err(|error| Failure::unavailable(error.to_string()))?;
        let signals = SignalState::new()?;
        let status = supervise(&invocation, &heartbeat, timing, &signals);
        if signals.check().is_err()
            || heartbeat.deliver(b'C', timing.heartbeat).is_err()
            || signals.check().is_err()
        {
            // C may already be queued. Pair it only with normal completion;
            // abnormal exit must make the guardian revoke its whole group.
            kill_group(group);
        }
        Ok(status)
    }

    /// A thread for work that may block, made before the command starts.
    ///
    /// The kernel can hold up whoever creates a thread or a process, while
    /// threads that exist run on: on one worker for 0.9 and 2.3 s. The
    /// supervisor made a thread for each sample and walk, on the thread that
    /// sends the heartbeat, and its silence can end a healthy build
    /// (bd-qs0yy).
    ///
    /// It does one thing at a time. Work that is given to it earlier counts
    /// against the allowance of what follows.
    struct Helper(mpsc::Sender<Box<dyn FnOnce() + Send>>);

    impl Helper {
        fn new(name: &str) -> Result<Self> {
            let (sender, work) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
            thread::Builder::new()
                .name(name.into())
                .spawn(move || work.into_iter().for_each(|operation| operation()))?;
            Ok(Self(sender))
        }

        fn run<T: Send + 'static>(
            &self,
            allowance: Duration,
            description: &'static str,
            operation: impl FnOnce() -> Result<T> + Send + 'static,
        ) -> Result<Pending<T>> {
            let started = Instant::now();
            let (sender, receiver) = mpsc::sync_channel(1);
            self.0
                .send(Box::new(move || {
                    let result = operation();
                    let _ = sender.send((result, Instant::now()));
                }))
                .map_err(|_| Failure::unavailable("disk supervisor lost a helper thread"))?;
            Ok(Pending {
                receiver,
                started,
                deadline: started + allowance,
                description,
            })
        }
    }

    struct Pending<T> {
        receiver: mpsc::Receiver<(Result<T>, Instant)>,
        started: Instant,
        deadline: Instant,
        description: &'static str,
    }

    impl<T: Send + 'static> Pending<T> {
        /// Replace the allowance, still counted from the start.
        fn allow(&mut self, allowance: Duration) {
            self.deadline = self.started + allowance;
        }

        fn ready(&self) -> Result<Option<T>> {
            match self.receiver.try_recv() {
                // Bound the operation, not the supervisor's consumption time.
                // A sample completed on time may wait behind another final
                // check; accepting a genuinely late probe would erase its cap.
                Ok((result, completed)) if completed < self.deadline => result.map(Some),
                Ok(_) => Err(Failure::unavailable(self.description)),
                Err(mpsc::TryRecvError::Empty) if Instant::now() < self.deadline => Ok(None),
                Err(mpsc::TryRecvError::Empty) => Err(Failure::unavailable(self.description)),
                Err(mpsc::TryRecvError::Disconnected) => Err(Failure::unavailable(
                    "disk sampler terminated without a result",
                )),
            }
        }

        fn wait(self, heartbeat: &Heartbeat, signals: &SignalState) -> Result<T> {
            let allowance = self.deadline.saturating_duration_since(self.started);
            self.wait_while_allowed(heartbeat, signals, || allowance)
        }

        fn wait_while_allowed(
            mut self,
            heartbeat: &Heartbeat,
            signals: &SignalState,
            allowance: impl Fn() -> Duration,
        ) -> Result<T> {
            loop {
                heartbeat.progress(b'H')?;
                signals.check()?;
                self.allow(allowance());
                if let Some(result) = self.ready()? {
                    return Ok(result);
                }
                thread::sleep(TASK_POLL);
            }
        }
    }

    fn past_limit(mut overrun: Failure, limit: u64) -> Failure {
        overrun
            .detail
            .push_str(&format!("; its limit is {limit} bytes"));
        overrun
    }

    /// A request for a larger budget, made while the build keeps running.
    struct Extension {
        budget: u64,
        /// What stops the build if the ledger refuses.
        overrun: Failure,
        /// Whether the raise uses room that other builds have reserved.
        answer: Pending<bool>,
        withdrawn: Arc<AtomicBool>,
    }

    impl Extension {
        /// Ask for the budget in `reservation` instead of the present one.
        fn request(
            helper: &Helper,
            allowance: Duration,
            reservation: ledger::Reservation,
            counted: Option<ledger::Written>,
            scanner: &Arc<scan::Scanner>,
            overrun: Failure,
        ) -> Result<Self> {
            let budget = reservation.budget;
            let scanner = Arc::clone(scanner);
            let withdrawn = Arc::new(AtomicBool::new(false));
            let stop = Arc::clone(&withdrawn);
            // No heartbeat from here. It would tell the guardian that the
            // supervisor is well while that is stuck and the floor is reached.
            let answer = helper.run(allowance, "disk ledger answer deadline", move || {
                ledger::Registry::open(allowance)?.extend(
                    &reservation,
                    counted.as_ref(),
                    || scanner.sample(),
                    || {
                        if stop.load(Ordering::Relaxed) {
                            return Err(Failure::unavailable("the build has ended"));
                        }
                        Ok(())
                    },
                )
            })?;
            Ok(Self {
                budget,
                overrun,
                answer,
                withdrawn,
            })
        }

        /// The granted budget and whether it uses room that other builds have
        /// reserved, or nothing while the ledger has not answered.
        fn ready(&self) -> Result<Option<(u64, bool)>> {
            match self.answer.ready() {
                Ok(answer) => Ok(answer.map(|borrows| (self.budget, borrows))),
                Err(refusal) => {
                    let mut overrun = self.overrun.clone();
                    overrun
                        .detail
                        .push_str(&format!("; no larger budget: {refusal}"));
                    Err(overrun)
                }
            }
        }

        /// The build has ended and needs no answer. Only let the ledger finish a
        /// write that has begun: this process is about to exit.
        fn withdraw(self, heartbeat: &Heartbeat, signals: &SignalState) -> Result<()> {
            self.withdrawn.store(true, Ordering::Relaxed);
            while matches!(self.answer.ready(), Ok(None)) {
                heartbeat.progress(b'H')?;
                signals.check()?;
                thread::sleep(TASK_POLL);
            }
            Ok(())
        }
    }

    struct Owner {
        boot: String,
        start: String,
        group: u32,
        guardian: u32,
        controls: BTreeSet<u32>,
        scaffolding: ledger::Snapshot,
    }

    fn initialize(
        invocation: Invocation,
        heartbeat: Heartbeat,
        looked_up: &AtomicU64,
    ) -> Result<(Arc<scan::Scanner>, Owner)> {
        let boot = ledger::boot_identity()?;
        let snapshot = ledger::process_snapshot(&mut || heartbeat.progress(b'H'))?;
        let start = ledger::leader_start(heartbeat.group, &snapshot, &boot)?;
        let mut controls = BTreeSet::new();
        let mut parent = std::process::id();
        while let Some(record) = snapshot.get(&parent) {
            if record.group != heartbeat.group || !controls.insert(parent) {
                break;
            }
            parent = record.parent;
        }
        // Recorded before the workload is spawned, so nothing it starts can
        // join this set (bd-jp071).
        let scaffolding =
            ledger::scaffolding_roots(&snapshot, heartbeat.group, std::process::id(), &controls);
        let scanner = scan::Scanner::new(
            &invocation.target,
            &invocation.probes,
            &invocation.outputs,
            invocation.cargo.as_ref(),
            &boot,
            looked_up,
        )?;
        Ok((
            Arc::new(scanner),
            Owner {
                boot,
                start,
                group: heartbeat.group,
                guardian: heartbeat.guardian,
                controls,
                scaffolding,
            },
        ))
    }

    /// A progressing initial census may be slow. Arm only on first use and
    /// never grant additional time when a later census still finds writers.
    fn writer_exit_deadline(allowance: Duration) -> impl FnMut() -> Instant {
        let mut deadline = None;
        move || *deadline.get_or_insert_with(|| Instant::now() + allowance)
    }

    fn finish_descendants(
        owner: &Owner,
        heartbeat: &Heartbeat,
        mut exit_deadline: impl FnMut() -> Instant,
        mut census: impl FnMut() -> Result<ledger::Snapshot>,
    ) -> Result<()> {
        loop {
            heartbeat.progress(b'H')?;
            ledger::check_owner(owner.group, &owner.boot, &owner.start, owner.guardian)?;
            let snapshot = census()?;
            let supervisor = std::process::id();
            let descendants: Vec<_> = snapshot
                .values()
                .filter(|record| {
                    record.group == owner.group
                        && !owner.controls.contains(&record.pid)
                        && record.is_alive()
                        // Linux stops any member race-free through a pidfd
                        // and keeps the strict rule. macOS can only signal a
                        // PID, so launcher scaffolding that predates the
                        // workload (the scoped launch's watchdog) is left to
                        // its own shutdown and is not a writer (bd-jp071).
                        && (cfg!(target_os = "linux")
                            || !ledger::is_launcher_scaffolding(
                                record,
                                &snapshot,
                                &owner.scaffolding,
                                owner.group,
                                supervisor,
                            ))
                })
                .collect();
            if descendants.is_empty() {
                return Ok(());
            }
            let deadline = exit_deadline();
            for descendant in descendants {
                ledger::kill_descendant(descendant, owner.group)?;
            }
            if Instant::now() >= deadline {
                return Err(Failure::unavailable(
                    "background build writers did not stop",
                ));
            }
            thread::sleep(TASK_POLL);
        }
    }

    fn private_regular(file: &File) -> Result<()> {
        let info = file.metadata()?;
        if !info.is_file()
            || info.uid() != rustix::process::getuid().as_raw()
            || info.mode() & 0o077 != 0
        {
            return Err(Failure::unavailable("unsafe worker accounting file"));
        }
        Ok(())
    }

    fn claim_receipt(invocation: &Invocation) -> Result<bool> {
        let Some(path) = &invocation.receipt else {
            return Ok(false);
        };
        if invocation.receipt_initialized {
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
                .open(path)?;
            private_regular(&file)?;
            let mut bytes = Vec::new();
            (&mut file)
                .take((MAX_RECEIPT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes != format!("{}\n", invocation.marker).as_bytes() {
                return Err(Failure::unavailable(
                    "disk receipt initialization does not match this attempt",
                ));
            }
        } else {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(OFlags::NOFOLLOW.bits() as i32)
                .open(path)?;
            private_regular(&file)?;
        }
        Ok(true)
    }

    fn receipt_text(receipts: &[(String, Option<Value>)]) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        for (marker, value) in receipts {
            output.extend_from_slice(marker.as_bytes());
            if let Some(value) = value {
                serde_json::to_writer(&mut output, value)
                    .map_err(|error| Failure::unavailable(error.to_string()))?;
            }
            output.push(b'\n');
        }
        if output.len() > MAX_RECEIPT_BYTES {
            return Err(Failure::unavailable("disk receipt exceeds its size limit"));
        }
        Ok(output)
    }

    fn diagnostic_receipt(receipts: &[(String, Option<Value>)]) -> Result<Vec<u8>> {
        let mut bytes = receipt_text(receipts)?;
        // Workload stderr may finish without a newline. Keep protocol markers
        // on their own line even when this is the only surviving diagnostic.
        bytes.insert(0, b'\n');
        Ok(bytes)
    }

    fn persist_receipt(path: &Path, receipts: &[(String, Option<Value>)]) -> Result<()> {
        persist_receipt_with_directory_sync(path, receipts, File::sync_all)
    }

    fn persist_receipt_with_directory_sync(
        path: &Path,
        receipts: &[(String, Option<Value>)],
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<()> {
        let bytes = receipt_text(receipts)?;
        let parent = path
            .parent()
            .ok_or_else(|| Failure::unavailable("disk receipt has no parent"))?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::DIRECTORY.bits() as i32)
            .open(parent)?;
        let identity = directory.metadata()?;
        let mut file = tempfile::Builder::new()
            .prefix(".disk-receipt-")
            .tempfile_in(parent)?;
        file.write_all(&bytes)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(path)
            .map_err(|error| Failure::unavailable(error.to_string()))?;
        // Syncing the staged file does not make the rename durable. Keep this
        // barrier before complete diagnostics and the successful return to the
        // guardian. Stalled I/O here is bounded by the guardian's heartbeat
        // fence, or by persist_finished_receipt's own deadline.
        sync_directory(&directory)?;
        let named = std::fs::metadata(parent)?;
        if named.dev() != identity.dev() || named.ino() != identity.ino() {
            return Err(Failure::unavailable("disk receipt parent changed"));
        }
        Ok(())
    }

    /// Publish a finished workload's receipt while still reporting progress.
    /// One small durable write took 84 s on a worker with a saturated disk.
    /// Done on the supervisor's own thread, that silenced the heartbeat and
    /// the guardian killed a job that had already succeeded (bd-xwrmh).
    fn persist_finished_receipt(
        helper: &Helper,
        path: &Path,
        receipts: &[(String, Option<Value>)],
        allowance: Duration,
        heartbeat: &Heartbeat,
        signals: &SignalState,
        sync_directory: impl FnOnce(&File) -> io::Result<()> + Send + 'static,
    ) -> Result<()> {
        let path = path.to_owned();
        let receipts = receipts.to_vec();
        helper
            .run(allowance, "disk receipt deadline reached", move || {
                persist_receipt_with_directory_sync(&path, &receipts, sync_directory)
            })?
            .wait(heartbeat, signals)
    }

    /// Store a finished workload's receipt, then copy it to stderr for the
    /// client. Once the receipt is stored the guardian hears C at once, so
    /// it allows `timing.receipt` instead of the 3 s heartbeat. The copy is
    /// a write to a regular file on the worker's disk, which O_NONBLOCK does
    /// not make non-blocking. A guardian that stops the build in that write
    /// leaves the client a 137 against a complete receipt of 0, so a build
    /// that succeeded is reported unconfirmed (bd-moc3c). Without an owned
    /// receipt the copy is the only record, so C waits for it.
    fn finish_receipt(
        helper: &Helper,
        receipt: Option<&Path>,
        receipts: &[(String, Option<Value>)],
        timing: &Timing,
        heartbeat: &Heartbeat,
        signals: &SignalState,
        copy: impl FnOnce(&[u8]),
    ) -> Result<()> {
        let bytes = diagnostic_receipt(receipts)?;
        if let Some(path) = receipt {
            persist_finished_receipt(
                helper,
                path,
                receipts,
                timing.receipt,
                heartbeat,
                signals,
                File::sync_all,
            )?;
            // Best effort: the C after `supervise` returns still decides,
            // and its failure still revokes the group.
            let _ = heartbeat.deliver(b'C', timing.heartbeat);
        }
        copy(&bytes);
        Ok(())
    }

    fn failure_receipts(
        invocation: &Invocation,
        failure: &Failure,
        started: bool,
        accounting: Option<&scan::Accounting>,
        peak: Option<u64>,
    ) -> Vec<(String, Option<Value>)> {
        // CPU refusal is a prelaunch scheduling result. Keep its distinct
        // durable receipt; it must not become a disk incident or a statement
        // about an already running payload.
        if !started
            && matches!(failure.reason, "capacity_busy" | "monitor_unavailable")
            && let Some(cpu) = failure.cpu
        {
            let mut refusal = json!({
                "reason": failure.reason, "started": false,
                "requested_slots": cpu.requested_slots,
                "capacity_slots": cpu.capacity_slots,
                "reserved_slots": cpu.reserved_slots,
                "detail": failure.detail.chars().take(240).collect::<String>(),
            });
            // Older clients reject a field they do not know, but they never ask
            // for memory either.
            if let Some(memory) = cpu.memory {
                refusal["memory"] = json!(memory);
            }
            return vec![(
                format!("{}_CPU_BUDGET:", invocation.prefix()),
                Some(refusal),
            )];
        }
        let mut receipts = if failure.reason == "deadline" {
            vec![(invocation.prefix().to_owned(), None)]
        } else {
            // A failed output walk says nothing about filesystem capacity.
            // Preserve the last independent statvfs sample when available.
            let free = if failure.reason == "monitor_unavailable" {
                accounting
                    .and_then(scan::Accounting::last_free_bytes)
                    .unwrap_or(failure.free)
            } else {
                failure.free
            };
            // A later scan/probe failure may carry no allocation measurement.
            // Keep the peak already observed while this workload was running;
            // prelaunch accounting can never establish workload growth.
            let growth = if started {
                accounting.map_or(failure.growth, |accounting| {
                    failure.growth.max(accounting.peak_growth)
                })
            } else {
                0
            };
            let mut value = json!({
                "reason": failure.reason, "free_bytes": free, "growth_bytes": growth,
                "max_growth_bytes": invocation.budget, "min_free_bytes": invocation.floor,
                "started": started, "detail": failure.detail.chars().take(240).collect::<String>(),
                "peak_output_bytes": accounting.map(|accounting| accounting.peak_output).or(peak),
            });
            if failure.reason == "cold_required" {
                value["required_growth_bytes"] = json!(failure.required_growth_bytes);
            }
            vec![(invocation.marker.clone(), Some(value))]
        };
        if (started || failure.reason == "deadline")
            && let Some(accounting) = accounting
        {
            receipts.push((
                format!("{}_DISK_USAGE:", invocation.prefix()),
                Some(accounting.usage(false, None)),
            ));
        }
        receipts
    }

    fn exit_code(status: ExitStatus) -> i32 {
        status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
            .unwrap_or(EXIT_BUDGET)
    }

    /// Publishes what the build has written, on a thread of its own: a stalled
    /// disk may delay this hint, never the supervisor. It ends with the process.
    fn written_publisher(timing: Timing) -> Option<mpsc::SyncSender<ledger::Written>> {
        let (sender, receiver) = mpsc::sync_channel::<ledger::Written>(1);
        thread::Builder::new()
            .name("rch-disk-written".into())
            .spawn(move || {
                let Ok(registry) = ledger::Registry::open(timing.reservation_lock) else {
                    return;
                };
                for written in receiver {
                    // Without a record admission charges the whole budget, and
                    // an old one expires.
                    let _ = registry.publish_written(&written);
                }
            })
            .ok()?;
        Some(sender)
    }

    fn supervise(
        invocation: &Invocation,
        heartbeat: &Heartbeat,
        timing: Timing,
        signals: &SignalState,
    ) -> i32 {
        let mut started = false;
        let mut receipt_owned = false;
        let mut accounting = None;
        let mut initial_peak = None;
        let began = SystemTime::now();
        let operation = (|| -> Result<i32> {
            receipt_owned = claim_receipt(invocation)?;
            scan::validate_warm_policy(invocation.warm.as_ref(), invocation.budget)?;
            scan::validate_cargo_cache_plan(invocation.cargo.as_ref(), invocation.cargo_required)?;
            // Work of one kind never overlaps, so no more threads are needed.
            let sampler = Helper::new("rch-disk-sample")?;
            let walker = Helper::new("rch-disk-walk")?;
            let asker = Helper::new("rch-disk-ledger")?;
            let initial_invocation = invocation.clone();
            let initial_heartbeat = heartbeat.clone();
            let looked_up = Arc::new(AtomicU64::new(0));
            let counter = Arc::clone(&looked_up);
            let (scanner, owner) = walker
                .run(
                    timing.scan,
                    rch_common::BuildDiskBudget::PROBE_DEADLINE,
                    move || initialize(initial_invocation, initial_heartbeat, &counter),
                )?
                .wait_while_allowed(heartbeat, signals, || {
                    timing.first_scan_allowance(looked_up.load(Ordering::Relaxed))
                })?;
            initial_peak = Some(scanner.baseline_output_bytes());
            accounting = Some(scan::Accounting::new(
                invocation.budget,
                invocation.floor,
                &scanner,
                invocation.warm.as_ref(),
                invocation.strict,
            )?);
            let mut reservation = ledger::Reservation {
                boot: owner.boot.clone(),
                group: owner.group,
                leader_start: owner.start.clone(),
                devices: scanner.devices.clone(),
                budget: invocation.budget,
                floor: invocation.floor,
                cpu: None,
                memory: None,
                takes_over: invocation.hold.clone(),
                overlay_pool: invocation.overlay_pool.clone(),
            };
            let (cpu_slots, source_upload) = (invocation.cpu_slots, invocation.source_upload);
            let memory = invocation.memory;
            let admitted_scanner = Arc::clone(&scanner);
            let admission_heartbeat = heartbeat.clone();
            let admission_start = invocation.benchmark_request.map(|_| Instant::now());
            let (admission, written, admitted) = asker
                .run(
                    timing.admission,
                    rch_common::BuildDiskBudget::PROBE_DEADLINE,
                    move || {
                        // Reads the worker's own slot limit from a disk that
                        // may stall, so not on the supervisor's thread.
                        reservation.cpu = match cpu_slots {
                            Some(slots) => Some(ledger::CpuReservation::for_worker(slots)?),
                            None if source_upload => {
                                Some(ledger::CpuReservation::for_source_upload()?)
                            }
                            None => None,
                        };
                        reservation.memory = memory.map(ledger::MemoryReservation::for_worker);
                        let admission = ledger::Registry::open(timing.reservation_lock)?.admit(
                            &reservation,
                            || admitted_scanner.sample(),
                            || admission_heartbeat.progress(b'H'),
                        )?;
                        let written = ledger::Written::new(&reservation, &admission);
                        Ok((admission, written, reservation))
                    },
                )?
                .wait(heartbeat, signals)?;
            let admission_elapsed = admission_start.map(|start| start.elapsed());
            let accounting = accounting.as_mut().expect("initialized accounting");
            accounting.admit(admission.free, admission.floors, admission.sampled_at);
            let written = written.and_then(|written| Some((written, written_publisher(timing)?)));
            if !invocation.source_upload {
                accounting.elsewhere = scan::Elsewhere::watch(&scanner, owner.group, began);
                accounting.memory = ledger::BuildMemory::watch(owner.group);
            }
            let mut command = Command::new(&invocation.command[0]);
            command
                .args(&invocation.command[1..])
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .envs(rch_common::MANAGED_CARGO_ENV);
            signals.check()?;
            // Mark potentially started BEFORE spawn. A partial exec handoff or
            // interruption must never become permission to replay a workload.
            started = true;
            // A full heartbeat pipe may coalesce H, but must never lose S:
            // the guardian needs the shorter running-workload deadline before
            // any command can start.
            heartbeat.deliver(b'S', timing.heartbeat)?;
            let execution_started = Instant::now();
            // This returns only when the command's program has been loaded, and
            // that may come from a stalled disk.
            let mut child = sampler
                .run(
                    timing.start,
                    "the command did not start in time",
                    move || Ok(command.spawn()?),
                )?
                .wait(heartbeat, signals)?;
            if invocation.script_descriptor {
                nix::unistd::close(4).map_err(|error| Failure::unavailable(error.to_string()))?;
            }
            let sample = |accounting: &scan::Accounting| {
                let scanner = Arc::clone(&scanner);
                sampler.run(
                    timing.free_allowance(accounting, Instant::now()),
                    "free-space telemetry deadline",
                    move || scanner.sample(),
                )
            };
            let scan = |accounting: &mut scan::Accounting| {
                accounting.begin_output_walk();
                let scanner = Arc::clone(&scanner);
                walker.run(
                    timing.scan_allowance(accounting),
                    "output scan deadline",
                    move || {
                        let began = Instant::now();
                        scanner.scan().map(|walk| (walk, began.elapsed()))
                    },
                )
            };
            // The build cannot be replayed, so a slow disk gets the same time
            // here as for a late free-space sample.
            let extend = |accounting: &scan::Accounting, overrun: Failure| {
                let Some(limit) = invocation.growth_limit else {
                    return Err(overrun);
                };
                let Some(budget) = accounting.larger_budget(limit) else {
                    return Err(past_limit(overrun, limit));
                };
                let counted = (written.as_ref().zip(accounting.counted()))
                    .and_then(|((written, _), (bytes, free))| written.counted(*bytes, free));
                let reservation = ledger::Reservation {
                    budget,
                    ..admitted.clone()
                };
                Extension::request(
                    &asker,
                    timing.late_free,
                    reservation,
                    counted,
                    &scanner,
                    overrun,
                )
            };
            let mut extension: Option<Extension> = None;
            let mut free = sample(accounting)?;
            let mut output = Some(scan(&mut *accounting)?);
            let mut last_walk = (Instant::now(), Duration::ZERO);
            let status = loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                heartbeat.progress(b'H')?;
                signals.check()?;
                ledger::check_owner(owner.group, &owner.boot, &owner.start, owner.guardian)?;
                if !invocation.timeout.is_zero()
                    && execution_started.elapsed() >= invocation.timeout
                {
                    return Err(Failure::new(
                        "deadline",
                        0,
                        0,
                        "remote execution deadline reached",
                    ));
                }
                if let Some((samples, at)) = free.ready()? {
                    accounting.observe_free(samples, at)?;
                    accounting.make_way()?;
                    free = sample(accounting)?;
                }
                if let Some(pending) = output.as_mut() {
                    // Each newer free-space sample decides this again.
                    pending.allow(timing.scan_allowance(accounting));
                    if let Some((observation, took)) = pending.ready()? {
                        match accounting.observe_output(observation) {
                            Err(overrun) if overrun.reason == "growth" => {
                                extension = Some(extend(accounting, overrun)?);
                            }
                            result => result?,
                        }
                        if let Some((written, publisher)) = &written
                            && let Some((bytes, free)) = accounting.written()
                            && let Some(counted) = written.counted(*bytes, free)
                        {
                            // Still busy with an earlier count: the next walk
                            // brings a newer one.
                            let _ = publisher.try_send(counted);
                        }
                        output = None;
                        last_walk = (Instant::now(), took);
                    }
                }
                if let Some(pending) = &extension
                    && let Some((budget, borrows)) = pending.ready()?
                {
                    accounting.raise_budget(budget, borrows);
                    extension = None;
                }
                // Each newer free-space sample decides this again, too: a
                // build that may be over its budget is walked at once.
                if output.is_none()
                    && extension.is_none()
                    && last_walk.0.elapsed() >= walk_pause(last_walk.1, accounting.walk_cover())
                {
                    output = Some(scan(&mut *accounting)?);
                }
                thread::sleep(POLL);
            };
            // End at the supervisor's wait observation, before descendant
            // cleanup, the final disk walk and publishing the receipt.
            let execution_elapsed = invocation
                .benchmark_request
                .map(|_| execution_started.elapsed());
            finish_descendants(
                &owner,
                heartbeat,
                writer_exit_deadline(timing.finalization),
                || ledger::process_snapshot(&mut || heartbeat.progress(b'H')),
            )?;
            let (samples, at) = free.wait(heartbeat, signals)?;
            accounting.observe_free(samples, at)?;
            if let Some(extension) = extension {
                extension.withdraw(heartbeat, signals)?;
            }
            // Every writer has stopped, so there is nothing left to ask the
            // ledger for, and a refusal would only discard a finished build.
            let settle = |accounting: &mut scan::Accounting, observation| {
                let Err(overrun) = accounting.observe_output(observation) else {
                    return Ok(());
                };
                match invocation.growth_limit {
                    Some(limit) if overrun.reason == "growth" => {
                        if accounting.settle_finished(limit) {
                            return Ok(());
                        }
                        Err(past_limit(overrun, limit))
                    }
                    _ => Err(overrun),
                }
            };
            if let Some(mut output) = output {
                output.allow(timing.scan_allowance(accounting));
                settle(accounting, output.wait(heartbeat, signals)?.0)?;
            }
            let (last_walk, _) = scan(&mut *accounting)?.wait(heartbeat, signals)?;
            settle(accounting, last_walk)?;
            // Only a new probe AFTER stopped writers and the final scan can
            // attest the terminal filesystem floor.
            let (samples, at) = sample(accounting)?.wait(heartbeat, signals)?;
            accounting.observe_free(samples, at)?;
            let code = exit_code(status);
            let mut usage = accounting.usage(true, Some(code));
            if let Some(wait) = rch_common::process_identity::SupervisorWait::observe(status)
                && wait.shell_status() == Some(code)
            {
                usage["wait_v1"] = json!(wait);
                if let (Some(request), Some(admission), Some(execution)) = (
                    invocation.benchmark_request,
                    admission_elapsed,
                    execution_elapsed,
                ) && let (Ok(admission_ns), Ok(execution_ns)) = (
                    u64::try_from(admission.as_nanos()),
                    u64::try_from(execution.as_nanos()),
                ) {
                    usage["worker_timing_v1"] = json!({
                        "request": request, "admission_ns": admission_ns, "execution_ns": execution_ns,
                    });
                }
            }
            let receipts = vec![(format!("{}_DISK_USAGE:", invocation.prefix()), Some(usage))];
            finish_receipt(
                &sampler,
                receipt_owned.then(|| invocation.receipt.as_deref().expect("owned receipt")),
                &receipts,
                &timing,
                heartbeat,
                signals,
                diagnostic,
            )?;
            Ok(code)
        })();
        match operation {
            Ok(code) => code,
            Err(failure) => {
                let receipts = failure_receipts(
                    invocation,
                    &failure,
                    started,
                    accounting.as_ref(),
                    initial_peak,
                );
                // Failure diagnostics precede possibly blocked fsync. They
                // cannot acknowledge completion; the guardian still fences it.
                if let Ok(bytes) = diagnostic_receipt(&receipts) {
                    diagnostic(&bytes);
                }
                if receipt_owned {
                    let _ = persist_receipt(
                        invocation.receipt.as_ref().expect("owned receipt"),
                        &receipts,
                    );
                }
                if started {
                    kill_group(heartbeat.group);
                }
                EXIT_BUDGET
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::ffi::OsStringExt as _;

        fn arguments(plan: Value) -> Vec<OsString> {
            [
                "1048576".into(),
                "0".into(),
                "RCH_TEST_DISK_BUDGET:".into(),
                "/outputs".into(),
                plan.to_string(),
                "tracked".into(),
                "/bin/true".into(),
            ]
            .into_iter()
            .map(OsString::from)
            .collect()
        }

        fn plan() -> Value {
            json!({"probe": ["/outputs"], "output": ["/outputs"], "receipt": null})
        }

        fn scanner_of(target: &Path) -> scan::Scanner {
            let probes = [target.to_owned()];
            scan::Scanner::new(target, &probes, &[], None, "boot", &AtomicU64::new(0)).unwrap()
        }

        /// bd-xehux.3: a client whose machine or network died sends nothing,
        /// not even the end of its session.
        #[test]
        fn held_room_ends_with_its_client_or_its_purpose() {
            let kept = |silence, held: bool| {
                let (alive, client) = mpsc::channel();
                alive.send(()).unwrap();
                let since = Instant::now();
                keep_hold(&client, silence, || held);
                drop(alive);
                since.elapsed()
            };
            let long = Duration::from_secs(3600);
            assert!(kept(long, false) < HOLD_POLL, "the build has the room");
            let silent = Duration::from_millis(100);
            assert!(kept(silent, true) >= silent);
            let (alive, client) = mpsc::channel();
            drop(alive);
            keep_hold(&client, long, || true);
        }

        #[test]
        fn holding_room_takes_the_arguments_of_a_build_without_a_command() {
            let mut argv = arguments(plan());
            argv[5] = "hold".into();
            assert!(Invocation::parse(&argv).is_err(), "it runs no command");
            argv.pop();
            let parsed = Invocation::parse(&argv).unwrap();
            assert!(parsed.hold_only && parsed.command.is_empty());
            argv[5] = "tracked".into();
            assert!(Invocation::parse(&argv).is_err());
            assert!(!Invocation::parse(&arguments(plan())).unwrap().hold_only);
        }

        /// bd-vc7ab: without an answer in time the build is stopped for its
        /// growth, and the message says what was missing.
        #[test]
        fn a_request_for_a_larger_budget_ends_at_its_deadline() {
            let (hold, held) = mpsc::channel::<()>();
            let extension = Extension {
                budget: 12,
                overrun: Failure::new("growth", 0, 9, "outgrew"),
                answer: Helper::new("test")
                    .unwrap()
                    .run(
                        Duration::from_millis(50),
                        "disk ledger answer deadline",
                        move || {
                            let _ = held.recv();
                            Ok(false)
                        },
                    )
                    .unwrap(),
                withdrawn: Arc::new(AtomicBool::new(false)),
            };
            let refused = loop {
                match extension.ready() {
                    Ok(None) => thread::sleep(Duration::from_millis(5)),
                    Ok(Some((budget, _))) => panic!("nobody granted {budget}"),
                    Err(refused) => break refused,
                }
            };
            assert_eq!((refused.reason, refused.growth), ("growth", 9));
            assert_eq!(
                refused.detail,
                "outgrew; no larger budget: monitor_unavailable: disk ledger answer deadline"
            );
            drop(hold);
        }

        /// bd-5hrwy: the first scan of a large output runs on while it gets on,
        /// and ends early where nothing answers.
        #[test]
        fn the_first_scan_may_take_longer_only_while_it_gets_on() {
            let timing = Timing {
                scan: Duration::from_millis(300),
                late_scan: Duration::from_millis(3_000),
                ..Timing::from_environment().unwrap()
            };
            let (reader, writer) = crate::pipe_cloexec(true).unwrap();
            let _guardian_end = File::from(reader);
            let heartbeat = Heartbeat {
                writer: Arc::new(File::from(writer)),
                guardian: rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32,
                group: own_group().unwrap(),
            };
            let signals = SignalState::new().unwrap();
            // Entries looked up every 50 ms, in a scan that needs 1 s.
            let scan = |entries: u64| {
                let looked_up = Arc::new(AtomicU64::new(0));
                let counter = Arc::clone(&looked_up);
                let helper = Helper::new("test").unwrap();
                let slow = helper.run(timing.scan, "too slow", move || {
                    for _ in 0..20 {
                        thread::sleep(Duration::from_millis(50));
                        counter.fetch_add(entries, Ordering::Relaxed);
                    }
                    Ok(())
                });
                slow.unwrap().wait_while_allowed(&heartbeat, &signals, || {
                    timing.first_scan_allowance(looked_up.load(Ordering::Relaxed))
                })
            };
            assert_eq!(
                scan(SCAN_PERIOD_ENTRIES).map_err(|late| late.detail),
                Ok(())
            );
            let began = Instant::now();
            assert_eq!(scan(10).unwrap_err().detail, "too slow");
            assert!(began.elapsed() < Duration::from_millis(900));
            assert_eq!(timing.first_scan_allowance(0), timing.scan);
            assert_eq!(timing.first_scan_allowance(u64::MAX), timing.late_scan);
        }

        /// bd-o9wqe: a slow walk rests longer, but never past the time that the
        /// last walk covers.
        #[test]
        fn slow_output_walks_rest_longer_only_while_the_last_one_covers_the_build() {
            let millis = Duration::from_millis;
            for (walk, pause) in [
                (Duration::ZERO, SCAN_INTERVAL),
                (millis(100), SCAN_INTERVAL),
                (millis(700), millis(14_000)),
                (millis(1_500), MAX_SCAN_INTERVAL),
                (millis(300_000), MAX_SCAN_INTERVAL),
            ] {
                assert_eq!(walk_pause(walk, Duration::MAX), pause, "{walk:?}");
                assert_eq!(walk_pause(walk, Duration::ZERO), SCAN_INTERVAL, "{walk:?}");
            }
            // The cover is counted from the start of the walk.
            assert_eq!(walk_pause(millis(700), millis(9_700)), millis(9_000));
            assert_eq!(walk_pause(millis(8_000), millis(9_700)), SCAN_INTERVAL);
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        #[test]
        fn slow_first_writer_census_preserves_exit_window() {
            use std::os::unix::process::CommandExt as _;

            // Never run the supervisor's writer cleanup in the test runner's
            // process group. Only the private group leader can enter the test.
            const CHILD: &str = "RCH_TEST_PRIVATE_WRITER_CENSUS";
            if std::env::var_os(CHILD).is_none() {
                let output = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "disk_supervisor::unix::tests::slow_first_writer_census_preserves_exit_window",
                        "--test-threads=1",
                    ])
                    .env(CHILD, "1")
                    .process_group(0)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed;"));
                return;
            }
            let group = own_group().unwrap();
            assert_eq!(group, std::process::id());
            let guardian = rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32;
            let heartbeat = Heartbeat {
                writer: Arc::new(File::options().write(true).open("/dev/null").unwrap()),
                guardian,
                group,
            };
            let boot = ledger::boot_identity().unwrap();
            let snapshot = ledger::process_snapshot(&mut || heartbeat.progress(b'H')).unwrap();
            let owner = Owner {
                start: ledger::leader_start(group, &snapshot, &boot).unwrap(),
                boot,
                guardian,
                group,
                controls: BTreeSet::from([group]),
                scaffolding: ledger::Snapshot::new(),
            };
            for early in [true, false] {
                // A real pipe writer remains alive until the pidfd signal.
                // Its private pipe also closes if this test unexpectedly exits.
                let mut writer = Command::new("/usr/bin/yes")
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                writer
                    .stdout
                    .as_mut()
                    .unwrap()
                    .read_exact(&mut [0])
                    .unwrap();
                let mut deadline = writer_exit_deadline(Duration::from_secs(2));
                if early {
                    // Negative control: the historical order charged the
                    // first census against the entire writer exit window.
                    deadline();
                }
                let mut calls = 0;
                let result = finish_descendants(&owner, &heartbeat, deadline, || {
                    calls += 1;
                    if calls == 1 {
                        for _ in 0..24 {
                            thread::sleep(Duration::from_millis(100));
                            heartbeat.progress(b'H')?;
                        }
                    }
                    let snapshot = ledger::process_snapshot(&mut || heartbeat.progress(b'H'))?;
                    if calls == 1 {
                        let record = &snapshot[&writer.id()];
                        assert_eq!(record.group, group);
                        assert!(record.is_alive());
                    }
                    Ok(snapshot)
                });
                if early {
                    let failure = result.unwrap_err();
                    assert_eq!(failure.detail, "background build writers did not stop");
                    assert_eq!(calls, 1);
                } else {
                    result.unwrap();
                    assert!(calls >= 2, "success requires an empty follow-up census");
                }
                let limit = Instant::now() + Duration::from_secs(5);
                while writer.try_wait().unwrap().is_none() {
                    assert!(Instant::now() < limit, "writer survived cleanup");
                    thread::sleep(TASK_POLL);
                }
                assert_eq!(writer.wait().unwrap().signal(), Some(Signal::KILL.as_raw()));
            }
        }

        #[test]
        fn command_arguments_remain_bytes_and_zero_floor_remains_valid() {
            let mut argv = arguments(plan());
            let binary = OsString::from_vec(b"literal argument\xff\n".to_vec());
            argv.push(binary.clone());
            let parsed = Invocation::parse(&argv).unwrap();
            assert_eq!(parsed.floor, 0);
            assert_eq!(parsed.command, [OsString::from("/bin/true"), binary]);
            assert!(!parsed.standalone);
            assert!(parsed.timeout.is_zero());
            assert!(parsed.cpu_slots.is_none());
            let mut cpu = plan();
            cpu["cpu_slots"] = json!(u32::MAX);
            assert_eq!(
                Invocation::parse(&arguments(cpu)).unwrap().cpu_slots,
                Some(u32::MAX)
            );
        }

        /// bd-ljbuy: the pool is only passed on, so one that this version does
        /// not understand costs the hint, not the build.
        #[test]
        fn an_unreadable_overlay_pool_is_left_out_and_never_refuses_a_build() {
            for (value, reported) in [
                (json!("0123abcd"), Some("0123abcd")),
                (Value::Null, None),
                (json!(1_234_567), None),
                (json!(""), None),
                (json!("0123ABCD"), None),
                (json!("0123abcd0"), None),
            ] {
                let mut candidate = plan();
                candidate["overlay_pool"] = value;
                let parsed = Invocation::parse(&arguments(candidate.clone())).unwrap();
                assert_eq!(parsed.overlay_pool.as_deref(), reported, "{candidate}");
            }
            let parsed = Invocation::parse(&arguments(plan())).unwrap();
            assert_eq!(parsed.overlay_pool, None);
        }

        #[test]
        fn malformed_plans_and_integer_domains_refuse_before_execution() {
            let base = plan();
            for (field, value) in [
                ("probe", json!([])),
                ("output", json!(["relative"])),
                ("output", json!(["/bad\u{0}path"])),
                ("receipt", json!("relative")),
                ("timeout_seconds", json!(true)),
                ("timeout_seconds", json!(-1)),
                ("timeout_seconds", json!(1.0)),
                ("receipt_initialized", Value::Null),
                ("require_incremental_tracking", json!(1)),
                ("cargo_cache_required", json!("yes")),
                ("source_upload", json!(1)),
                ("cpu_slots", Value::Null),
                ("cpu_slots", json!(0)),
                ("cpu_slots", json!(-1)),
                ("cpu_slots", json!(1.0)),
                ("cpu_slots", json!("1")),
                ("cpu_slots", json!(true)),
                ("cpu_slots", json!(u64::from(u32::MAX) + 1)),
                ("memory", Value::Null),
                ("memory", json!(1)),
                ("memory", json!({"bytes": 0, "required": true})),
                ("memory", json!({"bytes": 1.5, "required": true})),
                ("memory", json!({"bytes": 1})),
                ("memory", json!({"required": true})),
                ("growth_limit_bytes", Value::Null),
                ("growth_limit_bytes", json!(1.5)),
                ("growth_limit_bytes", json!("2097152")),
                // Not above the budget of 1 MiB.
                ("growth_limit_bytes", json!(1_048_576)),
                ("growth_limit_bytes", json!(i64::MAX as u64 + 1)),
                ("hold", Value::Null),
                ("hold", json!({"boot": "b", "group": 5})),
                (
                    "hold",
                    json!({"boot": "b", "group": -5, "leader_start": "1"}),
                ),
            ] {
                let mut candidate = base.clone();
                candidate[field] = value;
                assert!(Invocation::parse(&arguments(candidate)).is_err(), "{field}");
            }
            for budget in ["0", "-1", "9223372036854775808", "18446744073709551616"] {
                let mut argv = arguments(base.clone());
                argv[0] = budget.into();
                assert!(Invocation::parse(&argv).is_err(), "{budget}");
            }
            for marker in ["plain", "RCH TEST_DISK_BUDGET:", "RCH\n_DISK_BUDGET:"] {
                let mut argv = arguments(base.clone());
                argv[2] = marker.into();
                assert!(Invocation::parse(&argv).is_err(), "{marker:?}");
            }
        }

        #[test]
        fn cpu_refusal_has_one_distinct_durable_prelaunch_receipt() {
            let invocation = Invocation::parse(&arguments(plan())).unwrap();
            let mut failure = Failure::new("capacity_busy", 0, 0, "all CPUs are reserved");
            failure.cpu = Some(ledger::CpuRefusal {
                requested_slots: 2,
                capacity_slots: 4,
                reserved_slots: 3,
                memory: Some(ledger::MemoryRefusal {
                    requested_bytes: 9,
                    capacity_bytes: 30,
                    reserved_bytes: 22,
                }),
            });
            let receipts = failure_receipts(&invocation, &failure, false, None, None);
            assert_eq!(receipts[0].0, "RCH_TEST_CPU_BUDGET:");
            assert_eq!(
                receipts[0].1.as_ref().unwrap()["memory"],
                json!({"requested_bytes": 9, "capacity_bytes": 30, "reserved_bytes": 22})
            );
            failure.cpu.as_mut().unwrap().memory = None;
            let receipts = failure_receipts(&invocation, &failure, false, None, Some(10));
            assert_eq!(receipts.len(), 1);
            assert_eq!(receipts[0].0, "RCH_TEST_CPU_BUDGET:");
            let value = receipts[0].1.as_ref().unwrap();
            assert_eq!(value["reason"], "capacity_busy");
            assert_eq!(value["started"], false);
            assert_eq!(value["requested_slots"], 2);
            assert_eq!(value["capacity_slots"], 4);
            assert_eq!(value["reserved_slots"], 3);
            // A client older than the field would not understand the refusal.
            assert_eq!(value.get("memory"), None);
            let directory = tempfile::tempdir().unwrap().keep();
            let path = directory.join("receipt");
            persist_receipt(&path, &receipts).unwrap();
            let bytes = std::fs::read(path).unwrap();
            assert_eq!(bytes, receipt_text(&receipts).unwrap());
            assert!(!String::from_utf8(bytes).unwrap().contains("_DISK_BUDGET:"));
            failure.reason = "monitor_unavailable";
            failure.cpu = Some(ledger::CpuRefusal {
                requested_slots: 2,
                capacity_slots: 0,
                reserved_slots: 0,
                memory: None,
            });
            let receipts = failure_receipts(&invocation, &failure, false, None, None);
            assert_eq!(receipts.len(), 1);
            assert_eq!(receipts[0].0, "RCH_TEST_CPU_BUDGET:");
            assert_eq!(
                receipts[0].1.as_ref().unwrap()["reason"],
                "monitor_unavailable"
            );
        }

        #[test]
        fn initialized_receipt_is_exact_private_and_cannot_replay_completion() {
            let fixture = tempfile::tempdir().unwrap().keep();
            let receipt = fixture.join("receipt");
            let mut value = plan();
            value["receipt"] = json!(receipt);
            let mut invocation = Invocation::parse(&arguments(value)).unwrap();
            assert!(claim_receipt(&invocation).unwrap());
            assert!(
                claim_receipt(&invocation).is_err(),
                "exclusive attempt creation"
            );
            invocation.receipt_initialized = true;
            assert!(
                claim_receipt(&invocation).is_err(),
                "an empty existing file is no handoff"
            );
            std::fs::write(&receipt, b"RCH_TEST_DISK_BUDGET:\n").unwrap();
            assert!(claim_receipt(&invocation).unwrap());
            persist_receipt(
                &receipt,
                &[(
                    "RCH_TEST_DISK_USAGE:".into(),
                    Some(json!({"complete": true})),
                )],
            )
            .unwrap();
            assert!(
                claim_receipt(&invocation).is_err(),
                "an earlier result cannot authorize another attempt"
            );
            let alias = fixture.join("alias");
            std::os::unix::fs::symlink(&receipt, &alias).unwrap();
            invocation.receipt = Some(alias);
            assert!(
                claim_receipt(&invocation).is_err(),
                "never follow a receipt symlink"
            );
        }

        #[test]
        fn receipt_diagnostics_are_line_delimited_and_oversize_is_not_published() {
            let fixture = tempfile::tempdir().unwrap().keep();
            let receipt = fixture.join("receipt");
            std::fs::write(&receipt, b"previous receipt").unwrap();
            let receipts = [(
                "RCH_TEST_DISK_USAGE:".into(),
                Some(json!({"complete":true,"exit_code":17})),
            )];
            let bytes = diagnostic_receipt(&receipts).unwrap();
            assert!(bytes.starts_with(b"\nRCH_TEST_DISK_USAGE:{"));
            assert!(bytes.ends_with(b"}\n"));
            let oversized = [(
                "RCH_TEST_DISK_BUDGET:".into(),
                Some(json!({"detail":"x".repeat(MAX_RECEIPT_BYTES)})),
            )];
            assert!(persist_receipt(&receipt, &oversized).is_err());
            assert_eq!(std::fs::read(&receipt).unwrap(), b"previous receipt");
        }

        #[test]
        fn monitor_failure_receipt_uses_capacity_sample_without_replacing_measured_refusals() {
            let fixture = tempfile::tempdir().unwrap();
            let target = fixture.path().canonicalize().unwrap();
            let scanner = scanner_of(&target);
            let mut accounting = scan::Accounting::new(1 << 20, 0, &scanner, None, false).unwrap();
            let invocation = Invocation::parse(&arguments(plan())).unwrap();
            let unknown = Failure::unavailable("output scan failed");
            let receipts = failure_receipts(&invocation, &unknown, true, Some(&accounting), None);
            assert_eq!(receipts[0].1.as_ref().unwrap()["free_bytes"], 0);

            let (samples, at) = scanner.sample().unwrap();
            let free = *samples.values().min().unwrap();
            assert!(free > 0);
            let floors = samples.keys().map(|device| (*device, 0)).collect();
            accounting.admit(samples, floors, at);
            let receipts = failure_receipts(&invocation, &unknown, true, Some(&accounting), None);
            assert_eq!(receipts[0].1.as_ref().unwrap()["free_bytes"], free);
            assert_eq!(receipts[1].1.as_ref().unwrap()["complete"], false);

            let measured = Failure::new("free_floor", 7, 19, "measured floor reached");
            let receipts = failure_receipts(&invocation, &measured, true, Some(&accounting), None);
            assert_eq!(receipts[0].1.as_ref().unwrap()["free_bytes"], 7);
            assert_eq!(receipts[0].1.as_ref().unwrap()["growth_bytes"], 19);
        }

        #[test]
        fn monitor_failure_receipt_retains_observed_growth_without_charging_the_old_pool() {
            let fixture = tempfile::tempdir().unwrap();
            let target = fixture.path().canonicalize().unwrap();
            std::fs::write(target.join("retained"), vec![0x5a; 80 * 1024]).unwrap();
            let scanner = scanner_of(&target);
            let mut accounting = scan::Accounting::new(1 << 20, 0, &scanner, None, false).unwrap();
            let output = target.join("new-output");
            std::fs::write(&output, vec![0x6b; 16 * 1024]).unwrap();
            let allocated = std::fs::metadata(&output).unwrap().blocks() * 512;
            assert!(allocated > 0);
            accounting.observe_output(scanner.scan().unwrap()).unwrap();
            let observed = accounting.peak_growth;
            assert!(observed >= allocated);
            assert!(accounting.peak_output > observed);

            let invocation = Invocation::parse(&arguments(plan())).unwrap();
            let unavailable = Failure::unavailable("later output scan failed");
            assert_eq!(unavailable.growth, 0);
            let receipts =
                failure_receipts(&invocation, &unavailable, true, Some(&accounting), None);
            let failure = receipts[0].1.as_ref().unwrap();
            assert_eq!(failure["growth_bytes"], observed);
            assert_eq!(failure["peak_output_bytes"], accounting.peak_output);
            assert_eq!(failure["started"], true);
            let usage = receipts[1].1.as_ref().unwrap();
            assert_eq!(usage["peak_growth_bytes"], observed);
            assert_eq!(usage["complete"], false);

            let larger = Failure::new("growth", 0, observed + 1, "newer allocation observation");
            let receipts = failure_receipts(&invocation, &larger, true, Some(&accounting), None);
            assert_eq!(
                receipts[0].1.as_ref().unwrap()["growth_bytes"],
                observed + 1
            );
            let prelaunch = failure_receipts(&invocation, &larger, false, Some(&accounting), None);
            assert_eq!(prelaunch.len(), 1);
            assert_eq!(prelaunch[0].1.as_ref().unwrap()["growth_bytes"], 0);
            assert_eq!(prelaunch[0].1.as_ref().unwrap()["started"], false);
        }

        #[test]
        fn receipt_publication_waits_for_directory_durability() {
            let fixture = tempfile::tempdir().unwrap().keep();
            let receipt = fixture.join("receipt");
            std::fs::write(&receipt, b"previous receipt").unwrap();
            let receipts = vec![(
                "RCH_TEST_DISK_USAGE:".into(),
                Some(json!({"complete": true, "exit_code": 17})),
            )];
            let expected = receipt_text(&receipts).unwrap();
            let (entered, entry) = mpsc::sync_channel(1);
            let (release, released) = mpsc::sync_channel(1);
            let (finished, completion) = mpsc::sync_channel(1);
            let published = receipt.clone();
            let publisher = thread::spawn(move || {
                let result =
                    persist_receipt_with_directory_sync(&published, &receipts, |directory| {
                        let observed = (
                            std::fs::read(&published)?,
                            std::fs::metadata(&published)?.mode() & 0o777,
                            directory.metadata()?.is_dir(),
                        );
                        entered.send(observed).unwrap();
                        released
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(|_| io::Error::other("test directory barrier timed out"))?;
                        directory.sync_all()
                    });
                finished.send(result).unwrap();
            });
            let observed = entry.recv_timeout(Duration::from_secs(5)).unwrap();
            let premature = completion.try_recv();
            release.send(()).unwrap();
            let result = completion.recv_timeout(Duration::from_secs(5)).unwrap();
            publisher.join().unwrap();

            assert!(
                matches!(premature, Err(mpsc::TryRecvError::Empty)),
                "publication returned before its directory barrier"
            );
            assert_eq!(observed.0, expected, "the barrier follows the final rename");
            assert_eq!(observed.1, 0o600);
            assert!(observed.2);
            result.unwrap();
            assert_eq!(std::fs::read(&receipt).unwrap(), expected);
        }

        #[test]
        fn receipt_publication_refuses_failed_or_replaced_directory_barriers() {
            let fixture = tempfile::tempdir().unwrap().keep();
            let parent = fixture.join("attempt");
            std::fs::create_dir(&parent).unwrap();
            let receipt = parent.join("receipt");
            let receipts = [(
                "RCH_TEST_DISK_USAGE:".into(),
                Some(json!({"complete": true, "exit_code": 0})),
            )];
            let expected = receipt_text(&receipts).unwrap();
            let failed = persist_receipt_with_directory_sync(&receipt, &receipts, |_| {
                Err(io::Error::other("injected directory sync failure"))
            })
            .unwrap_err();
            assert!(failed.detail.contains("injected directory sync failure"));
            assert_eq!(
                std::fs::read(&receipt).unwrap(),
                expected,
                "visible renamed bytes alone cannot confirm durability"
            );

            let retained = fixture.join("retained-attempt");
            let changed = persist_receipt_with_directory_sync(&receipt, &receipts, |directory| {
                std::fs::rename(&parent, &retained)?;
                std::fs::create_dir(&parent)?;
                directory.sync_all()
            })
            .unwrap_err();
            assert_eq!(changed.detail, "disk receipt parent changed");
            assert!(!receipt.exists());
            assert_eq!(std::fs::read(retained.join("receipt")).unwrap(), expected);
        }

        #[test]
        fn stalled_finished_receipt_keeps_the_heartbeat_alive() {
            let fixture = tempfile::tempdir().unwrap().keep();
            let receipt = fixture.join("receipt");
            let receipts = vec![(
                "RCH_TEST_DISK_USAGE:".into(),
                Some(json!({"complete": true, "exit_code": 0})),
            )];
            let (reader, writer) = crate::pipe_cloexec(true).unwrap();
            // The guardian holds its end open for the supervisor's whole life.
            let guardian_end = File::from(reader);
            let mut progress = guardian_end.try_clone().unwrap();
            let heartbeat = Heartbeat {
                writer: Arc::new(File::from(writer)),
                guardian: rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32,
                group: own_group().unwrap(),
            };
            let signals = SignalState::new().unwrap();

            // The directory sync finishes only after the guardian's end of the
            // pipe has received progress sent while that sync was blocked.
            persist_finished_receipt(
                &Helper::new("test").unwrap(),
                &receipt,
                &receipts,
                Duration::from_secs(10),
                &heartbeat,
                &signals,
                move |directory| {
                    let mut drained = [0; 4096];
                    while progress.read(&mut drained).is_ok_and(|count| count > 0) {}
                    let limit = Instant::now() + Duration::from_secs(5);
                    let mut received = 0;
                    while received < 3 {
                        if Instant::now() >= limit {
                            return Err(io::Error::other("no heartbeat during a stalled sync"));
                        }
                        received += progress.read(&mut drained).unwrap_or(0);
                        thread::sleep(TASK_POLL);
                    }
                    directory.sync_all()
                },
            )
            .unwrap();
            drop(guardian_end);
            assert_eq!(
                std::fs::read(&receipt).unwrap(),
                receipt_text(&receipts).unwrap()
            );
        }

        #[test]
        fn stalled_finished_receipt_is_still_bounded() {
            let fixture = tempfile::tempdir().unwrap().keep();
            let heartbeat = Heartbeat {
                writer: Arc::new(File::options().write(true).open("/dev/null").unwrap()),
                guardian: rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32,
                group: own_group().unwrap(),
            };
            let (release, released) = mpsc::sync_channel::<()>(1);
            let failure = persist_finished_receipt(
                &Helper::new("test").unwrap(),
                &fixture.join("receipt"),
                &[(
                    "RCH_TEST_DISK_USAGE:".into(),
                    Some(json!({"complete": true, "exit_code": 0})),
                )],
                Duration::from_millis(200),
                &heartbeat,
                &SignalState::new().unwrap(),
                move |_| {
                    // Unblocks when the test drops its end.
                    let _ = released.recv_timeout(Duration::from_secs(5));
                    Ok(())
                },
            )
            .unwrap_err();
            drop(release);
            assert_eq!(failure.detail, "disk receipt deadline reached");
        }

        /// The guardian hears C before a finished build's stored receipt is
        /// copied to stderr, so a copy that waits for a stalled disk is not
        /// held to the 3 s heartbeat (bd-moc3c). Without an owned receipt the
        /// copy is the only record, so C still waits for it.
        #[test]
        fn the_guardian_hears_c_before_a_stored_receipt_is_copied() {
            let fixture = tempfile::tempdir().unwrap();
            let receipts = vec![(
                "RCH_TEST_DISK_USAGE:".into(),
                Some(json!({"complete": true, "exit_code": 0})),
            )];
            let timing = Timing::from_environment().unwrap();
            let signals = SignalState::new().unwrap();
            for owned in [true, false] {
                let (reader, writer) = crate::pipe_cloexec(true).unwrap();
                let mut guardian_end = File::from(reader);
                let heartbeat = Heartbeat {
                    writer: Arc::new(File::from(writer)),
                    guardian: rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32,
                    group: own_group().unwrap(),
                };
                let receipt = fixture.path().join(format!("receipt-{owned}"));
                let mut copied = None;
                finish_receipt(
                    &Helper::new("test").unwrap(),
                    owned.then_some(receipt.as_path()),
                    &receipts,
                    &timing,
                    &heartbeat,
                    &signals,
                    |bytes| {
                        let mut heard = Vec::new();
                        let mut chunk = [0; 4096];
                        while let Ok(count) = guardian_end.read(&mut chunk)
                            && count > 0
                        {
                            heard.extend_from_slice(&chunk[..count]);
                        }
                        copied = Some((bytes.to_vec(), heard.contains(&b'C')));
                    },
                )
                .unwrap();
                let (bytes, heard_c) = copied.expect("the receipt is copied");
                assert_eq!(bytes, diagnostic_receipt(&receipts).unwrap());
                assert_eq!(heard_c, owned, "owned receipt: {owned}");
                assert_eq!(receipt.exists(), owned);
            }
        }

        /// bd-4sytm: a supervisor that has reported the end of its work may
        /// take long to exit. Without that report its silence still counts.
        #[test]
        fn a_slow_exit_after_the_end_of_the_work_keeps_the_result() {
            let timing = |receipt| Timing {
                heartbeat: Duration::from_millis(200),
                receipt,
                ..Timing::from_environment().unwrap()
            };
            let watched = |reported: &[u8], timing: Timing| {
                let (reader, writer) = crate::pipe_cloexec(true).unwrap();
                rustix::io::write(&writer, reported).unwrap();
                let mut supervisor = Command::new("/bin/sh")
                    .args(["-c", "sleep 1; exit 7"])
                    .spawn()
                    .unwrap();
                let result = watch(
                    &mut supervisor,
                    &mut File::from(reader),
                    rustix::process::getppid(),
                    &timing,
                    &SignalState::new().unwrap(),
                );
                supervisor.wait().unwrap();
                result
            };
            let long = Duration::from_secs(60);
            assert_eq!(watched(b"HSHC", timing(long)).unwrap(), 7);
            for (reported, allowed) in [(&b"HSH"[..], long), (b"HSHC", Duration::from_millis(400))]
            {
                let revoked = watched(reported, timing(allowed)).unwrap_err();
                assert_eq!(revoked.reason, "heartbeat_timeout");
                assert!(revoked.started);
            }
        }

        #[test]
        fn sampler_deadline_bounds_completion_without_expiring_queued_evidence() {
            let deadline = Instant::now();
            for (completed, accepted) in [
                (deadline - Duration::from_millis(1), true),
                (deadline + Duration::from_millis(1), false),
            ] {
                let (sender, receiver) = mpsc::sync_channel(1);
                sender.send((Ok(17), completed)).unwrap();
                let pending = Pending {
                    receiver,
                    started: deadline,
                    deadline,
                    description: "probe deadline",
                };
                let result = pending.ready();
                if accepted {
                    assert_eq!(result.unwrap(), Some(17));
                } else {
                    assert_eq!(result.unwrap_err().detail, "probe deadline");
                }
            }
        }

        #[test]
        fn late_evidence_stops_a_running_build_only_when_the_disk_may_be_at_risk() {
            const GIB: u64 = 1024 * 1024 * 1024;
            let timing = Timing::from_environment().unwrap();
            let root = tempfile::tempdir().unwrap();
            let target = std::fs::canonicalize(root.path()).unwrap();
            let scanner = scanner_of(&target);
            let device = *scanner.devices.first().unwrap();
            let now = Instant::now();
            // 32 GiB budget, 10 GiB floor; free space at admission and now.
            for (admitted, free, late_probe, late_walk) in [
                (7_400, 7_397, true, true),
                // Plenty of room, but the disk lost more than this build's
                // budget: only a finished walk can say who took it.
                (7_400, 7_360, true, false),
                // Within budget, but 11 GiB can reach the floor within 1 s.
                (14, 11, false, true),
            ] {
                let mut accounting =
                    scan::Accounting::new(32 * GIB, 10 * GIB, &scanner, None, false).unwrap();
                let started = now.checked_sub(timing.scan).unwrap();
                accounting.admit(
                    [(device, admitted * GIB)].into(),
                    [(device, 10 * GIB)].into(),
                    started,
                );
                accounting
                    .observe_free([(device, free * GIB)].into(), now)
                    .unwrap();

                let probe = timing.free_allowance(&accounting, now);
                assert_eq!(
                    probe,
                    if late_probe {
                        timing.late_free
                    } else {
                        timing.free
                    },
                    "{admitted} -> {free} GiB"
                );

                // A walk still running just past its normal deadline.
                let (_sender, receiver) = mpsc::sync_channel::<(Result<u8>, Instant)>(1);
                let mut walk = Pending {
                    receiver,
                    started,
                    deadline: now,
                    description: "output scan deadline",
                };
                walk.allow(timing.scan_allowance(&accounting));
                match walk.ready() {
                    Ok(None) => assert!(late_walk, "{admitted} -> {free} GiB"),
                    Err(failure) => {
                        assert!(!late_walk, "{admitted} -> {free} GiB");
                        assert_eq!(failure.detail, "output scan deadline");
                    }
                    Ok(Some(_)) => unreachable!("the walk never finished"),
                }
            }

            // bd-q2po3: once a complete walk has proved this build's growth,
            // the disk's earlier losses to other builds no longer cut a later
            // walk short; losses since that walk began still do.
            for (after_walk, late_walk) in [(7_358, true), (7_320, false)] {
                let mut accounting =
                    scan::Accounting::new(32 * GIB, 10 * GIB, &scanner, None, false).unwrap();
                let started = now.checked_sub(timing.scan).unwrap();
                accounting.admit(
                    [(device, 7_400 * GIB)].into(),
                    [(device, 10 * GIB)].into(),
                    started,
                );
                accounting
                    .observe_free([(device, 7_360 * GIB)].into(), now)
                    .unwrap();
                assert_eq!(timing.scan_allowance(&accounting), timing.scan);
                accounting.begin_output_walk();
                accounting.observe_output(scanner.scan().unwrap()).unwrap();
                accounting
                    .observe_free(
                        [(device, after_walk * GIB)].into(),
                        now + Duration::from_secs(10),
                    )
                    .unwrap();
                assert_eq!(
                    timing.scan_allowance(&accounting),
                    if late_walk {
                        timing.late_scan
                    } else {
                        timing.scan
                    },
                    "{after_walk} GiB free after the walk"
                );
            }
        }
    }
}
