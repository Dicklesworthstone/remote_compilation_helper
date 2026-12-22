//! Explicit host-local admission of complete Cargo process trees.
//!
//! This helper reserves ONE durable root credit, attaches a self-exec
//! trampoline to a newly created cgroup before Cargo can start, and returns
//! the credit only after reaping Cargo and observing `populated 0`. A child
//! which calls setsid remains in the cgroup. Crashes and uncertain cleanup
//! leave the existing HostBudget substrate's durable quarantine intact.
//!
//! This is a local root-count limit, not a worker CPU grant, a fleet lease,
//! or a replacement jobserver. Cargo's raw argv/environment, inherited
//! jobserver descriptors, terminal streams, cwd and process group survive.
//! The launcher explicitly opts in; absent configuration still execs Cargo.
//! The delegation and budget are trusted same-user local state. Deliberate
//! cgroup migration by that user is outside this cooperative admission domain.

use crate::host_budget::HostBudget;
use rustix::fs::{Mode, OFlags, fstatfs, openat};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const BUDGET_ENV: &str = "CARGO_RABS_ROOT_BUDGET_DIR";
pub const CAPACITY_ENV: &str = "CARGO_RABS_ROOT_CAPACITY";
pub const CGROUP_ENV: &str = "CARGO_RABS_ROOT_CGROUP";
pub const ACTIVE_ENV: &str = "CARGO_RABS_ROOT_ACTIVE";
/// Internal self-exec entry; attachment runs before the worker runtime starts.
pub const WORKER_ATTACH_ARG: &str = "--attach-worker-cgroup";
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";
const CGROUP2_MAGIC: i64 = 0x6367_7270;
const MAX_CONTROL_BYTES: u64 = 64 * 1024;
const POLL: Duration = Duration::from_millis(20);
const GRACE: Duration = Duration::from_secs(2);
const CLEANUP_BUDGET: Duration = Duration::from_secs(10);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[derive(Debug)]
struct Config {
    budget: PathBuf,
    capacity: u32,
    cgroup: PathBuf,
}

fn absolute_path(value: OsString) -> io::Result<PathBuf> {
    let path = PathBuf::from(value);
    if !path.is_absolute()
        || path == Path::new("/")
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid(
            "root-admission paths must be ordinary absolute paths",
        ));
    }
    Ok(path)
}

impl Config {
    fn from_values(values: [Option<OsString>; 3]) -> io::Result<Self> {
        let [Some(budget), Some(capacity), Some(cgroup)] = values else {
            return Err(invalid(format!(
                "{BUDGET_ENV}, {CAPACITY_ENV} and {CGROUP_ENV} are required together"
            )));
        };
        let text = capacity
            .to_str()
            .ok_or_else(|| invalid("root capacity must be canonical decimal"))?;
        let capacity: u32 = text
            .parse()
            .map_err(|_| invalid("root capacity must be from 1 to 4096"))?;
        if capacity == 0 || capacity > 4096 || capacity.to_string() != text {
            return Err(invalid(
                "root capacity must be canonical decimal from 1 to 4096",
            ));
        }
        let budget = absolute_path(budget)?;
        let cgroup = absolute_path(cgroup)?;
        if cgroup == Path::new(CGROUP_MOUNT) || !cgroup.starts_with(CGROUP_MOUNT) {
            return Err(invalid(
                "root cgroup must be an explicitly delegated child of /sys/fs/cgroup",
            ));
        }
        if budget.starts_with(CGROUP_MOUNT) {
            return Err(invalid(
                "durable root budget must be on a local state filesystem, outside cgroupfs",
            ));
        }
        Ok(Self {
            budget,
            capacity,
            cgroup,
        })
    }

    fn from_environment() -> io::Result<Self> {
        if std::env::var_os(ACTIVE_ENV).is_some() {
            return Err(invalid(
                "nested cargo-rabs root admission is unsupported; use ordinary Cargo inside the admitted tree",
            ));
        }
        Self::from_values([
            std::env::var_os(BUDGET_ENV),
            std::env::var_os(CAPACITY_ENV),
            std::env::var_os(CGROUP_ENV),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
}

impl Identity {
    fn of(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

fn open_directory_components(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(invalid("cgroup path must be absolute"));
    }
    let mut directory = File::open("/")?;
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => {
                directory = File::from(openat(
                    &directory,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?);
            }
            _ => return Err(invalid("cgroup path contains a non-normal component")),
        }
    }
    Ok(directory)
}

fn open_directory(path: &Path) -> io::Result<File> {
    let directory = open_directory_components(path)?;
    if fstatfs(&directory)?.f_type as i64 != CGROUP2_MAGIC {
        return Err(invalid(
            "root delegation must be on a real cgroup-v2 filesystem",
        ));
    }
    Ok(directory)
}

fn control(directory: &File, name: &str, write: bool) -> io::Result<File> {
    Ok(File::from(openat(
        directory,
        name,
        (if write {
            OFlags::WRONLY
        } else {
            OFlags::RDONLY
        }) | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
            | OFlags::NONBLOCK,
        Mode::empty(),
    )?))
}

fn read_bounded(mut file: &File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONTROL_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONTROL_BYTES {
        return Err(invalid("cgroup control value exceeds the read bound"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("cgroup control value is not UTF-8"))
}

fn populated(text: &str) -> io::Result<bool> {
    if !text.ends_with('\n') {
        return Err(invalid("incomplete cgroup.events"));
    }
    let mut value = None;
    for line in text.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() != 2 {
            return Err(invalid("malformed cgroup.events"));
        }
        if fields[0] == "populated" {
            if value.is_some() {
                return Err(invalid("duplicate cgroup populated field"));
            }
            value = Some(match fields[1] {
                "0" => false,
                "1" => true,
                _ => return Err(invalid("invalid cgroup populated value")),
            });
        }
    }
    value.ok_or_else(|| invalid("cgroup.events lacks populated evidence"))
}

struct Cgroup {
    path: PathBuf,
    directory: File,
    identity: Identity,
    events: File,
    kill: File,
}

impl Cgroup {
    fn create(root: &Path) -> io::Result<Self> {
        let parent = open_directory(root)?;
        let parent_identity = Identity::of(&parent)?;
        if read_bounded(&control(&parent, "cgroup.type", false)?)?.trim() != "domain" {
            return Err(invalid(
                "root admission requires a cgroup-v2 domain delegation",
            ));
        }
        // Names are allocation identities only; create_dir is exclusive. Never
        // reopen an old attempt or infer ownership from a PID in its name.
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("clock precedes allocation epoch"))?
            .as_nanos();
        let name = format!("rabs-root-{}-{nonce}", std::process::id());
        rustix::fs::mkdirat(&parent, &name, Mode::RWXU)?;
        let path = root.join(name);
        if Identity::of(&open_directory(root)?)? != parent_identity {
            return Err(invalid("delegated root changed during creation"));
        }
        let directory = open_directory(&path)?;
        let identity = Identity::of(&directory)?;
        let events = control(&directory, "cgroup.events", false)?;
        let kill = control(&directory, "cgroup.kill", true)?;
        // Open write authority before reserving or spawning; a read-only or
        // incomplete delegation refuses without running a Cargo command.
        let _procs = control(&directory, "cgroup.procs", true)?;
        let group = Self {
            path,
            directory,
            identity,
            events,
            kill,
        };
        if group.populated()? {
            return Err(invalid("new root cgroup unexpectedly contains processes"));
        }
        Ok(group)
    }

    fn validate(&self) -> io::Result<()> {
        if Identity::of(&open_directory(&self.path)?)? != self.identity
            || Identity::of(&self.directory)? != self.identity
        {
            return Err(invalid(
                "root cgroup identity changed; capacity remains quarantined",
            ));
        }
        Ok(())
    }

    fn populated(&self) -> io::Result<bool> {
        self.validate()?;
        populated(&read_bounded(&self.events)?)
    }

    fn kill(&mut self) -> io::Result<()> {
        self.validate()?;
        self.kill.write_all(b"1\n")
    }

    fn signal(&self, signal: Signal, leader: Pid) -> io::Result<()> {
        self.validate()?;
        let raw = read_bounded(&control(&self.directory, "cgroup.procs", false)?)?;
        for line in raw.lines() {
            let pid = line
                .parse::<i32>()
                .ok()
                .and_then(Pid::from_raw)
                .ok_or_else(|| invalid("invalid cgroup process id"))?;
            if pid == leader {
                // The owner retains its leader pidfd before the trampoline
                // can attach; send through that descriptor exactly once.
                continue;
            }
            let descriptor = match pidfd_open(pid, PidfdFlags::empty()) {
                Ok(descriptor) => descriptor,
                Err(rustix::io::Errno::SRCH) => continue,
                Err(error) => return Err(error.into()),
            };
            // A proc-list PID can be recycled before pidfd_open. Verify the
            // pinned process still belongs to this group before sending it a
            // graceful signal; cgroup.kill is the bounded final tree cleanup.
            match process_cgroup(pid.as_raw_nonzero().get()) {
                Ok(path) if path == self.path => {}
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
            match pidfd_send_signal(&descriptor, signal) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

fn signal_owned(descriptor: &rustix::fd::OwnedFd, signal: Signal) -> io::Result<()> {
    match pidfd_send_signal(descriptor, signal) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn process_cgroup(pid: i32) -> io::Result<PathBuf> {
    let text = read_bounded(&File::open(format!("/proc/{pid}/cgroup"))?)?;
    let mut lines = text.lines();
    let line = lines
        .next()
        .ok_or_else(|| invalid("missing process cgroup"))?;
    if lines.next().is_some() {
        return Err(invalid("root admission requires unified cgroup v2"));
    }
    let path = line
        .strip_prefix("0::/")
        .ok_or_else(|| invalid("invalid process cgroup"))?;
    absolute_path(Path::new(CGROUP_MOUNT).join(path).into_os_string())
}

/// A read-only, descriptor-pinned control directory. Ancestor observations
/// never acquire authority to kill, migrate processes or remove that ancestor.
pub(crate) struct CgroupControl {
    path: PathBuf,
    directory: File,
    identity: Identity,
}

impl CgroupControl {
    fn open(path: &Path, require_cgroup: bool) -> io::Result<Self> {
        let directory = if require_cgroup {
            open_directory(path)?
        } else {
            open_directory_components(path)?
        };
        let identity = Identity::of(&directory)?;
        Ok(Self {
            path: path.to_owned(),
            directory,
            identity,
        })
    }

    #[cfg(test)]
    pub(crate) fn fixture(path: &Path) -> io::Result<Self> {
        Self::open(path, false)
    }

    pub(crate) fn verify_identity(&self) -> io::Result<()> {
        if Identity::of(&self.directory)? != self.identity
            || Identity::of(&open_directory_components(&self.path)?)? != self.identity
        {
            return Err(invalid("worker cgroup identity changed"));
        }
        Ok(())
    }

    pub(crate) fn read_control(&self, name: &str) -> io::Result<String> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'.' || byte == b'_')
        {
            return Err(invalid("invalid cgroup control name"));
        }
        self.verify_identity()?;
        let result = control(&self.directory, name, false).and_then(|file| read_bounded(&file));
        self.verify_identity()?;
        result
    }
}

/// Cleanup ownership for one freshly created attempt. Counter tests may use
/// ordinary private directories; actual admission separately requires cgroup2.
/// No cleanup falls back to a pathname after the pinned identity is lost.
pub(crate) struct PinnedCgroupCleanup {
    control: CgroupControl,
    parent: CgroupControl,
    name: OsString,
}

impl PinnedCgroupCleanup {
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| invalid("cgroup has no parent"))?;
        let name = path
            .file_name()
            .ok_or_else(|| invalid("cgroup has no basename"))?
            .to_owned();
        let pin = Self {
            parent: CgroupControl::open(parent, false)?,
            control: CgroupControl::open(path, false)?,
            name,
        };
        pin.verify_identity()?;
        Ok(pin)
    }

    pub(crate) fn verify_identity(&self) -> io::Result<()> {
        self.parent.verify_identity()?;
        self.control.verify_identity()?;
        let child = File::from(openat(
            &self.parent.directory,
            &self.name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        if Identity::of(&child)? != self.control.identity {
            return Err(invalid(
                "worker cgroup name no longer denotes its owned directory",
            ));
        }
        Ok(())
    }

    pub(crate) fn read_control(&self, name: &str) -> io::Result<String> {
        self.control.read_control(name)
    }

    pub(crate) fn ancestor_controls(&self) -> io::Result<Vec<CgroupControl>> {
        self.verify_identity()?;
        if !self.control.path.starts_with(CGROUP_MOUNT) {
            return Err(invalid(
                "worker cgroup lies outside the mounted cgroup hierarchy",
            ));
        }
        let mut controls = Vec::new();
        for path in self.control.path.ancestors() {
            if controls.len() >= 64 {
                return Err(invalid("worker cgroup ancestry exceeds the control bound"));
            }
            controls.push(CgroupControl::open(path, true)?);
            if path == Path::new(CGROUP_MOUNT) {
                self.verify_identity()?;
                return Ok(controls);
            }
        }
        Err(invalid(
            "worker cgroup ancestry did not reach its mounted root",
        ))
    }

    pub(crate) fn cleanup(&self) -> Vec<String> {
        let cleanup = (|| {
            self.verify_identity()?;
            match control(&self.control.directory, "cgroup.kill", true) {
                Ok(mut kill) => kill.write_all(b"1\n")?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            self.verify_identity()?;
            // Names are exclusive attempt allocations in trusted coordinator
            // state. Do not re-resolve ancestor pathnames for removal.
            rustix::fs::unlinkat(
                &self.parent.directory,
                &self.name,
                rustix::fs::AtFlags::REMOVEDIR,
            )
            .map_err(io::Error::from)
        })();
        cleanup
            .err()
            .map(|error| error.to_string())
            .into_iter()
            .collect()
    }
}

fn parse_attachment_identity(device: &OsString, inode: &OsString) -> io::Result<Identity> {
    let parse = |value: &OsString| -> io::Result<u64> {
        value
            .to_str()
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| invalid("invalid attachment identity"))
    };
    Ok(Identity {
        device: parse(device)?,
        inode: parse(inode)?,
    })
}

fn attach_current_process(path: &Path, expected: Identity) -> io::Result<()> {
    if !path.starts_with(CGROUP_MOUNT) || path == Path::new(CGROUP_MOUNT) {
        return Err(invalid("attachment requires a child cgroup"));
    }
    let directory = open_directory(path)?;
    if Identity::of(&directory)? != expected {
        return Err(invalid("attachment cgroup identity changed"));
    }
    control(&directory, "cgroup.procs", true)?
        .write_all(format!("{}\n", std::process::id()).as_bytes())?;
    let observed = open_directory(&process_cgroup(std::process::id() as i32)?)?;
    if Identity::of(&observed)? != expected || Identity::of(&open_directory(path)?)? != expected {
        return Err(invalid("cgroup attachment was not enforced"));
    }
    Ok(())
}

fn worker_receipt(pid: u32, group: Identity) -> String {
    format!(
        "rabs-worker-cgroup-admission-v1\n{pid}\n{}\n{}\n",
        group.device, group.inode
    )
}

fn open_worker_receipt(path: &Path, expected: Identity) -> io::Result<File> {
    let file = File::from(openat(
        rustix::fs::CWD,
        path,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || Identity::of(&file)? != expected
    {
        return Err(invalid("worker admission receipt identity changed"));
    }
    Ok(file)
}

fn verify_worker_receipt(
    file: &File,
    receipt_identity: Identity,
    pid: u32,
    group: Identity,
    exit_code: Option<i32>,
) -> io::Result<()> {
    // The receipt proves attachment, not a successful exec. The trampoline
    // reserves 127 for infrastructure failure, including an exec failure whose
    // receipt invalidation itself failed. Conservatively decline a user command
    // returning that conventional command-not-found status as well.
    if exit_code == Some(127) {
        return Err(invalid("worker attachment or command resolution failed"));
    }
    if Identity::of(file)? != receipt_identity || read_bounded(file)? != worker_receipt(pid, group)
    {
        return Err(invalid(
            "worker cgroup admission was not proven for this process",
        ));
    }
    Ok(())
}

// Only an executable that dispatches the internal mode at process startup may
// re-execute itself on behalf of a library caller.
static WORKER_EXECUTABLE: std::sync::OnceLock<&'static Path> = std::sync::OnceLock::new();

/// Dispatch worker attachment before starting threads or parsing ordinary
/// options. Embedders using worker cgroup limits must call this at startup.
pub fn initialize_worker_launcher() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == WORKER_ATTACH_ARG) {
        worker_attach_main_entry(args.collect());
    }
    // The kernel resolves this to the running executable's inode, even when
    // an installer has atomically replaced or unlinked its former pathname.
    WORKER_EXECUTABLE.get_or_init(|| Path::new("/proc/self/exe"));
}

fn worker_executable() -> io::Result<&'static Path> {
    WORKER_EXECUTABLE
        .get()
        .copied()
        .ok_or_else(|| invalid("worker cgroup launcher was not initialized at executable startup"))
}

/// The parent retains this owner until the managed process and both output
/// drains finish. The receipt is outside every mounted source/output subtree.
pub(crate) struct WorkerAttachment {
    group: Cgroup,
    receipt: tempfile::NamedTempFile,
    receipt_identity: Identity,
}

impl WorkerAttachment {
    pub(crate) fn prepare(path: &Path, private_receipts: &Path) -> io::Result<Self> {
        let directory = open_directory(path)?;
        let identity = Identity::of(&directory)?;
        let group = Cgroup {
            path: path.to_owned(),
            events: control(&directory, "cgroup.events", false)?,
            kill: control(&directory, "cgroup.kill", true)?,
            directory,
            identity,
        };
        if group.populated()? {
            return Err(invalid("new worker cgroup unexpectedly contains processes"));
        }
        let _procs = control(&group.directory, "cgroup.procs", true)?;
        let receipt = tempfile::Builder::new()
            .prefix("worker-cgroup-admission-")
            .tempfile_in(private_receipts)?;
        let receipt_identity = Identity::of(receipt.as_file())?;
        Ok(Self {
            group,
            receipt,
            receipt_identity,
        })
    }

    pub(crate) fn wrap_argv(&self, argv: &mut Vec<OsString>) -> io::Result<()> {
        self.group.validate()?;
        if argv.is_empty() {
            return Err(invalid("worker attachment requires a command"));
        }
        let mut wrapped = vec![
            worker_executable()?.as_os_str().to_owned(),
            WORKER_ATTACH_ARG.into(),
            self.group.path.clone().into_os_string(),
            self.group.identity.device.to_string().into(),
            self.group.identity.inode.to_string().into(),
            self.receipt.path().as_os_str().to_owned(),
            self.receipt_identity.device.to_string().into(),
            self.receipt_identity.inode.to_string().into(),
            "--".into(),
        ];
        wrapped.append(argv);
        *argv = wrapped;
        Ok(())
    }

    /// Reap/drain is the caller's first barrier; this checks the wider kernel
    /// tree before host capacity can be released. Return true if descendants
    /// outlived the ordinary process-group proof and had to be killed.
    pub(crate) fn settle(&mut self) -> io::Result<bool> {
        if !self.group.populated()? {
            return Ok(false);
        }
        self.group.kill()?;
        let deadline = Instant::now() + CLEANUP_BUDGET;
        while self.group.populated()? {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "worker cgroup descendants did not drain; host capacity remains quarantined",
                ));
            }
            std::thread::sleep(POLL);
        }
        Ok(true)
    }

    pub(crate) fn verify_admission(&self, pid: u32, exit_code: Option<i32>) -> io::Result<()> {
        self.group.validate()?;
        let _receipt = open_worker_receipt(self.receipt.path(), self.receipt_identity)?;
        verify_worker_receipt(
            self.receipt.as_file(),
            self.receipt_identity,
            pid,
            self.group.identity,
            exit_code,
        )
    }
}

fn worker_attach_and_exec_with(
    args: &[OsString],
    attach: impl FnOnce(&Path, Identity) -> io::Result<()>,
) -> io::Result<()> {
    if args.len() < 8 || args[6] != "--" {
        return Err(invalid("invalid internal worker attachment command"));
    }
    let group = absolute_path(args[0].clone())?;
    let group_identity = parse_attachment_identity(&args[1], &args[2])?;
    let receipt_path = absolute_path(args[3].clone())?;
    let receipt_identity = parse_attachment_identity(&args[4], &args[5])?;
    let mut receipt = open_worker_receipt(&receipt_path, receipt_identity)?;
    if receipt.metadata()?.len() != 0 {
        return Err(invalid("worker admission receipt is not fresh"));
    }
    // The trampoline has not spawned any child. Only after the kernel confirms
    // this process's membership may exec enter bubblewrap and the user program.
    attach(&group, group_identity)?;
    receipt.write_all(worker_receipt(std::process::id(), group_identity).as_bytes())?;
    let error = Command::new(&args[7]).args(&args[8..]).exec();
    // CLOEXEC closes the receipt on success. A returned exec is infrastructure
    // failure; make the exact admission record unusable before exiting.
    let _ = receipt.write_all(b"exec-failed\n");
    Err(error)
}

/// Run the internal trampoline before creating a runtime, threads or workers.
pub fn worker_attach_main_entry(args: Vec<OsString>) -> ! {
    let error = worker_attach_and_exec_with(&args, attach_current_process)
        .expect_err("successful worker attachment exec does not return");
    eprintln!("rabs-wkr: cgroup attachment/exec: {error}");
    std::process::exit(127);
}

struct Signals {
    value: Arc<AtomicUsize>,
    registrations: Vec<signal_hook::SigId>,
}

impl Signals {
    fn install() -> io::Result<Self> {
        let mut signals = Self {
            value: Arc::new(AtomicUsize::new(0)),
            registrations: Vec::new(),
        };
        for signal in [SIGINT, SIGTERM, SIGHUP, SIGQUIT] {
            signals
                .registrations
                .push(signal_hook::flag::register_usize(
                    signal,
                    Arc::clone(&signals.value),
                    signal as usize,
                )?);
        }
        Ok(signals)
    }

    fn requested(&self) -> usize {
        self.value.load(Ordering::SeqCst)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

/// Drop never releases an armed credit. It tries to stop owned effects; an
/// incomplete proof remains quarantined even if OS locks are later released.
struct Running {
    child: Option<Child>,
    group: Cgroup,
    complete: bool,
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.group.kill();
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let until = Instant::now() + Duration::from_secs(1);
                while matches!(child.try_wait(), Ok(None)) && Instant::now() < until {
                    std::thread::sleep(POLL);
                }
            }
        }
        if self.group.populated().is_ok_and(|populated| !populated) {
            // Kernel removes only an empty cgroup. There is no recursive file
            // cleanup or unlink of arbitrary user state behind this path.
            let _ = fs::remove_dir(&self.group.path);
        }
    }
}

fn requested_signal(value: usize) -> Signal {
    match value as i32 {
        SIGINT => Signal::INT,
        SIGHUP => Signal::HUP,
        SIGQUIT => Signal::QUIT,
        _ => Signal::TERM,
    }
}

fn supervise(config: &Config, command: &[OsString], signals: &Signals) -> io::Result<ExitStatus> {
    let group = Cgroup::create(&config.cgroup)?;
    let mut running = Running {
        child: None,
        group,
        complete: false,
    };
    let budget = HostBudget::open_root_count(&config.budget, config.capacity)?;
    let mut lease = budget.acquire(1, || signals.requested() != 0)?;
    lease.arm(running.group.identity.inode)?;
    if signals.requested() != 0 {
        lease.abandon_unstarted()?;
        return Ok(ExitStatus::from_raw(signals.requested() as i32));
    }
    let mut child = Command::new(std::env::current_exe()?);
    child
        .arg("--attach")
        .arg(&running.group.path)
        .arg(running.group.identity.device.to_string())
        .arg(running.group.identity.inode.to_string())
        .arg("--")
        .args(command)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    // Preserve the parent's group: inherited terminal access and jobserver
    // descriptors are Cargo's. Cgroup membership provides tree containment.
    running.child = Some(child.spawn()?);
    let leader = Pid::from_raw(running.child.as_ref().expect("spawned child retained").id() as i32)
        .ok_or_else(|| invalid("spawned Cargo trampoline has an invalid PID"))?;
    // Child has not been reaped, so its PID cannot be recycled before opening
    // this descriptor. It remains safe after reaping as well. Cancellation
    // must reach a trampoline which has not yet entered the new cgroup.
    let (leader_descriptor, mut status) = match pidfd_open(leader, PidfdFlags::empty()) {
        Ok(descriptor) => (Some(descriptor), None),
        Err(rustix::io::Errno::SRCH) => {
            let status = running
                .child
                .as_mut()
                .expect("spawned child retained")
                .try_wait()?
                .ok_or_else(|| {
                    invalid("Cargo disappeared before pidfd ownership was established")
                })?;
            (None, Some(status))
        }
        Err(error) => return Err(error.into()),
    };
    let mut stopping = None;
    let mut killed = false;
    loop {
        if status.is_none() {
            status = running
                .child
                .as_mut()
                .expect("spawned child retained")
                .try_wait()?;
        }
        let requested = signals.requested();
        if requested != 0 && stopping.is_none() {
            stopping = Some(Instant::now());
            // Unsupported pidfds or an unreadable process list trigger the
            // same cgroup-wide cleanup through Running's guard, not PID kills.
            let signal = requested_signal(requested);
            if let Some(descriptor) = &leader_descriptor {
                signal_owned(descriptor, signal)?;
            }
            running.group.signal(signal, leader)?;
        }
        if status.is_some() && !running.group.populated()? {
            break;
        }
        if !killed
            && (status.is_some() || stopping.is_some_and(|at: Instant| at.elapsed() >= GRACE))
        {
            if let Some(descriptor) = &leader_descriptor {
                signal_owned(descriptor, Signal::KILL)?;
            }
            running.group.kill()?;
            killed = true;
            stopping.get_or_insert_with(Instant::now);
        }
        if stopping.is_some_and(|at: Instant| at.elapsed() >= CLEANUP_BUDGET) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Cargo tree did not drain; its root credit remains quarantined",
            ));
        }
        std::thread::sleep(POLL);
    }
    running.group.validate()?;
    lease.finish(0)?;
    running.complete = true;
    Ok(if signals.requested() != 0 {
        ExitStatus::from_raw(signals.requested() as i32)
    } else {
        status.expect("Cargo was reaped before cgroup completion")
    })
}

fn attach_and_exec(args: &[OsString]) -> io::Result<()> {
    if args.len() < 5 || args[3] != "--" {
        return Err(invalid("invalid internal Cargo attachment command"));
    }
    let path = absolute_path(args[0].clone())?;
    let expected = parse_attachment_identity(&args[1], &args[2])?;
    attach_current_process(&path, expected)?;
    let error = Command::new(&args[4])
        .args(&args[5..])
        // This marker prevents recursive admission; it is not authority and
        // must not expose a per-attempt inode to Cargo's build environment.
        .env(ACTIVE_ENV, "1")
        .exec();
    Err(error)
}

/// Native entry point. All command arguments remain OsString, including Cargo
/// target names and paths which are not UTF-8. No shell parses user arguments.
pub fn main_entry(args: Vec<OsString>) -> ! {
    if args.as_slice() == [OsString::from("--version")] {
        println!("rabs-cargo-root {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }
    if args.as_slice() == [OsString::from("--help")] {
        println!(
            "rabs-cargo-root -- CARGO [ARGS...]\n\
            Explicit Linux cgroup-v2 local root-count admission.\n\
            Set {BUDGET_ENV}, {CAPACITY_ENV} and {CGROUP_ENV} together.\n\
            Cargo argv, environment and jobserver are preserved; this is not a CPU limit."
        );
        std::process::exit(0);
    }
    if args.first().is_some_and(|arg| arg == "--attach") {
        let error = attach_and_exec(&args[1..]).expect_err("successful exec does not return");
        eprintln!("rabs-cargo-root: child attachment/exec: {error}");
        std::process::exit(127);
    }
    let result = (|| {
        if args.len() < 2 || args[0] != "--" {
            return Err(invalid("expected -- CARGO [ARGS...]"));
        }
        let config = Config::from_environment()?;
        let signals = Signals::install()?;
        match supervise(&config, &args[1..], &signals) {
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted && signals.requested() != 0 =>
            {
                Ok(ExitStatus::from_raw(signals.requested() as i32))
            }
            result => result,
        }
    })();
    match result {
        Ok(status) => {
            if let Some(signal) = status.signal() {
                let _ = signal_hook::low_level::emulate_default_handler(signal);
                std::process::exit(128 + signal);
            }
            std::process::exit(status.code().unwrap_or(1));
        }
        Err(error) => {
            eprintln!("rabs-cargo-root: {error}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(capacity: &str) -> io::Result<Config> {
        Config::from_values([
            Some("/tmp/root-budget".into()),
            Some(capacity.into()),
            Some("/sys/fs/cgroup/delegated".into()),
        ])
    }

    #[test]
    fn configuration_is_explicit_and_canonical() {
        assert_eq!(config("2").unwrap().capacity, 2);
        for value in ["", "0", "+2", "02", " 2", "4097", "-1"] {
            assert!(config(value).is_err(), "{value}");
        }
        assert!(Config::from_values([None, None, None]).is_err());
        assert!(Config::from_values([Some("/tmp/budget".into()), Some("2".into()), None]).is_err());
        for path in ["relative", "/", "/tmp/../state"] {
            assert!(absolute_path(path.into()).is_err());
        }
    }

    #[test]
    fn only_complete_unique_populated_evidence_can_release() {
        assert!(!populated("populated 0\nfrozen 0\n").unwrap());
        assert!(populated("populated 1\nfrozen 0\n").unwrap());
        for text in [
            "",
            "frozen 0\n",
            "populated 0",
            "populated 2\n",
            "populated 0\npopulated 1\n",
            "populated 0 ignored\n",
        ] {
            assert!(populated(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn ordinary_filesystem_cannot_impersonate_cgroup_delegation() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("cgroup.events"), "populated 0\n").unwrap();
        assert!(Cgroup::create(directory.path()).is_err());
    }

    #[test]
    fn pidfd_signal_targets_an_actual_owned_child() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = Pid::from_raw(child.id() as i32).unwrap();
        let descriptor = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        pidfd_send_signal(&descriptor, Signal::TERM).unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(SIGTERM));
        assert_eq!(
            pidfd_send_signal(&descriptor, Signal::TERM),
            Err(rustix::io::Errno::SRCH)
        );
    }

    #[test]
    fn worker_self_exec_requires_dispatch_and_survives_an_upgrade() {
        const INSTALLED: &str = "RABS_TEST_WORKER_SELF_EXEC_PATH";
        const TEST: &str =
            "root_admission::tests::worker_self_exec_requires_dispatch_and_survives_an_upgrade";
        if let Some(path) = std::env::var_os(INSTALLED) {
            // This fresh process embeds the library but has not installed its
            // dispatcher. It must refuse before it can start another binary.
            assert!(worker_executable().is_err());
            initialize_worker_launcher();
            let installed = PathBuf::from(path);
            fs::rename(installed.with_extension("new"), &installed).unwrap();
            let listing = Command::new(worker_executable().unwrap())
                .arg("--list")
                .output()
                .unwrap();
            assert!(listing.status.success());
            assert!(String::from_utf8(listing.stdout).unwrap().contains(TEST));
            return;
        }

        let directory = tempfile::tempdir().unwrap();
        let installed = directory.path().join("worker");
        fs::copy("/proc/self/exe", &installed).unwrap();
        fs::write(installed.with_extension("new"), b"replacement generation").unwrap();
        // A child that a parallel test has just forked can still hold the copy open
        // for writing. Until that child runs its own program, this one is busy.
        let until = Instant::now() + Duration::from_secs(5);
        let output = loop {
            match Command::new(&installed)
                .args(["--exact", TEST])
                .env(INSTALLED, &installed)
                .output()
            {
                Err(error) if error.raw_os_error() == Some(26) && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                result => break result.unwrap(),
            }
        };
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    const WORKER_FIXTURE_MODE: &str = "RABS_WORKER_CGROUP_FIXTURE_MODE";

    // This subprocess runs the production argument parser, receipt binding and
    // exec tail. Only the kernel attachment verifier is replaced in the admitted
    // and blocked cases, so these tests do not claim a delegated-kernel proof.
    #[test]
    fn worker_attachment_child_fixture() {
        let Some(mode) = std::env::var_os(WORKER_FIXTURE_MODE) else {
            return;
        };
        let value = |name: &str| {
            std::env::var_os(format!("RABS_WORKER_CGROUP_FIXTURE_{name}"))
                .expect("subprocess fixture value")
        };
        let args = vec![
            value("GROUP"),
            value("GROUP_DEVICE"),
            value("GROUP_INODE"),
            value("RECEIPT"),
            value("RECEIPT_DEVICE"),
            value("RECEIPT_INODE"),
            "--".into(),
            value("PROGRAM"),
            "-c".into(),
            value("SCRIPT"),
            "worker-cgroup-fixture".into(),
            value("ATTACHED"),
            value("RECEIPT"),
            value("EFFECT"),
        ];
        let result = worker_attach_and_exec_with(&args, |path, identity| {
            if mode == "native" {
                return attach_current_process(path, identity);
            }
            if mode == "reject" {
                return Err(invalid("fixture attachment refused"));
            }
            fs::write(PathBuf::from(value("ATTACHED")), b"attachment verified\n")?;
            if mode == "blocked" {
                loop {
                    std::thread::park();
                }
            }
            if mode == "admit" {
                Ok(())
            } else {
                Err(invalid("unknown attachment fixture mode"))
            }
        });
        eprintln!("worker attachment fixture: {}", result.unwrap_err());
        std::process::exit(127);
    }

    struct WorkerGateFixture {
        directory: tempfile::TempDir,
        group: PathBuf,
        group_identity: Identity,
        receipt: tempfile::NamedTempFile,
        receipt_identity: Identity,
        attached: PathBuf,
        effect: PathBuf,
    }

    impl WorkerGateFixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let group = directory.path().join("attempt");
            fs::create_dir(&group).unwrap();
            let group_identity = Identity::of(&File::open(&group).unwrap()).unwrap();
            let receipt = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
            let receipt_identity = Identity::of(receipt.as_file()).unwrap();
            let attached = directory.path().join("attachment barrier");
            let effect = directory.path().join("compiler fork with ' quotes");
            Self {
                directory,
                group,
                group_identity,
                receipt,
                receipt_identity,
                attached,
                effect,
            }
        }

        fn command(&self, mode: &str) -> Command {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "root_admission::tests::worker_attachment_child_fixture",
                    "--nocapture",
                ])
                .env(WORKER_FIXTURE_MODE, mode)
                .env("RABS_WORKER_CGROUP_FIXTURE_GROUP", &self.group)
                .env(
                    "RABS_WORKER_CGROUP_FIXTURE_GROUP_DEVICE",
                    self.group_identity.device.to_string(),
                )
                .env(
                    "RABS_WORKER_CGROUP_FIXTURE_GROUP_INODE",
                    self.group_identity.inode.to_string(),
                )
                .env("RABS_WORKER_CGROUP_FIXTURE_RECEIPT", self.receipt.path())
                .env(
                    "RABS_WORKER_CGROUP_FIXTURE_RECEIPT_DEVICE",
                    self.receipt_identity.device.to_string(),
                )
                .env(
                    "RABS_WORKER_CGROUP_FIXTURE_RECEIPT_INODE",
                    self.receipt_identity.inode.to_string(),
                )
                .env("RABS_WORKER_CGROUP_FIXTURE_PROGRAM", "/bin/sh")
                .env("RABS_WORKER_CGROUP_FIXTURE_ATTACHED", &self.attached)
                .env("RABS_WORKER_CGROUP_FIXTURE_EFFECT", &self.effect)
                .env(
                    "RABS_WORKER_CGROUP_FIXTURE_SCRIPT",
                    r#"test -s "$1" || exit 81
IFS= read -r header < "$2"
test "$header" = rabs-worker-cgroup-admission-v1 || exit 82
for descriptor in /proc/self/fd/*; do
    resolved=$(readlink "$descriptor" 2>/dev/null) || continue
    test "$resolved" != "$2" || exit 83
done
(printf 'forked after admission' > "$3") & wait
cat
printf 'compiler-stdout'
printf 'compiler-stderr' >&2"#,
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
        }

        fn run(&self, mut command: Command) -> (u32, std::process::Output) {
            let mut child = command.spawn().unwrap();
            let pid = child.id();
            if let Err(error) = child.stdin.take().unwrap().write_all(b"input:\0\xff\n") {
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("worker attachment fixture exceeded its deadline");
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            (pid, child.wait_with_output().unwrap())
        }

        fn verify(&self, pid: u32, exit_code: Option<i32>) -> io::Result<()> {
            verify_worker_receipt(
                self.receipt.as_file(),
                self.receipt_identity,
                pid,
                self.group_identity,
                exit_code,
            )
        }
    }

    #[test]
    fn worker_trampoline_attaches_before_first_user_fork_and_preserves_stdio() {
        let fixture = WorkerGateFixture::new();
        let (pid, output) = fixture.run(fixture.command("admit"));
        assert!(output.status.success(), "{:?}", output);
        assert_eq!(
            fs::read(&fixture.effect).unwrap(),
            b"forked after admission"
        );
        assert!(output.stdout.ends_with(b"input:\0\xff\ncompiler-stdout"));
        assert_eq!(output.stderr, b"compiler-stderr");
        fixture.verify(pid, output.status.code()).unwrap();
        assert!(
            fixture.verify(pid + 1, output.status.code()).is_err(),
            "another PID cannot adopt the receipt"
        );
    }

    #[test]
    fn worker_trampoline_attachment_refusal_and_fake_cgroup_never_start_user_code() {
        for mode in ["reject", "native"] {
            let fixture = WorkerGateFixture::new();
            let (pid, output) = fixture.run(fixture.command(mode));
            assert_eq!(output.status.code(), Some(127));
            assert!(!fixture.effect.exists());
            assert!(!fixture.attached.exists());
            assert_eq!(fixture.receipt.as_file().metadata().unwrap().len(), 0);
            assert!(fixture.verify(pid, output.status.code()).is_err());
        }
    }

    #[test]
    fn worker_trampoline_exec_failure_invalidates_its_receipt() {
        let fixture = WorkerGateFixture::new();
        let mut command = fixture.command("admit");
        command.env(
            "RABS_WORKER_CGROUP_FIXTURE_PROGRAM",
            fixture.directory.path().join("missing compiler"),
        );
        let (pid, output) = fixture.run(command);
        assert_eq!(output.status.code(), Some(127));
        assert!(fixture.attached.exists(), "attachment itself succeeded");
        assert!(!fixture.effect.exists());
        assert!(fixture.verify(pid, output.status.code()).is_err());
        assert!(
            read_bounded(fixture.receipt.as_file())
                .unwrap()
                .ends_with("exec-failed\n")
        );
    }

    #[test]
    fn worker_trampoline_exit_127_is_refused_even_with_an_exact_attachment_receipt() {
        let fixture = WorkerGateFixture::new();
        let mut command = fixture.command("admit");
        command.env("RABS_WORKER_CGROUP_FIXTURE_SCRIPT", "exit 127");
        let (pid, output) = fixture.run(command);
        assert_eq!(output.status.code(), Some(127));
        // Exec succeeded: no failure marker was appended by the trampoline.
        assert_eq!(
            read_bounded(fixture.receipt.as_file()).unwrap(),
            worker_receipt(pid, fixture.group_identity)
        );
        assert!(fixture.verify(pid, output.status.code()).is_err());
    }

    #[test]
    fn worker_trampoline_rejects_replayed_replaced_and_symlinked_receipts() {
        for alteration in ["replay", "identity", "symlink"] {
            let fixture = WorkerGateFixture::new();
            let mut command = fixture.command("admit");
            match alteration {
                "replay" => fs::write(fixture.receipt.path(), b"old receipt").unwrap(),
                "identity" => {
                    command.env(
                        "RABS_WORKER_CGROUP_FIXTURE_RECEIPT_INODE",
                        fixture.receipt_identity.inode.wrapping_add(1).to_string(),
                    );
                }
                "symlink" => {
                    let alias = fixture.directory.path().join("receipt alias");
                    std::os::unix::fs::symlink(fixture.receipt.path(), &alias).unwrap();
                    command.env("RABS_WORKER_CGROUP_FIXTURE_RECEIPT", alias);
                }
                _ => unreachable!(),
            }
            let (_, output) = fixture.run(command);
            assert_eq!(output.status.code(), Some(127), "{alteration}");
            assert!(!fixture.effect.exists(), "{alteration}");
            assert!(!fixture.attached.exists(), "{alteration}");
        }
    }

    #[test]
    fn worker_trampoline_cancellation_before_attachment_cannot_fork_a_workload() {
        let fixture = WorkerGateFixture::new();
        let mut child = fixture.command("blocked").spawn().unwrap();
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fixture.attached.exists() {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("worker trampoline did not reach the attachment barrier");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        child.kill().unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(9));
        assert!(!fixture.effect.exists());
        assert_eq!(fixture.receipt.as_file().metadata().unwrap().len(), 0);
        assert!(fixture.verify(pid, status.code()).is_err());
    }

    #[test]
    fn worker_cgroup_cleanup_and_counter_reads_refuse_a_replaced_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("attempt");
        let retained = fixture.path().join("original-attempt");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("memory.events"), "oom_kill 0\n").unwrap();
        let pin = PinnedCgroupCleanup::new(&path).unwrap();
        assert_eq!(pin.read_control("memory.events").unwrap(), "oom_kill 0\n");
        fs::rename(&path, &retained).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("cgroup.kill"), "0\n").unwrap();
        fs::write(path.join("memory.events"), "oom_kill 100\n").unwrap();
        assert!(pin.verify_identity().is_err());
        assert!(pin.read_control("memory.events").is_err());
        assert!(!pin.cleanup().is_empty());
        assert_eq!(fs::read_to_string(path.join("cgroup.kill")).unwrap(), "0\n");
        assert!(path.exists());
        assert!(retained.exists());
    }

    #[test]
    fn cancellation_reaches_a_launcher_before_cgroup_attachment() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("must-not-execute");
        let mut child = Command::new("sh")
            .args(["-c", "read ready; printf started > \"$1\"", "launcher"])
            .arg(&marker)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let descriptor = pidfd_open(
            Pid::from_raw(child.id() as i32).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        // No cgroup member exists yet: the exact retained child descriptor is
        // the only safe cancellation target before the attachment boundary.
        signal_owned(&descriptor, Signal::TERM).unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(SIGTERM));
        assert!(!marker.exists());
        signal_owned(&descriptor, Signal::KILL).unwrap();
    }
}
